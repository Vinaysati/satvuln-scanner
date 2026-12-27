"""Static firmware and flight-software (FSW) binary security auditor."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import List, Tuple

from satvuln.knowledge_base import match_advisories
from satvuln.models import Confidence, Finding, Severity, redact_sensitive

MODULE_NAME = "firmware_audit"

FIRMWARE_EXTENSIONS = {
    ".bin",
    ".elf",
    ".img",
    ".fw",
    ".hex",
    ".rom",
    ".uboot",
    ".so",
    ".o",
    ".out",
}

# Known magic headers for embedded satellite/modem firmware images.
MAGIC_SIGNATURES = (
    (b"\x7fELF", "ELF Executable/Firmware"),
    (b"\x27\x05\x19\x56", "U-Boot Legacy uImage"),
    (b"\xd0\x0d\xfe\xed", "Flattened Device Tree / FIT Image"),
    (b"hsqs", "SquashFS Filesystem (LE)"),
    (b"sqsh", "SquashFS Filesystem (BE)"),
    (b"\x1f\x8b\x08", "Gzip Compressed Stream"),
)

# High-signal secret patterns (matches are always redacted before reporting).
SECRET_PATTERNS = (
    (
        "SAT-FW-PRIVATE-KEY",
        "Embedded Private Key Material Detected in Firmware",
        Severity.CRITICAL,
        re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "SAT-FW-HARDCODED-CRED",
        "Hardcoded Credential / Key Assignment in Firmware Strings",
        Severity.CRITICAL,
        re.compile(
            rb"(?i)(?:obc_password|ground_key|master_key|admin_pass(?:word)?|tc_hmac_key|aes_key|api_secret|auth_token)\s*[:=]\s*['\"]?([A-Za-z0-9_+/=-]{8,64})['\"]?"
        ),
    ),
    (
        "SAT-FW-CLOUD-TOKEN",
        "Potential Cloud / Telemetry API Key Embedded in Firmware",
        Severity.HIGH,
        re.compile(rb"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,})\b"),
    ),
)

DEBUG_INDICATORS = (
    (b"gdbserver", "GDB remote debug server string"),
    (b"telnetd", "Telnet daemon binary/string"),
    (b"JTAG_UNLOCK", "JTAG unlock routine indicator"),
    (b"UART_ROOT_SHELL", "UART debug root shell indicator"),
    (b"DEBUG_BYPASS_AUTH", "Authentication debug-bypass flag"),
    (b"ALLOW_UNSIGNED_FW", "Unsigned firmware update flag"),
)

WEAK_CRYPTO_INDICATORS = (
    (re.compile(rb"\b(?:DES_ecb_encrypt|EVP_des_ecb|EVP_rc4|RC4_set_key|AES_ecb_encrypt)\b"), "Weak symmetric cipher/mode (DES/RC4/ECB)"),
    (re.compile(rb"\b(?:MD5_Init|SHA1_Init|HMAC_MD5)\b"), "Deprecated hash algorithm (MD5/SHA-1)"),
    (re.compile(rb"(?i)crypto_mode\s*[:=]\s*['\"]?(?:none|ecb|rc4|des|md5)['\"]?"), "Insecure crypto mode configuration"),
)

UNSAFE_C_API_PATTERN = re.compile(rb"\b(?:strcpy|strcat|sprintf|vsprintf|gets|popen|system)\b")

VERSION_SIGNATURES = (
    ("vxworks", re.compile(rb"(?i)VxWorks[\s/_-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("freertos", re.compile(rb"(?i)FreeRTOS[\s/_-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("u-boot", re.compile(rb"(?i)U-Boot[\s/_-]*(\d{4}\.\d{2}(?:\.\d+)?)")),
    ("openssl", re.compile(rb"(?i)OpenSSL[\s/_-]*(\d+\.\d+\.\d+[a-z]{0,2})")),
    ("busybox", re.compile(rb"(?i)BusyBox[\s/_-]*v?(\d+\.\d+\.\d+)")),
    ("rtems", re.compile(rb"(?i)RTEMS[\s/_-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("nasa-cfs", re.compile(rb"(?i)(?:cFS|core\s*Flight\s*System)[\s/_-]*v?(\d+\.\d+(?:\.\d+)?)")),
)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_magic(data: bytes) -> List[str]:
    found: List[str] = []
    for sig, label in MAGIC_SIGNATURES:
        if data.startswith(sig) or sig in data[:256]:
            found.append(label)
    return found


def scan_firmware_file(file_path: Path, max_bytes: int = 20 * 1024 * 1024) -> Tuple[List[Finding], int]:
    """Perform static security analysis on a firmware / flight-software binary."""
    findings: List[Finding] = []
    try:
        file_size = file_path.stat().st_size
        with file_path.open("rb") as fh:
            data = fh.read(max_bytes)
    except OSError:
        return findings, 0

    if len(data) < 16:
        return findings, len(data)

    target = str(file_path)
    entropy = shannon_entropy(data)
    magics = detect_magic(data)

    # 1. Encryption / plaintext firmware exposure check (only meaningful for sufficiently large images).
    if len(data) >= 128 and entropy < 6.2:
        findings.append(
            Finding(
                id="SAT-FW-LOW-ENTROPY",
                title="Firmware Image Appears Unencrypted / Readable Plaintext",
                category="Boot & Firmware Integrity",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH if magics else Confidence.MEDIUM,
                module=MODULE_NAME,
                target=target,
                location=f"bytes=0..{len(data)}",
                description=(
                    f"Overall Shannon entropy is {entropy:.2f} bits/byte (well below typical encrypted "
                    "firmware thresholds of ~7.5+ bits/byte). Unencrypted images allow straightforward "
                    "reverse engineering of flight logic and embedded parameters."
                ),
                evidence=f"entropy={entropy:.2f}, size={file_size}, headers={magics or ['unknown']}",
                remediation=(
                    "Encrypt firmware update images at rest and during uplink (with authenticated encryption) "
                    "and enforce hardware-backed Secure Boot signature verification."
                ),
                standard_ref="NIST SP 800-193 / CCSDS 355.0-B-2",
                metadata={"entropy": round(entropy, 3), "formats": magics},
            )
        )

    # 2. Hardcoded keys, credentials, tokens.
    for fid, title, sev, pattern in SECRET_PATTERNS:
        match = pattern.search(data)
        if match:
            raw_evidence = match.group(1).decode("latin-1", errors="ignore") if match.groups() else match.group(0).decode("latin-1", errors="ignore")
            findings.append(
                Finding(
                    id=fid,
                    title=title,
                    category="Cryptographic Failures",
                    severity=sev,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"offset=0x{match.start():x}",
                    description=(
                        "Static string inspection identified embedded cryptographic key material or "
                        "hardcoded credentials inside the firmware/FSW image. Anyone obtaining the image "
                        "can extract these values."
                    ),
                    evidence=f"matched={redact_sensitive(raw_evidence)}",
                    remediation=(
                        "Remove all hardcoded keys/passwords from firmware builds. Provision per-spacecraft "
                        "unique keys inside tamper-resistant HSM/OTP/secure-element storage and rotate immediately."
                    ),
                    standard_ref="CWE-798 / CWE-321 / NIST SP 800-53 SC-12",
                )
            )

    # 3. Debug interfaces and bypass flags.
    debug_hits = []
    for token, desc in DEBUG_INDICATORS:
        pos = data.find(token)
        if pos != -1:
            debug_hits.append(f"{desc} @ 0x{pos:x}")
    if debug_hits:
        findings.append(
            Finding(
                id="SAT-FW-DEBUG-EXPOSED",
                title="Debug Interfaces / Unsafe Production Flags Found in Firmware",
                category="Firmware Hardening",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                module=MODULE_NAME,
                target=target,
                location=debug_hits[0].split("@")[-1].strip(),
                description=(
                    "Firmware strings reference debug daemons, unlocked hardware debug ports, or "
                    "authentication/signature bypass flags that must be stripped from flight/production builds."
                ),
                evidence="; ".join(debug_hits[:5]),
                remediation=(
                    "Compile flight images with release hardening flags, disable gdbserver/telnetd/UART shells, "
                    "and fuse/lock JTAG/SWD debug interfaces before deployment."
                ),
                standard_ref="NIST SP 800-53 CM-7 / CWE-489",
            )
        )

    # 4. Weak crypto usage.
    weak_hits = []
    for pattern, desc in WEAK_CRYPTO_INDICATORS:
        if pattern.search(data):
            weak_hits.append(desc)
    if weak_hits:
        findings.append(
            Finding(
                id="SAT-FW-WEAK-CRYPTO",
                title="Deprecated or Weak Cryptographic Primitives Referenced in Firmware",
                category="Cryptographic Failures",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                module=MODULE_NAME,
                target=target,
                location="binary strings/symbols",
                description=(
                    "The binary references legacy cryptographic algorithms or insecure modes (such as ECB, "
                    "DES, RC4, MD5, or SHA-1) unsuitable for modern spacecraft/ground-link protection."
                ),
                evidence=", ".join(weak_hits),
                remediation="Replace legacy primitives with AES-256-GCM, ChaCha20-Poly1305, SHA-256/384, and Ed25519/ECDSA.",
                standard_ref="NIST SP 800-53 SC-13 / CWE-327",
            )
        )

    # 5. Unsafe C API references.
    unsafe_matches = sorted({m.group(0).decode("ascii") for m in UNSAFE_C_API_PATTERN.finditer(data)})
    if unsafe_matches:
        sev = Severity.HIGH if any(api in unsafe_matches for api in ("gets", "system", "popen")) else Severity.MEDIUM
        findings.append(
            Finding(
                id="SAT-FW-UNSAFE-C-API",
                title="Memory-Unsafe / Command-Execution C API Symbols Detected",
                category="Memory & Network Stack Security",
                severity=sev,
                confidence=Confidence.MEDIUM,
                module=MODULE_NAME,
                target=target,
                location="symbol/string table",
                description=(
                    "Detected references to unsafe C standard library functions often linked to buffer "
                    "overflows or command injection if reachable from telemetry/command parsers."
                ),
                evidence=f"apis={unsafe_matches}",
                remediation=(
                    "Replace unsafe functions with bounds-checked equivalents (snprintf, strlcpy/strncpy), "
                    "avoid shell execution in flight software, and enable stack canaries/ASLR where supported."
                ),
                standard_ref="CWE-120 / NASA-STD-8739.8",
            )
        )

    # 6. Embedded RTOS / FSW / Library version fingerprint matching against advisory DB.
    for comp, regex in VERSION_SIGNATURES:
        match = regex.search(data)
        if not match:
            continue
        if re.match(rb"[a-zA-Z0-9_.+-]", data[match.end():match.end() + 1]):
            continue
        ver = match.group(1).decode("ascii", errors="ignore")
        for adv in match_advisories(comp, ver):
            findings.append(
                Finding(
                    id=adv.id,
                    title=f"{adv.title} ({comp} {ver})",
                    category=adv.category,
                    severity=adv.severity,
                    confidence=Confidence.MEDIUM,
                    module=MODULE_NAME,
                    target=target,
                    location=f"offset=0x{match.start():x}",
                    description=adv.description,
                    metadata={"match": "version-string", "ranges": adv.ranges, "reference": adv.reference},
                    evidence=f"fingerprint={comp} version={ver} (candidate range={adv.bounds})",
                    remediation=adv.remediation,
                    standard_ref=adv.standard_ref,
                )
            )

    return findings, len(data)
