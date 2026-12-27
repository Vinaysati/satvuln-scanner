"""Ground-segment configuration & authorized endpoint security auditor."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from satvuln.knowledge_base import RISKY_SDR_SERVICES
from satvuln.models import Confidence, Finding, Severity, redact_sensitive

MODULE_NAME = "ground_segment"

CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".xml"}

KEY_VALUE_SECRET_RE = re.compile(
    r"(?i)['\"]?([A-Za-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|hmac[_-]?key|session[_-]?secret))['\"]?\s*[:=]\s*['\"]?([^\s'\",;}{]+)['\"]?"
)

DEFAULT_CREDS = {"admin", "password", "1234", "123456", "root", "operator", "mission", "satellite", "changeme", "default", "test"}


def _flatten_dict(obj: Any, prefix: str = "") -> List[Tuple[str, Any]]:
    """Flatten nested JSON/dict structures into (dotted.key, value) pairs."""
    items: List[Tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            full_key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                items.extend(_flatten_dict(v, full_key))
            else:
                items.append((full_key, v))
    elif isinstance(obj, list):
        for idx, elem in enumerate(obj):
            full_key = f"{prefix}[{idx}]"
            if isinstance(elem, (dict, list)):
                items.extend(_flatten_dict(elem, full_key))
            else:
                items.append((full_key, elem))
    return items


# Deliberately limited to simple block YAML. Never resolve tags, anchors or aliases.
_YAML_PAIR = re.compile(
    r"""(?P<quote>['"]?)(?P<key>[\w.-]+)(?P=quote)\s*:(?:\s+|$)(?P<value>.*)"""
)
_BLOCK_START = re.compile(r"[|>][0-9+-]*$")


def _yaml_pairs(text: str):
    """Read indented keys and list entries, excluding comments and literal text."""
    stack = []
    literal_indent = None
    for number, line in enumerate(text.splitlines(), 1):
        item = line.lstrip()
        if not item or item.startswith("#"):
            continue
        indent = len(line) - len(item)
        if literal_indent is not None:
            if indent > literal_indent:
                continue
            literal_indent = None
        if item in ("---", "..."):
            stack.clear()
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if item.startswith("- "):
            stack.append((indent, f"item_{number}"))
            item = item[1:].lstrip()
            indent = len(line) - len(item)
        match = _YAML_PAIR.fullmatch(item)
        if not match or len(stack) > 64:
            continue
        name = match["key"]
        value = re.split(r"(?:^|\s)#", match["value"], maxsplit=1)[0].strip()
        if not value:
            stack.append((indent, name))
        elif _BLOCK_START.fullmatch(value):
            literal_indent = indent
        else:
            if value[0] in "'\"" and value[-1] == value[0]:
                value = value[1:-1]
            yield ".".join([k for _, k in stack] + [name]), value


def _is_falsy(val: Any) -> bool:
    if isinstance(val, bool):
        return not val
    return str(val).strip().lower() in {"false", "0", "no", "off", "disabled", "none"}


def scan_ground_config(file_path: Path) -> Tuple[List[Finding], int]:
    """Audit a ground-station configuration file for misconfigurations and exposure risks."""
    findings: List[Finding] = []
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings, 0

    target = str(file_path)
    size_bytes = len(text.encode("utf-8", errors="ignore"))

    # Scalar policy switches share one rule set across JSON and block YAML.
    suffix = file_path.suffix.lower()
    if suffix == ".json" or (suffix in {".yaml", ".yml"} and text.lstrip().startswith(("{", "["))):
        try:
            data = json.loads(text)
            if isinstance(data, (dict, list)):
                findings.extend(_audit_kv_pairs(_flatten_dict(data), target))
        except (json.JSONDecodeError, RecursionError):
            pass
    elif suffix in {".yaml", ".yml"}:
        findings.extend(_audit_kv_pairs(_yaml_pairs(text), target))

    # Line-by-line checks for YAML/INI/ENV/TOML/XML/conf and JSON fallback.
    lines = text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", ";")):
            continue

        # Hardcoded / default secrets
        match = KEY_VALUE_SECRET_RE.search(stripped)
        if match:
            key_name, raw_val = match.group(1), match.group(2)
            # Skip env references like ${API_KEY} or $ENV_VAR
            if raw_val.startswith(("${", "$", "%(")) or raw_val.upper() in {"REDACTED", "CHANGE_ME_ENV"}:
                continue
            low_val = raw_val.lower()
            if low_val in DEFAULT_CREDS:
                findings.append(
                    Finding(
                        id="SAT-GND-DEFAULT-CRED",
                        title=f"Default / Weak Credential Configured ({key_name})",
                        category="Authentication & Access Control",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        module=MODULE_NAME,
                        target=target,
                        location=f"line {line_no}",
                        description=(
                            f"Configuration key `{key_name}` uses a trivial or default credential value, "
                            "creating severe unauthorized access risk for ground-segment control systems."
                        ),
                        evidence=f"{key_name}={redact_sensitive(raw_val, 1, 1)}",
                        remediation="Rotate credentials immediately and load unique high-entropy secrets from a vault/HSM.",
                        standard_ref="NIST SP 800-53 IA-5 / CWE-798",
                    )
                )
            elif len(raw_val) >= 6:
                findings.append(
                    Finding(
                        id="SAT-GND-PLAINTEXT-SECRET",
                        title=f"Plaintext Secret / Key in Ground-Station Config ({key_name})",
                        category="Cryptographic Failures",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        module=MODULE_NAME,
                        target=target,
                        location=f"line {line_no}",
                        description=(
                            f"Configuration key `{key_name}` stores a static secret value in plaintext. "
                            "Committed or shared config files can leak operational credentials."
                        ),
                        evidence=f"{key_name}={redact_sensitive(raw_val)}",
                        remediation="Move secrets to an encrypted secrets manager (e.g., Vault/KMS/HSM) and reference via runtime injection.",
                        standard_ref="CWE-312 / NIST SP 800-53 SC-28",
                    )
                )

        # Wildcard bind exposure (0.0.0.0 / ::)
        if re.search(r"(?i)['\"]?(?:bind|host|listen|address)['\"]?\s*[:=]\s*['\"]?(?:0\.0\.0\.0|::)['\"]?", stripped):
            findings.append(
                Finding(
                    id="SAT-GND-WILDCARD-BIND",
                    title="Ground-Segment Service Bound to All Network Interfaces (0.0.0.0)",
                    category="Network Exposure",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description=(
                        "A mission/ground-station service is configured to listen on all interfaces (`0.0.0.0` or `::`), "
                        "widening its attack surface beyond localhost or dedicated management VLANs."
                    ),
                    evidence="Wildcard bind directive (line withheld)",
                    remediation="Bind services to 127.0.0.1 or a segregated, firewall-restricted management subnet.",
                    standard_ref="NIST SP 800-53 SC-7 / CM-7",
                )
            )

        # Cleartext HTTP telemetry/command endpoints
        if re.search(r"http://(?!localhost|127\.0\.0\.1|\[::1\])[^\s'\"<>]+", stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    id="SAT-GND-CLEARTEXT-HTTP",
                    title="Unencrypted HTTP Endpoint Referenced in Ground-Station Config",
                    category="Cryptographic Failures",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description=(
                        "Found a non-local `http://` URL in ground-segment configuration. API tokens, "
                        "telemetry payloads, or control commands sent over plain HTTP lack confidentiality and integrity."
                    ),
                    evidence="Non-local HTTP endpoint (URL withheld)",
                    remediation="Enforce HTTPS/WSS with TLS 1.3 (or mTLS) for all ground-station APIs and webhooks.",
                    standard_ref="NIST SP 800-53 SC-8 / CWE-319",
                )
            )

        # CORS wildcard
        if re.search(r"(?i)['\"]?(?:cors|allow[_-]?origins?)['\"]?\s*[:=]\s*['\"]?\*['\"]?", stripped):
            findings.append(
                Finding(
                    id="SAT-GND-CORS-WILDCARD",
                    title="Overly Permissive CORS Policy (`*`) in Ground-Control API",
                    category="Authentication & Access Control",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description=(
                        "Wildcard CORS (`*`) permits arbitrary web origins to interact with ground-segment API "
                        "responses in operator browsers."
                    ),
                    evidence="Wildcard cross-origin directive (line withheld)",
                    remediation="Restrict CORS allow-lists strictly to trusted mission-control web origins.",
                    standard_ref="CWE-942 / NIST SP 800-53 AC-3",
                )
            )

        # Risky SDR/antenna/management services in text configs
        low_line = stripped.lower()
        for svc_name, (default_port, sev, msg) in RISKY_SDR_SERVICES.items():
            if svc_name in low_line and ("enabled" in low_line or "0.0.0.0" in low_line or str(default_port) in low_line or "true" in low_line):
                findings.append(
                    Finding(
                        id=f"SAT-GND-SVC-{svc_name.upper()}",
                        title=f"Exposed / Unauthenticated Service Configured: {svc_name}",
                        category="Network Exposure",
                        severity=sev,
                        confidence=Confidence.MEDIUM,
                        module=MODULE_NAME,
                        target=target,
                        location=f"line {line_no}",
                        description=msg,
                        evidence=f"{svc_name} service directive (line withheld)",
                        remediation=f"Disable `{svc_name}` when unused, bind to localhost, and wrap remote access in SSH/WireGuard/mTLS.",
                        standard_ref="NIST SP 800-53 CM-7 / SC-7",
                    )
                )

    return findings, size_bytes


def _audit_kv_pairs(pairs: Iterable[Tuple[str, Any]], target: str) -> List[Finding]:
    """Match the specific switch, without inheriting flags from unrelated parent keys."""
    findings: List[Finding] = []
    for key, val in pairs:
        parts = key.lower().replace("-", "_").split(".")
        low_k = parts[-1]
        if len(parts) > 1 and parts[-2] in {"tls", "ssl", "mtls", "auth", "mfa", "audit"}:
            if low_k in {"enabled", "verify", "required", "logging_enabled"}:
                low_k = parts[-2] + "_" + low_k

        if val is None or not _is_falsy(val):
            continue
        if low_k in {"tls", "ssl", "mtls", "https_only", "tls_enabled", "ssl_enabled",
                     "mtls_enabled", "use_tls", "use_ssl", "enable_tls", "enable_ssl"}:
            findings.append(
                Finding(
                    id="SAT-GND-TLS-DISABLED",
                    title=f"Transport policy switch disabled ({key})",
                    category="Cryptographic Failures",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"key={key}",
                    description=f"Structured config flag `{key}` is disabled (`{val}`). Confirm transport policy and any upstream termination.",
                    evidence=f"{key}={val}",
                    remediation="Enable TLS 1.2/1.3 (prefer mutual TLS / mTLS for mission-control interfaces).",
                    standard_ref="NIST SP 800-53 SC-8 / SC-13",
                )
            )

        if low_k in {"verify_ssl", "verify_tls", "tls_verify", "ssl_verify", "cert_verify", "mtls_verify", "verify_certificate"}:
            findings.append(
                Finding(
                    id="SAT-GND-CERT-VERIFY-OFF",
                    title=f"TLS Certificate Verification Disabled ({key})",
                    category="Cryptographic Failures",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"key={key}",
                    description="Disabling certificate verification exposes ground-segment clients to active interception.",
                    evidence=f"{key}={val}",
                    remediation="Re-enable strict certificate validation and pin internal mission CA certificates.",
                    standard_ref="CWE-295 / NIST SP 800-53 SC-13",
                )
            )

        if low_k in {"auth_required", "authentication", "authentication_enabled", "auth_enabled", "require_auth", "rbac_enabled"}:
            findings.append(
                Finding(
                    id="SAT-GND-AUTH-DISABLED",
                    title=f"Authentication / RBAC Disabled ({key})",
                    category="Authentication & Access Control",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"key={key}",
                    description=(
                        f"Ground-station control parameter `{key}` is disabled (`{val}`), allowing "
                        "unauthenticated access to telemetry or commanding interfaces."
                    ),
                    evidence=f"{key}={val}",
                    remediation="Enforce strong multi-factor authentication and role-based access control (RBAC).",
                    standard_ref="NIST SP 800-53 AC-3 / IA-2 / CWE-306",
                )
            )

        if low_k in {"audit_log", "audit_logging_enabled", "audit_log_enabled", "logging_enabled", "command_logging"}:
            findings.append(
                Finding(
                    id="SAT-GND-AUDIT-LOG-OFF",
                    title=f"Mission Audit Logging Disabled ({key})",
                    category="Logging & Monitoring",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"key={key}",
                    description="Disabling command/access audit logging impairs incident detection and post-pass forensics.",
                    evidence=f"{key}={val}",
                    remediation="Enable tamper-evident centralized logging for all telecommand submissions and auth events.",
                    standard_ref="NIST SP 800-53 AU-2 / AU-9",
                )
            )

        if low_k in {"mfa_enabled", "two_factor", "two_factor_enabled", "require_mfa"}:
            findings.append(
                Finding(
                    id="SAT-GND-MFA-DISABLED",
                    title=f"Multi-Factor Authentication Disabled ({key})",
                    category="Authentication & Access Control",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"key={key}",
                    description="Operator accounts lacking MFA increase risk of unauthorized ground-station access.",
                    evidence=f"{key}={val}",
                    remediation="Require phishing-resistant MFA (FIDO2/WebAuthn or hardware tokens) for operator logins.",
                    standard_ref="NIST SP 800-53 IA-2(1)",
                )
            )

    return findings


def _is_single_host_target(host: str) -> bool:
    """Reject broad CIDR/wildcard targets to enforce explicit narrow authorized scope."""
    cleaned = host.strip()
    if not cleaned or any(ch in cleaned for ch in ("/", "*", " ", ",")):
        return False
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        # Basic hostname syntax check
        return bool(re.match(r"^[A-Za-z0-9.-]+$", cleaned))


def audit_authorized_endpoint(
    host: str,
    ports: List[int] | None = None,
    timeout: float = 2.0,
) -> List[Finding]:
    """Perform safe, read-only TLS & HTTP security header checks against a single authorized host."""
    findings: List[Finding] = []
    if not _is_single_host_target(host):
        raise ValueError("Target must be a single valid hostname or IP address (no CIDRs or wildcards).")

    check_ports = ports or [443, 8443, 80, 8080, 1234, 4532, 4533, 55132]
    risky_by_port = {p: (name, sev, msg) for name, (p, sev, msg) in RISKY_SDR_SERVICES.items()}

    for port in check_ports:
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                if port in risky_by_port:
                    name, sev, msg = risky_by_port[port]
                    findings.append(
                        Finding(
                            id=f"SAT-LIVE-PORT-{port}",
                            title=f"Reachable Sensitive Service Port {port} ({name})",
                            category="Network Exposure",
                            severity=sev,
                            confidence=Confidence.HIGH,
                            module=MODULE_NAME,
                            target=f"{host}:{port}",
                            location=f"tcp/{port}",
                            description=msg,
                            evidence=f"TCP connection established to {host}:{port}",
                            remediation=f"Restrict port {port} via firewall/VPN allow-lists and require strong authentication.",
                            standard_ref="NIST SP 800-53 SC-7",
                        )
                    )

                if port in (443, 8443):
                    ctx = ssl.create_default_context()
                    try:
                        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                            proto = tls_sock.version()
                            cert = tls_sock.getpeercert()
                            if proto in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                                findings.append(
                                    Finding(
                                        id="SAT-LIVE-WEAK-TLS",
                                        title=f"Deprecated TLS Protocol Negotiated ({proto})",
                                        category="Cryptographic Failures",
                                        severity=Severity.HIGH,
                                        confidence=Confidence.HIGH,
                                        module=MODULE_NAME,
                                        target=f"{host}:{port}",
                                        location=f"tcp/{port}",
                                        description=f"Endpoint negotiated deprecated protocol `{proto}`.",
                                        evidence=f"tls_version={proto}",
                                        remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+ (preferably TLS 1.3).",
                                        standard_ref="NIST SP 800-53 SC-8",
                                    )
                                )
                            if cert and "notAfter" in cert:
                                exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                                days_left = (exp - datetime.now(timezone.utc)).days
                                if days_left < 30:
                                    findings.append(
                                        Finding(
                                            id="SAT-LIVE-CERT-EXPIRY",
                                            title="TLS Certificate Expired or Expiring Soon",
                                            category="Cryptographic Failures",
                                            severity=Severity.HIGH if days_left < 0 else Severity.MEDIUM,
                                            confidence=Confidence.HIGH,
                                            module=MODULE_NAME,
                                            target=f"{host}:{port}",
                                            location=f"tcp/{port}",
                                            description=f"Certificate expires in {days_left} day(s) ({cert['notAfter']}).",
                                            evidence=f"notAfter={cert['notAfter']}",
                                            remediation="Automate certificate rotation prior to expiry to prevent mission link outages.",
                                            standard_ref="NIST SP 800-53 SC-12",
                                        )
                                    )
                    except ssl.SSLCertVerificationError as exc:
                        findings.append(
                            Finding(
                                id="SAT-LIVE-CERT-INVALID",
                                title="TLS Certificate Validation Failed",
                                category="Cryptographic Failures",
                                severity=Severity.MEDIUM,
                                confidence=Confidence.HIGH,
                                module=MODULE_NAME,
                                target=f"{host}:{port}",
                                location=f"tcp/{port}",
                                description="Endpoint presented a self-signed, untrusted, or hostname-mismatched TLS certificate.",
                                evidence=str(exc)[:140],
                                remediation="Provision a trusted CA-signed certificate (or properly managed internal mission PKI).",
                                standard_ref="CWE-295 / NIST SP 800-53 SC-13",
                            )
                        )
        except OSError:
            continue

    # Safe HTTP security header check on standard web ports if reachable.
    for scheme, port in (("https", 443), ("http", 80)):
        url = f"{scheme}://{host}:{port}/"
        try:
            req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "SatVulnScan/1.0 (Authorized-Audit)"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                missing = [
                    h
                    for h in ("strict-transport-security", "x-content-type-options", "content-security-policy")
                    if h not in hdrs and (h != "strict-transport-security" or scheme == "https")
                ]
                if missing:
                    findings.append(
                        Finding(
                            id="SAT-LIVE-HTTP-HEADERS",
                            title="Missing Defensive HTTP Security Headers on Ground Web UI",
                            category="Ground-Segment Hardening",
                            severity=Severity.LOW,
                            confidence=Confidence.HIGH,
                            module=MODULE_NAME,
                            target=url,
                            location="HTTP response headers",
                            description="Ground-segment web interface response omits recommended browser security headers.",
                            evidence=f"missing={missing}",
                            remediation="Configure HSTS, X-Content-Type-Options: nosniff, and a restrictive Content-Security-Policy.",
                            standard_ref="OWASP / NIST SP 800-53 SC-8",
                        )
                    )
        except (urllib.error.URLError, OSError, ssl.SSLError):
            continue

    return findings
