"""Open-source aerospace & security tool integration hub.

Orchestrates industry-standard open-source tools cleanly via license-preserving
CLI adapters (subprocess with shell=False and timeouts). Parses real JSON/text
outputs into unified SatVulnScan Finding objects — zero license contamination,
zero copy-pasted third-party code, suitable for government/enterprise audits.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from satvuln.models import Confidence, Finding, Severity, redact_sensitive


@dataclass(frozen=True)
class ToolSpec:
    key: str
    binary: str
    name: str
    github_url: str
    license: str
    purpose: str
    install_hint: str
    supports_scan: bool = False


TOOL_REGISTRY: Tuple[ToolSpec, ...] = (
    ToolSpec(
        key="trivy",
        binary="trivy",
        name="Aqua Trivy",
        github_url="https://github.com/aquasecurity/trivy",
        license="Apache-2.0",
        purpose="SBOM, OS/container CVEs, IaC misconfigs & secret scanning for ground-segment stacks",
        install_hint="brew install trivy",
        supports_scan=True,
    ),
    ToolSpec(
        key="osv-scanner",
        binary="osv-scanner",
        name="Google OSV-Scanner",
        github_url="https://github.com/google/osv-scanner",
        license="Apache-2.0",
        purpose="High-accuracy lockfile & SBOM vulnerability scanning via OSV database",
        install_hint="brew install osv-scanner",
        supports_scan=True,
    ),
    ToolSpec(
        key="cve-bin-tool",
        binary="cve-bin-tool",
        name="Intel CVE Binary Tool",
        github_url="https://github.com/intel/cve-bin-tool",
        license="GPL-3.0",
        purpose="Compiled firmware/binary CVE detection (OpenSSL, BusyBox, zlib, curl, etc.)",
        install_hint="pip install cve-bin-tool",
        supports_scan=True,
    ),
    ToolSpec(
        key="gitleaks",
        binary="gitleaks",
        name="Gitleaks",
        github_url="https://github.com/gitleaks/gitleaks",
        license="MIT",
        purpose="Hardcoded credential/key detection across flight-software & ground repositories",
        install_hint="brew install gitleaks",
        supports_scan=True,
    ),
    ToolSpec(
        key="semgrep",
        binary="semgrep",
        name="Semgrep OSS",
        github_url="https://github.com/semgrep/semgrep",
        license="LGPL-2.1",
        purpose="SAST code auditing for C/C++/Python flight software and mission APIs",
        install_hint="brew install semgrep",
        supports_scan=True,
    ),
    ToolSpec(
        key="binwalk",
        binary="binwalk",
        name="Binwalk (Signature Mode)",
        github_url="https://github.com/ReFirmLabs/binwalk",
        license="MIT",
        purpose="Firmware binary signature identification (read-only non-extracting scan)",
        install_hint="brew install binwalk",
        supports_scan=True,
    ),
    ToolSpec(
        key="unblob",
        binary="unblob",
        name="ONEKEY Unblob",
        github_url="https://github.com/onekey-sec/unblob",
        license="MIT",
        purpose="Modern safe firmware unpacking & format analysis (recommended Binwalk companion)",
        install_hint="pip install unblob",
        supports_scan=False,
    ),
    ToolSpec(
        key="checksec",
        binary="checksec",
        name="Checksec",
        github_url="https://github.com/slimm609/checksec",
        license="BSD-3-Clause",
        purpose="ELF binary hardening check (RELRO, Stack Canary, NX, PIE) for flight binaries",
        install_hint="brew install checksec",
        supports_scan=True,
    ),
    ToolSpec(
        key="syft",
        binary="syft",
        name="Anchore Syft",
        github_url="https://github.com/anchore/syft",
        license="Apache-2.0",
        purpose="Generates CycloneDX/SPDX SBOMs for mission containers and filesystems",
        install_hint="brew install syft",
        supports_scan=False,
    ),
    ToolSpec(
        key="tshark",
        binary="tshark",
        name="Wireshark TShark",
        github_url="https://github.com/wireshark/wireshark",
        license="GPL-2.0",
        purpose="Deep protocol dissection for ground-station PCAP/PCAPNG captures",
        install_hint="brew install wireshark",
        supports_scan=False,
    ),
    ToolSpec(
        key="gr_satellites",
        binary="gr_satellites",
        name="gr-satellites (GNU Radio)",
        github_url="https://github.com/daniestevez/gr-satellites",
        license="GPL-3.0",
        purpose="RF telemetry decoder for hundreds of real satellites & CubeSats",
        install_hint="pip install gr-satellites (with GNU Radio)",
        supports_scan=False,
    ),
    ToolSpec(
        key="ghidra",
        binary="analyzeHeadless",
        name="NSA Ghidra Headless",
        github_url="https://github.com/NationalSecurityAgency/ghidra",
        license="Apache-2.0",
        purpose="Static firmware disassembly & decompilation for flight binaries (ARM/SPARC/MIPS/PowerPC)",
        install_hint="brew install --cask ghidra",
        supports_scan=False,
    ),
    ToolSpec(
        key="radare2",
        binary="r2",
        name="Radare2 (r2)",
        github_url="https://github.com/radareorg/radare2",
        license="LGPL-3.0",
        purpose="Lightweight CLI firmware disassembly, symbol/xref & binary triage",
        install_hint="brew install radare2",
        supports_scan=False,
    ),
    ToolSpec(
        key="openocd",
        binary="openocd",
        name="OpenOCD (JTAG/SWD)",
        github_url="https://github.com/openocd-org/openocd",
        license="GPL-2.0",
        purpose="Authorized lab JTAG/SWD hardware boundary-scan & onboard debug interface verification",
        install_hint="brew install open-ocd",
        supports_scan=False,
    ),
)

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "ERROR": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "MODERATE": Severity.MEDIUM,
    "WARNING": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
    "UNKNOWN": Severity.MEDIUM,
}


def _map_sev(val: str) -> Severity:
    return _SEVERITY_MAP.get(str(val).strip().upper(), Severity.MEDIUM)


def _safe_run(cmd: List[str], timeout: int = 120) -> Optional[subprocess.CompletedProcess[str]]:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def get_tool_status(probe_versions: bool = True) -> List[Dict[str, str]]:
    """Inspect host environment and return availability status for every registered tool."""
    rows: List[Dict[str, str]] = []
    for spec in TOOL_REGISTRY:
        path = shutil.which(spec.binary)
        version = ""
        if path and probe_versions:
            flags = ("version", "--version") if spec.key in {"gitleaks", "checksec"} else ("--version",)
            for flag in flags:
                proc = _safe_run([path, flag], timeout=5)
                if proc and proc.returncode == 0:
                    version = next((line.strip()[:48] for line in (proc.stdout + "\n" + proc.stderr).splitlines()
                                    if re.search(r"\d+[.]\d+", line) and "error" not in line.lower()), "")
                    if version:
                        break
        rows.append(
            {
                "key": spec.key,
                "name": spec.name,
                "installed": "YES" if path else "NO",
                "path": path or "-",
                "version": version or ("detected" if path else "-"),
                "license": spec.license,
                "github_url": spec.github_url,
                "install_hint": spec.install_hint,
                "supports_scan": "YES" if spec.supports_scan else "REF/COMPANION",
                "purpose": spec.purpose,
            }
        )
    return rows


def _read_report(proc, key):
    """Never count a timeout or an incompatible report as a clean run."""
    if proc is None or not proc.stdout.strip():
        raise ValueError("Missing tool report")
    data = json.loads(proc.stdout)
    if key in ("gitleaks", "cve-bin-tool"):
        if not isinstance(data, list) or any(not isinstance(r, dict) for r in data):
            raise ValueError("Expected a JSON list")
        has_rows = bool(data)
    elif key == "checksec":
        if not isinstance(data, dict) or not data or not all(
            isinstance(r, dict) and {"canary", "nx", "pie", "relro"} <= r.keys() for r in data.values()
        ):
            raise ValueError("Unsupported binary report")
        has_rows = True
    else:
        field = "Results" if key == "trivy" else "results"
        if not isinstance(data, dict) or not isinstance(data.get(field), list) or data.get("errors"):
            raise ValueError("Unsupported or incomplete tool report")
        has_rows = bool(data[field])
    if proc.returncode and not (proc.returncode == 1 and has_rows and key in ("osv-scanner", "gitleaks", "cve-bin-tool")):
        raise ValueError("Tool returned an error")
    return data


def _run_trivy(binary: str, target: str) -> List[Finding]:
    proc = _safe_run([binary, "fs", "--format", "json", "--quiet", target], timeout=180)
    data = _read_report(proc, "trivy")
    findings: List[Finding] = []
    for res in data.get("Results", []) or []:
        res_target = str(res.get("Target", target))
        for v in res.get("Vulnerabilities", []) or []:
            vid = str(v.get("VulnerabilityID", "CVE-UNKNOWN"))
            pkg = str(v.get("PkgName", "unknown"))
            ver = str(v.get("InstalledVersion", ""))
            fix = str(v.get("FixedVersion", "See vendor advisory"))
            findings.append(
                Finding(
                    id=f"SAT-EXT-TRIVY-{vid}",
                    title=f"{vid}: {v.get('Title') or pkg} [{pkg} {ver}]",
                    category="Ground-Segment Supply Chain",
                    severity=_map_sev(v.get("Severity", "MEDIUM")),
                    confidence=Confidence.HIGH,
                    module="integration_trivy",
                    target=res_target,
                    location=f"{pkg}=={ver}",
                    description=str(v.get("Description", ""))[:400],
                    evidence=f"trivy matched {vid} on {pkg} {ver} (fixed: {fix})",
                    remediation=f"Upgrade `{pkg}` to `{fix}` and rebuild container/artifact.",
                    standard_ref=f"{vid} / NIST SP 800-53 SI-2",
                    source_tool="trivy",
                )
            )
        for s in res.get("Secrets", []) or []:
            match_val = str(s.get("Match", ""))
            findings.append(
                Finding(
                    id=f"SAT-EXT-TRIVY-SECRET-{s.get('RuleID', 'GENERIC')}",
                    title=f"Secret Detected by Trivy: {s.get('Title', s.get('RuleID', 'secret'))}",
                    category="Cryptographic Failures",
                    severity=_map_sev(s.get("Severity", "HIGH")),
                    confidence=Confidence.HIGH,
                    module="integration_trivy",
                    target=res_target,
                    location=f"line {s.get('StartLine', '?')}",
                    description="Trivy identified potential secret material in source/config files.",
                    evidence=f"redacted={redact_sensitive(match_val)}",
                    remediation="Revoke/rotate credential immediately and move to a secrets manager/HSM.",
                    standard_ref="CWE-798 / NIST SP 800-53 SC-12",
                    source_tool="trivy",
                )
            )
    return findings


def _run_osv_scanner(binary: str, target: str) -> List[Finding]:
    proc = _safe_run([binary, "--format", "json", "-r", target], timeout=180)
    data = _read_report(proc, "osv-scanner")
    findings: List[Finding] = []
    for res in data.get("results", []) or []:
        src = str(res.get("source", {}).get("path", target))
        for pkg_entry in res.get("packages", []) or []:
            pkg = pkg_entry.get("package", {})
            pname = str(pkg.get("name", "unknown"))
            pver = str(pkg.get("version", ""))
            for v in pkg_entry.get("vulnerabilities", []) or []:
                vid = str(v.get("id", "OSV-UNKNOWN"))
                summary = str(v.get("summary") or f"Vulnerability in {pname} {pver}")
                findings.append(
                    Finding(
                        id=f"SAT-EXT-OSV-{vid}",
                        title=f"{vid}: {summary[:100]} [{pname} {pver}]",
                        category="Ground-Segment Supply Chain",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        module="integration_osv_scanner",
                        target=src,
                        location=f"{pname}=={pver}",
                        description=summary[:400],
                        evidence=f"osv-scanner matched {vid} on {pname} {pver}",
                        remediation=f"Upgrade `{pname}` to a patched version per https://osv.dev/vulnerability/{vid}",
                        standard_ref=f"OSV:{vid} / NIST SP 800-53 SI-2",
                        source_tool="osv-scanner",
                    )
                )
    return findings


def _run_cve_bin_tool(binary: str, target: str) -> List[Finding]:
    proc = _safe_run([binary, "-f", "json", "-q", target], timeout=240)
    data = _read_report(proc, "cve-bin-tool")
    findings: List[Finding] = []
    for item in data:
        vid = str(item.get("cve_number", "CVE-UNKNOWN"))
        prod = str(item.get("product", "unknown"))
        ver = str(item.get("version", ""))
        findings.append(
            Finding(
                id=f"SAT-EXT-CVEBIN-{vid}",
                title=f"{vid}: Binary Component Vulnerability ({prod} {ver})",
                category="Memory & Network Stack Security",
                severity=_map_sev(item.get("severity", "HIGH")),
                confidence=Confidence.HIGH,
                module="integration_cve_bin_tool",
                target=str(item.get("paths", target)),
                location=f"{prod} {ver}",
                description=str(item.get("remarks", "Detected inside compiled binary/firmware image."))[:400],
                evidence=f"cve-bin-tool matched {vid} ({prod} {ver})",
                remediation=f"Rebuild firmware/binary using patched `{prod}` release.",
                standard_ref=f"{vid} / NIST SP 800-53 SI-2",
                source_tool="cve-bin-tool",
            )
        )
    return findings


def _run_gitleaks(binary: str, target: str) -> List[Finding]:
    proc = _safe_run(
        [binary, "detect", "--source", target, "--no-git", "--report-format", "json", "--report-path", "-"],
        timeout=120,
    )
    data = _read_report(proc, "gitleaks")
    findings: List[Finding] = []
    for item in data:
        rule_id = str(item.get("RuleID", "secret"))
        secret = str(item.get("Secret", ""))
        findings.append(
            Finding(
                id=f"SAT-EXT-GITLEAKS-{rule_id}",
                title=f"Leaked Secret Detected ({item.get('Description', rule_id)})",
                category="Cryptographic Failures",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                module="integration_gitleaks",
                target=str(item.get("File", target)),
                location=f"line {item.get('StartLine', '?')}",
                description="Gitleaks detected potential credential or private key material.",
                evidence=f"rule={rule_id}, secret={redact_sensitive(secret)}",
                remediation="Revoke credential, purge from history, and move to vault/HSM storage.",
                standard_ref="CWE-798 / NIST SP 800-53 SC-12",
                source_tool="gitleaks",
            )
        )
    return findings


def _run_semgrep(binary: str, target: str) -> List[Finding]:
    proc = _safe_run([binary, "--config", "auto", "--json", "--quiet", target], timeout=240)
    data = _read_report(proc, "semgrep")
    findings: List[Finding] = []
    for item in data.get("results", []) or []:
        check_id = str(item.get("check_id", "semgrep-rule"))
        extra = item.get("extra", {}) or {}
        findings.append(
            Finding(
                id=f"SAT-EXT-SEMGREP-{check_id.split('.')[-1]}",
                title=str(extra.get("message", check_id))[:120],
                category="Firmware Hardening",
                severity=_map_sev(extra.get("severity", "WARNING")),
                confidence=Confidence.HIGH,
                module="integration_semgrep",
                target=str(item.get("path", target)),
                location=f"line {item.get('start', {}).get('line', '?')}",
                description=str(extra.get("message", ""))[:400],
                evidence=f"semgrep rule={check_id}",
                remediation="Review and remediate the flagged static code pattern before flight/ground deployment.",
                standard_ref="NIST SP 800-53 SA-11",
                source_tool="semgrep",
            )
        )
    return findings


def _run_binwalk(binary: str, target: str) -> List[Finding]:
    """Run read-only signature scan (no extraction, avoiding path-traversal risks)."""
    path = Path(target)
    if not path.is_file():
        raise ValueError("A single file is required")
    proc = _safe_run([binary, target], timeout=60)
    if not proc or proc.returncode or not proc.stdout.strip():
        raise ValueError("Missing tool report")
    sig_lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip() and ln.strip()[0].isdigit()]
    if not sig_lines:
        raise ValueError("No recognized signature rows")
    return [
        Finding(
            id="SAT-EXT-BINWALK-SIGNATURES",
            title=f"Firmware Embedded Signatures Discovered ({len(sig_lines)} entries)",
            category="Boot & Firmware Integrity",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            module="integration_binwalk",
            target=target,
            location="binary image",
            description=(
                "Binwalk signature analysis (read-only mode) identified embedded filesystems, kernels, "
                "or compressed sections inside the target binary. Review contents with `unblob` in an isolated sandbox."
            ),
            evidence="; ".join(sig_lines[:5]),
            remediation="Verify firmware image signing, encryption, and absence of unneeded debug/filesystem artifacts.",
            standard_ref="NIST SP 800-193",
            source_tool="binwalk",
        )
    ]


def _run_checksec(binary: str, target: str) -> List[Finding]:
    path = Path(target)
    if not path.is_file():
        raise ValueError("A single file is required")
    proc = _safe_run([binary, "--output=json", f"--file={target}"], timeout=30)
    data = _read_report(proc, "checksec")
    findings: List[Finding] = []
    if isinstance(data, dict):
        for bin_path, props in data.items():
            if not isinstance(props, dict):
                continue
            weak = []
            if str(props.get("canary", "")).lower().startswith("no"):
                weak.append("No Stack Canary")
            if str(props.get("nx", "")).lower().startswith("nx disabled"):
                weak.append("NX Disabled")
            if str(props.get("pie", "")).lower().startswith("no pie"):
                weak.append("No PIE")
            if str(props.get("relro", "")).lower().startswith("no relro"):
                weak.append("No RELRO")
            if weak:
                findings.append(
                    Finding(
                        id="SAT-FW-CHECKSEC-WEAK",
                        title="ELF Binary Missing Standard Memory-Hardening Mitigations",
                        category="Firmware Hardening",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        module="integration_checksec",
                        target=str(bin_path),
                        location="ELF headers",
                        description="Checksec reported missing compile-time binary exploit mitigations.",
                        evidence=", ".join(weak),
                        remediation="Recompile flight/ground executables with `-fstack-protector-strong -pie -fPIE -Wl,-z,relro,-z,now` where supported by the target RTOS/OS.",
                        standard_ref="NIST SP 800-53 SI-16",
                        source_tool="checksec",
                    )
                )
    return findings


ADAPTER_RUNNERS: Dict[str, Callable[[str, str], List[Finding]]] = {
    "trivy": _run_trivy,
    "osv-scanner": _run_osv_scanner,
    "cve-bin-tool": _run_cve_bin_tool,
    "gitleaks": _run_gitleaks,
    "semgrep": _run_semgrep,
    "binwalk": _run_binwalk,
    "checksec": _run_checksec,
}


def run_integrations(
    target: str,
    requested: List[str],
) -> Tuple[List[Finding], List[str], List[str]]:
    """Run requested installed open-source adapters.

    Returns (findings, executed_tools, notes).
    """
    findings: List[Finding] = []
    executed: List[str] = []
    notes: List[str] = []

    if not requested:
        return findings, executed, notes

    if "auto" in requested:
        to_run = list(ADAPTER_RUNNERS.keys())
    else:
        to_run = [k.strip().lower() for k in requested if k.strip()]

    for key in to_run:
        runner = ADAPTER_RUNNERS.get(key)
        if runner is None:
            notes.append(f"Unknown integration skipped: '{key}'")
            continue
        binary = shutil.which(key)
        if not binary:
            notes.append(f"Integration '{key}' not installed locally (run `satvuln doctor` for install command).")
            continue
        try:
            tool_findings = runner(binary, target)
        except (ValueError, AttributeError, TypeError, KeyError, RecursionError, OSError):
            notes.append(f"Integration '{key}' unassessed. Check the target, tool version and report format.")
            continue
        findings.extend(tool_findings)
        executed.append(key)
        notes.append(f"Integration '{key}' completed: {len(tool_findings)} finding(s).")

    return findings, executed, notes
