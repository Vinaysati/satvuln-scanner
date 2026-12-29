"""White-box Flight Software (FSW) & Ground-Control Static Code & AST Bug-Discovery Auditor.

Helps aerospace engineers and security auditors discover previously unknown (0-day)
implementation flaws in owned/authorized C/C++ flight software (cFS, F', RTOS apps)
and Python ground-station automation before flight or deployment.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import List, Tuple

from satvuln.models import Confidence, Finding, Severity

MODULE_NAME = "fsw_sast"

C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".hpp"}
PY_EXTENSIONS = {".py"}
SAST_EXTENSIONS = C_EXTENSIONS | PY_EXTENSIONS

# C/C++ Flight Software bug patterns
C_UNSAFE_MEM_RE = re.compile(r"\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\(")
C_CMD_EXEC_RE = re.compile(r"\b(system|popen|execl|execlp|execvp)\s*\(")
C_FORMAT_VAR_RE = re.compile(r"\b(?:printf|fprintf|snprintf|syslog)\s*\(\s*(?:[^\"'\n,]+,\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\)")
C_MEMCPY_RE = re.compile(r"\bmemcpy\s*\(\s*([^,]+),\s*([^,]+),\s*([^)]+)\)")
C_HARDCODED_KEY_RE = re.compile(
    r"(?i)(?:uint8_t|unsigned\s+char|const\s+char)\s+\w*(?:aes|hmac|sdls|master|ground|auth)_?key\w*\s*(?:\[[^\]]*\])?\s*=\s*(?:\{[^}]{8,}\}|\"[^\"]{8,}\")"
)


def _scan_c_source(text: str, target: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = text.splitlines()

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue

        m_unsafe = C_UNSAFE_MEM_RE.search(stripped)
        if m_unsafe:
            fn = m_unsafe.group(1)
            findings.append(
                Finding(
                    id="SAT-SAST-C-UNBOUNDED-COPY",
                    title=f"Unbounded C Buffer/String Operation (`{fn}`)",
                    category="Memory & Network Stack Security",
                    severity=Severity.HIGH if fn == "gets" else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description=(
                        f"Call to `{fn}()` performs unbounded memory/string writes and is a primary "
                        "root cause of stack/heap buffer overflows in telemetry/command handlers."
                    ),
                    evidence=stripped[:120],
                    remediation=f"Replace `{fn}()` with bounded alternatives (`snprintf`, `strncpy` with explicit NUL, or `memcpy` with verified length).",
                    standard_ref="CWE-120 / NASA-STD-8739.8",
                )
            )

        m_cmd = C_CMD_EXEC_RE.search(stripped)
        if m_cmd:
            fn = m_cmd.group(1)
            findings.append(
                Finding(
                    id="SAT-SAST-C-CMD-EXEC",
                    title=f"OS Command Execution Sink in Flight/Ground C Code (`{fn}`)",
                    category="Execution & Command Injection",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description=f"Invocation of `{fn}()` introduces shell/process execution risk if influenced by external telemetry or ground inputs.",
                    evidence=stripped[:120],
                    remediation="Remove shell execution from flight software or use strict allow-listed `execve` without shell expansion.",
                    standard_ref="CWE-78 / NIST SP 800-53 SI-10",
                )
            )

        m_memcpy = C_MEMCPY_RE.search(stripped)
        if m_memcpy:
            len_expr = m_memcpy.group(3).strip()
            # Flag memcpy where length looks like a packet/header field without sizeof() guard on the same line
            if any(tok in len_expr.lower() for tok in ("len", "size", "cnt", "count", "hdr", "pkt")) and "sizeof" not in len_expr.lower():
                context_window = "\n".join(lines[max(0, line_no - 4) : line_no]).lower()
                if "if" not in context_window and "min(" not in context_window and "<=" not in context_window:
                    findings.append(
                        Finding(
                            id="SAT-SAST-C-UNCHECKED-MEMCPY",
                            title="Unvalidated Length Expression in `memcpy()` (Potential Packet Overflow)",
                            category="Memory & Network Stack Security",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM,
                            module=MODULE_NAME,
                            target=target,
                            location=f"line {line_no}",
                            description=(
                                "Detected `memcpy()` using a variable length expression without an obvious preceding bounds check. "
                                "In CCSDS/telecommand parsers, unchecked packet length fields lead to memory corruption."
                            ),
                            evidence=stripped[:120],
                            remediation="Validate `len <= sizeof(dst)` and `len <= available_input_bytes` before calling `memcpy()`.",
                            standard_ref="CWE-120 / CWE-787 / NASA-STD-8739.8",
                        )
                    )

        m_fmt = C_FORMAT_VAR_RE.search(stripped)
        if m_fmt:
            findings.append(
                Finding(
                    id="SAT-SAST-C-FORMAT-STRING",
                    title="Potential Format-String Vulnerability (Non-Literal Format Argument)",
                    category="Memory & Network Stack Security",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.LOW,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description="Formatting call appears to pass a variable directly as the format string.",
                    evidence=stripped[:120],
                    remediation="Always pass a string literal format specifier (e.g., `printf(\"%s\", msg)`).",
                    standard_ref="CWE-134",
                )
            )

        if C_HARDCODED_KEY_RE.search(stripped):
            findings.append(
                Finding(
                    id="SAT-SAST-C-HARDCODED-KEY",
                    title="Hardcoded Cryptographic Key Array in C/C++ Flight Source",
                    category="Cryptographic Failures",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description="Cryptographic key material is statically compiled into C/C++ source code.",
                    evidence="static key array declaration detected (value omitted)",
                    remediation="Provision keys into hardware OTP/HSM/secure-element at integration time; never commit keys to source.",
                    standard_ref="CWE-798 / NIST SP 800-53 SC-12",
                )
            )

    return findings


def _scan_python_ast(text: str, target: str) -> List[Finding]:
    """Use Python's real AST parser to catch dangerous sinks without comment false positives."""
    findings: List[Finding] = []
    tree = ast.parse(text)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)

        # Resolve dotted function name (e.g. yaml.load, subprocess.run, pickle.loads)
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            func_name = f"{node.func.value.id}.{node.func.attr}"

        if func_name in ("eval", "exec"):
            findings.append(
                Finding(
                    id="SAT-SAST-PY-CODE-EVAL",
                    title=f"Dynamic Code Execution (`{func_name}`)",
                    category="Execution & Command Injection",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {lineno}",
                    description=f"Use of `{func_name}()` can execute arbitrary code if reached by untrusted telemetry or config data.",
                    evidence=f"AST Call `{func_name}()` at line {lineno}",
                    remediation=f"Remove `{func_name}()`; use `ast.literal_eval()` or explicit command dispatch tables.",
                    standard_ref="CWE-95 / NIST SP 800-53 SI-10",
                )
            )

        elif func_name in ("pickle.loads", "pickle.load", "marshal.loads"):
            findings.append(
                Finding(
                    id="SAT-SAST-PY-UNSAFE-DESER",
                    title=f"Unsafe Binary Deserialization (`{func_name}`)",
                    category="Input Validation & Deserialization",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {lineno}",
                    description=f"`{func_name}()` allows arbitrary code execution when deserializing untrusted telemetry/IPC payloads.",
                    evidence=f"AST Call `{func_name}()` at line {lineno}",
                    remediation="Replace with JSON, Protobuf, or authenticated CCSDS/CBOR schemas.",
                    standard_ref="CWE-502 / NIST SP 800-53 SI-10",
                )
            )

        elif func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader"
                and isinstance(kw.value, ast.Attribute)
                and "Safe" in kw.value.attr
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append(
                    Finding(
                        id="SAT-SAST-PY-YAML-UNSAFE",
                        title="Unsafe `yaml.load()` Without SafeLoader",
                        category="Input Validation & Deserialization",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        module=MODULE_NAME,
                        target=target,
                        location=f"line {lineno}",
                        description="Calling `yaml.load()` without `SafeLoader` enables object instantiation attacks on mission configs.",
                        evidence=f"AST Call `yaml.load()` without SafeLoader at line {lineno}",
                        remediation="Use `yaml.safe_load()` exclusively.",
                        standard_ref="CWE-502",
                    )
                )

        elif func_name in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "os.system"):
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if func_name == "os.system" or shell_true:
                findings.append(
                    Finding(
                        id="SAT-SAST-PY-SHELL-EXEC",
                        title=f"Shell Command Execution (`{func_name}`)",
                        category="Execution & Command Injection",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        module=MODULE_NAME,
                        target=target,
                        location=f"line {lineno}",
                        description="Executing commands through a shell risks command injection if arguments include external strings.",
                        evidence=f"AST Call `{func_name}` (shell=True) at line {lineno}",
                        remediation="Pass an argument list with `shell=False` and validate inputs strictly.",
                        standard_ref="CWE-78 / NIST SP 800-53 SI-10",
                    )
                )

        elif func_name in ("requests.get", "requests.post", "requests.put", "requests.request"):
            verify_false = any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            )
            if verify_false:
                findings.append(
                    Finding(
                        id="SAT-SAST-PY-TLS-VERIFY-OFF",
                        title="TLS Certificate Verification Disabled (`verify=False`)",
                        category="Cryptographic Failures",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        module=MODULE_NAME,
                        target=target,
                        location=f"line {lineno}",
                        description="Disabling TLS verification in ground-segment API clients exposes links to interception.",
                        evidence=f"AST Call `{func_name}(..., verify=False)` at line {lineno}",
                        remediation="Remove `verify=False` and pin the mission CA bundle path.",
                        standard_ref="CWE-295 / NIST SP 800-53 SC-13",
                    )
                )

    return findings


def scan_fsw_source(file_path: Path, max_bytes: int = 2 * 1024 * 1024) -> Tuple[List[Finding], int]:
    """Run white-box static analysis on C/C++ or Python flight/ground source code."""
    try:
        with file_path.open("rb") as stream:
            raw = stream.read(max_bytes)
        text = raw.decode("utf-8-sig")
    except (OSError, UnicodeError):
        return [], 0

    suffix = file_path.suffix.lower()
    target = str(file_path)
    if suffix in C_EXTENSIONS:
        return _scan_c_source(text, target), len(raw)
    if suffix in PY_EXTENSIONS:
        try:
            return _scan_python_ast(text, target), len(raw)
        except (SyntaxError, ValueError, RecursionError):
            return [], 0
    return [], len(raw)
