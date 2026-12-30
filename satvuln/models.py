"""Core data models for SatVulnScan."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum

from typing import Any, Dict, List, Optional

from satvuln import __version__


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def factor(self) -> float:
        return {
            Confidence.HIGH: 1.0,
            Confidence.MEDIUM: 0.75,
            Confidence.LOW: 0.45,
        }[self]


@dataclass
class Finding:
    id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    module: str
    target: str
    description: str
    evidence: str
    remediation: str
    standard_ref: str = ""
    location: str = ""
    sparta_id: str = ""
    sparta_tactic: str = ""
    cvss_score: float = 0.0
    source_tool: str = "satvuln-native"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def dedup_key(self) -> str:
        return f"{self.module}|{self.id}|{self.target}|{self.location}"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        return data


@dataclass
class ScanMetadata:
    target_path: str
    scan_time_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    scanner_version: str = __version__
    modules_executed: List[str] = field(default_factory=list)
    integrations_executed: List[str] = field(default_factory=list)
    integrations_unassessed: List[str] = field(default_factory=list)
    live_cve_enabled: bool = False
    files_inspected: int = 0
    bytes_inspected: int = 0
    duration_ms: float = 0.0
    notes: List[str] = field(default_factory=list)
    min_severity: str = "INFO"
    files_seen: int = 0
    files_skipped: int = 0
    files_partial: int = 0
    captures_unassessed: int = 0
    files_unassessed: int = 0
    findings_hidden: int = 0
    mission_checks: List[Dict[str, Any]] = field(default_factory=list)
    module_files: Dict[str, int] = field(default_factory=dict)
    synthetic: bool = False


@dataclass
class ScanResult:
    metadata: ScanMetadata
    findings: List[Finding] = field(default_factory=list)
    risk_score: int = 0
    risk_rating: str = "LOW"
    severity_counts: Dict[str, int] = field(default_factory=dict)
    category_counts: Dict[str, int] = field(default_factory=dict)
    module_counts: Dict[str, int] = field(default_factory=dict)
    segment_matrix: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metadata": asdict(self.metadata),
            "summary": {
                "total_findings": len(self.findings),
                "risk_score": self.risk_score,
                "risk_rating": self.risk_rating,
                "severity_counts": self.severity_counts,
                "category_counts": self.category_counts,
                "module_counts": self.module_counts,
                "segment_matrix": self.segment_matrix,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


def redact_sensitive(value: str, visible_prefix: int = 4, visible_suffix: int = 2) -> str:
    """Safely redact potential secret strings in evidence output."""
    cleaned = value.strip()
    if len(cleaned) <= visible_prefix + visible_suffix + 2:
        return "*" * max(len(cleaned), 6)
    return f"{cleaned[:visible_prefix]}...{cleaned[-visible_suffix:]} (len={len(cleaned)})"


def parse_semver(version_str: str) -> Optional[tuple[int, int, int]]:
    """Parse common version formats like 'v2.4.1', '3.0', '1.2.3-rc1' into a 3-tuple."""
    import re

    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", version_str)
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3) or 0)
    return (major, minor, patch)
