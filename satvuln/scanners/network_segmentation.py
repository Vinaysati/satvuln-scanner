"""Ground-Segment Network Segmentation, Container & Topology Auditor.

Covers Ground Segment pillar:
  - Network segmentation assessment (Docker Compose, Kubernetes, ground VLAN/topology manifests)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

from satvuln.models import Confidence, Finding, Severity

MODULE_NAME = "network_segmentation"

SEG_EXTENSIONS = {".yml", ".yaml", ".json", ".toml", ".conf"}

INTERNAL_DATA_PORTS: Dict[str, str] = {
    "5432": "PostgreSQL Telemetry DB",
    "3306": "MySQL/MariaDB",
    "6379": "Redis Cache/Queue",
    "27017": "MongoDB",
    "9092": "Kafka Telemetry Bus",
    "5672": "RabbitMQ AMQP",
    "1883": "Unencrypted MQTT",
    "9200": "Elasticsearch",
    "2379": "etcd Control Plane",
}


def scan_network_segmentation(file_path: Path) -> Tuple[List[Finding], int]:
    """Audit Docker/K8s/ground-topology files for missing network segmentation and exposed internal buses."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return [], 0

    size_bytes = len(text.encode("utf-8", errors="ignore"))
    low_name = file_path.name.lower()
    low_text = text.lower()
    target = str(file_path)
    findings: List[Finding] = []

    is_compose = "docker-compose" in low_name or ("services:" in low_text and ("image:" in low_text or "ports:" in low_text))
    is_k8s = "apiversion:" in low_text and "kind:" in low_text
    is_topology = "vlan" in low_text or "subnet" in low_text or "segmentation" in low_text or "dmz" in low_text

    if not (is_compose or is_k8s or is_topology):
        return [], size_bytes

    lines = text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # Host network mode breaks container/segment isolation
        if re.search(r"(?i)(?:network_mode\s*:\s*['\"]?host|hostNetwork\s*:\s*true)", stripped):
            findings.append(
                Finding(
                    id="SAT-NET-HOST-NETWORK",
                    title="Host Network Mode Disables Ground-Segment Service Isolation",
                    category="Network Exposure",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description="Sharing the host network namespace bypasses bridge/VLAN segmentation between DMZ web apps and mission-control buses.",
                    evidence=stripped[:100],
                    remediation="Use isolated user-defined bridge/overlay networks with explicit ingress/egress NetworkPolicies.",
                    standard_ref="NIST SP 800-53 SC-7 / CIS Docker Benchmark",
                )
            )

        # Privileged containers in ground station stack
        if re.search(r"(?i)privileged\s*:\s*true", stripped):
            findings.append(
                Finding(
                    id="SAT-NET-PRIVILEGED-CONTAINER",
                    title="Privileged Ground-Segment Container Configured",
                    category="Ground-Segment Hardening",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    module=MODULE_NAME,
                    target=target,
                    location=f"line {line_no}",
                    description="Running ground-control microservices with `privileged: true` grants near-root host access.",
                    evidence=stripped[:80],
                    remediation="Drop `privileged: true` and grant only minimal Linux capabilities if SDR USB passthrough is required.",
                    standard_ref="NIST SP 800-53 CM-7",
                )
            )

        # Exposed internal databases/message buses on 0.0.0.0 or host ports
        for port, svc in INTERNAL_DATA_PORTS.items():
            if re.search(rf"['\"]?(?:0\.0\.0\.0:)?{port}:{port}['\"]?", stripped):
                findings.append(
                    Finding(
                        id=f"SAT-NET-EXPOSED-BUS-{port}",
                        title=f"Internal Ground Data/Message Bus Port Exposed ({svc} :{port})",
                        category="Network Exposure",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        module=MODULE_NAME,
                        target=target,
                        location=f"line {line_no}",
                        description=f"Internal {svc} port {port} is published externally instead of remaining on an internal-only backend network.",
                        evidence=f"published_port={port} ({svc})",
                        remediation="Remove host port publishing or bind strictly to 127.0.0.1 / segregated backend VLAN with mTLS.",
                        standard_ref="NIST SP 800-53 SC-7",
                    )
                )

    # Structured ground topology JSON check (flat VLAN / missing firewall between DMZ & commanding)
    if file_path.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            if data.get("flat_network") is True or data.get("segmentation_enabled") is False:
                findings.append(
                    Finding(
                        id="SAT-NET-FLAT-TOPOLOGY",
                        title="Flat Ground-Station Network Without DMZ / Commanding Segmentation",
                        category="Network Exposure",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        module=MODULE_NAME,
                        target=target,
                        location="network topology",
                        description="Ground-station topology disables segmentation between public/corporate networks and telecommanding systems.",
                        evidence="flat_network/segmentation_enabled check failed",
                        remediation="Enforce strict zone isolation (Corporate -> DMZ -> Mission Control -> Antenna/RF VLAN) with firewall ACLs and jump hosts.",
                        standard_ref="NIST SP 800-53 SC-7(12) / CCSDS 350.0-G-3",
                    )
                )

    return findings, size_bytes
