"""Curated aerospace, RTOS, flight-software, and ground-segment advisory database."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from satvuln.models import Severity


@dataclass(frozen=True)
class Advisory:
    id: str
    component_aliases: Tuple[str, ...]
    title: str
    affected_below: str
    severity: Severity
    category: str
    description: str
    remediation: str
    standard_ref: str
    min_affected: str = "0.0.0"
    cvss_score: float = 0.0
    cvss_vector: str = ""
    additional_ranges: Tuple[Tuple[str, str], ...] = ()

    @property
    def ranges(self) -> Tuple[Tuple[str, str], ...]:
        return ((self.min_affected, self.affected_below),) + self.additional_ranges

    @property
    def bounds(self) -> str:
        return " or ".join(f"[{low}, {high})" for low, high in self.ranges)

    @property
    def reference(self) -> str:
        return "https://nvd.nist.gov/vuln/detail/" + self.id[4:] if self.id.startswith("SAT-CVE-") else ""


# Strictly curated defensive vulnerability & hardening advisories for aerospace/SATCOM stacks.
# Matching uses normalized component names and semantic version bounds to prevent false positives.
ADVISORIES: Tuple[Advisory, ...] = (
    Advisory(
        id="SAT-CVE-2019-12256",
        component_aliases=("vxworks",),
        min_affected="6.5.0",
        title="Legacy VxWorks IPnet TCP/IP Stack Advisory (URGENT/11 Class)",
        affected_below="7.0.0",
        severity=Severity.CRITICAL,
        category="Memory & Network Stack Security",
        description=(
            "Pre-7.0 VxWorks IPnet networking stacks may be affected by the well-known URGENT/11 "
            "family of TCP/IP parsing defects, creating remote denial-of-service or integrity risks "
            "for ground-connected terminals and embedded spacecraft gateways."
        ),
        remediation=(
            "Upgrade VxWorks to a vendor-patched release (7.x with IPnet security patches), "
            "disable unused network protocols, and isolate management interfaces behind authenticated gateways."
        ),
        standard_ref="CCSDS 350.0-G-3 / NIST SP 800-53 SI-2",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    Advisory(
        id="SAT-CVE-2018-16524",
        component_aliases=("freertos-plus-tcp", "freertos+tcp"),
        title="Outdated FreeRTOS / FreeRTOS+TCP Networking Advisory",
        affected_below="10.0.2",
        severity=Severity.HIGH,
        category="Memory & Network Stack Security",
        description=(
            "Review the bundled FreeRTOS+TCP version and vendor patch history. "
            "A kernel version alone cannot establish applicability."
        ),
        remediation=(
            "Upgrade FreeRTOS kernel and FreeRTOS+TCP to a currently maintained LTS release (10.5+ / 11.x) "
            "and enforce strict packet length validation before parsing."
        ),
        standard_ref="CWE-119 / NIST SP 800-53 SI-2",
        cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ),
    Advisory(
        id="SAT-CVE-2022-3786",
        component_aliases=("openssl", "libssl"),
        title="OpenSSL 3.0 certificate handling advisory",
        affected_below="3.0.7",
        min_affected="3.0.0",
        severity=Severity.HIGH,
        category="Cryptographic Failures",
        description=(
            "The OpenSSL 3.0 release range includes a certificate verification defect. "
            "Check the vendor package for the CVE-2022-3786 fix."
        ),
        remediation=(
            "Use a supported OpenSSL branch with the certificate verification fix."
        ),
        standard_ref="NIST SP 800-53 SC-13 / CWE-787",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    ),
    Advisory(
        id="SAT-CVE-2023-0286",
        component_aliases=("openssl", "libssl"),
        title="OpenSSL X.400 address handling advisory",
        affected_below="1.1.1t",
        min_affected="1.1.1",
        additional_ranges=(("1.0.2", "1.0.2zg"), ("3.0.0", "3.0.8")),
        severity=Severity.HIGH,
        category="Cryptographic Failures",
        description=(
            "Check the installed OpenSSL branch and vendor backports for the X.400 address fix. "
            "Applicability depends on certificate revocation processing."
        ),
        remediation="Move to a supported, patched OpenSSL release and verify the vendor build.",
        standard_ref="OpenSSL security advisory 2023-02-07",
    ),
    Advisory(
        id="SAT-CVE-2021-27138",
        component_aliases=("u-boot", "uboot", "das-uboot"),
        title="Legacy U-Boot FIT Signature Verification Advisory",
        affected_below="2021.4.0",
        severity=Severity.HIGH,
        category="Boot & Firmware Integrity",
        description=(
            "U-Boot versions prior to 2021.04 had improper verification handling in legacy FIT images, "
            "which can weaken secure-boot guarantees on embedded satellite computers and modems."
        ),
        remediation=(
            "Upgrade U-Boot to a maintained release (2023.x+ / 2024.x+), disable legacy unsigned boot formats, "
            "and lock hardware-backed Verified Boot keys."
        ),
        standard_ref="NIST SP 800-193 / CWE-347",
    ),
    Advisory(
        id="SAT-ADV-CFS-LEGACY",
        component_aliases=("nasa-cfs", "cfs", "core-flight-system"),
        title="Legacy NASA cFS Release — Review Telemetry/Command Security Hardening",
        affected_below="6.8.0",
        severity=Severity.MEDIUM,
        category="Flight Software Hardening",
        description=(
            "Older NASA core Flight System (cFS) builds prior to 6.8.0 lack several modern CI/SB/OSAL "
            "robustness fixes and typically rely on external layers for command authentication and encryption."
        ),
        remediation=(
            "Review migration to the latest cFS bundle (Aquila/Draco+ lineage), verify CI/TO command ingestion "
            "validation, and enforce SDLS/authenticated framing upstream of cFS."
        ),
        standard_ref="CCSDS 355.0-B-2 / NASA-STD-8739.8",
    ),
    Advisory(
        id="SAT-ADV-YAMCS-LEGACY",
        component_aliases=("yamcs", "yamcs-server"),
        title="Outdated YAMCS Mission Control Server Baseline",
        affected_below="5.8.0",
        severity=Severity.MEDIUM,
        category="Ground-Segment Hardening",
        description=(
            "YAMCS mission-control releases older than 5.8.0 miss cumulative authentication, RBAC, "
            "dependency security updates, and HTTP API hardening improvements."
        ),
        remediation=(
            "Upgrade YAMCS to the latest 5.x stable release, enable OIDC/LDAP RBAC, disable anonymous "
            "read/command access, and place APIs behind mTLS."
        ),
        standard_ref="NIST SP 800-53 AC-3 / IA-2",
    ),
    Advisory(
        id="SAT-ADV-OPENC3-LEGACY",
        component_aliases=("openc3", "cosmos", "openc3-cosmos"),
        title="Outdated OpenC3 COSMOS Ground Control Suite",
        affected_below="5.12.0",
        severity=Severity.MEDIUM,
        category="Ground-Segment Hardening",
        description=(
            "Earlier OpenC3 COSMOS 5.x versions (prior to 5.12.0) ship older web/API dependencies and "
            "lack subsequent session-management and RBAC hardening patches."
        ),
        remediation=(
            "Update OpenC3 COSMOS to a current release, rotate default admin tokens, enforce HTTPS/WSS, "
            "and restrict telemetry/command microservices to internal VLANs."
        ),
        standard_ref="NIST SP 800-53 AC-6 / SC-8",
    ),
    Advisory(
        id="SAT-ADV-RTEMS-LEGACY",
        component_aliases=("rtems",),
        title="End-of-Support RTEMS Real-Time Operating System Series",
        affected_below="5.1.0",
        severity=Severity.MEDIUM,
        category="RTOS & Firmware Integrity",
        description=(
            "RTEMS branches earlier than 5.1 no longer receive mainstream security or compiler hardening "
            "updates, increasing long-duration mission maintenance risk."
        ),
        remediation=(
            "Plan upgrade to RTEMS 5.3+ or 6.x LTS, enable stack-protection flags (-fstack-protector-strong), "
            "and maintain a signed SBOM for flight builds."
        ),
        standard_ref="ESA ECSS-Q-ST-80C / NIST SP 800-53 SI-2",
    ),
    Advisory(
        id="SAT-CVE-2023-24329",
        component_aliases=("python", "cpython"),
        title="Outdated Python Runtime in Ground-Segment Tooling",
        affected_below="3.11.4",
        min_affected="3.11.0",
        additional_ranges=(("3.7.0", "3.7.17"), ("3.8.0", "3.8.17"),
                           ("3.9.0", "3.9.17"), ("3.10.0", "3.10.12")),
        severity=Severity.MEDIUM,
        category="Ground-Segment Supply Chain",
        description=(
            "The declared Python branch may predate its URL parsing fix. Verify installed patch "
            "level and any vendor backports."
        ),
        remediation=(
            "Upgrade ground-segment Python runtimes to a supported release (3.11.9+ / 3.12+ / 3.13+) "
            "and pin dependencies with hashes."
        ),
        standard_ref="NIST SP 800-53 SI-2",
    ),
    Advisory(
        id="SAT-CVE-2022-40897",
        component_aliases=("setuptools",),
        title="Outdated Python setuptools (Supply-Chain/ReDoS Advisory)",
        affected_below="65.5.1",
        severity=Severity.MEDIUM,
        category="Ground-Segment Supply Chain",
        description=(
            "setuptools versions below 65.5.1 are affected by known parsing issues when processing "
            "untrusted package metadata inside build pipelines."
        ),
        remediation="Upgrade setuptools to 70.x+ in all ground-station CI/CD and mission build containers.",
        standard_ref="NIST SP 800-53 SA-11 / SI-2",
    ),
    Advisory(
        id="SAT-CVE-2023-32681",
        component_aliases=("requests",),
        title="Requests proxy header handling on redirects",
        affected_below="2.31.0",
        min_affected="2.3.0",
        severity=Severity.HIGH,
        category="Ground-Segment Supply Chain",
        description=(
            "requests prior to 2.31.0 may leak Proxy-Authorization headers to unintended hosts on "
            "cross-origin redirects, impacting ground-station API clients."
        ),
        remediation="Upgrade requests to >= 2.32.0 and enforce explicit redirect allow-lists.",
        standard_ref="CWE-200 / NIST SP 800-53 SC-8",
        cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N",
    ),
    Advisory(
        id="SAT-CVE-2024-35195",
        component_aliases=("requests",),
        title="Requests session certificate verification advisory",
        affected_below="2.32.0",
        severity=Severity.MEDIUM,
        category="Cryptographic Failures",
        description=(
            "Requests sessions before 2.32.0 may retain a previous decision to disable certificate verification."
        ),
        remediation="Use a supported Requests release with the 2.32.0 fix or a verified vendor backport.",
        standard_ref="GHSA-9wx4-h78v-vm56",
    ),
    Advisory(
        id="SAT-ADV-CRYPTOGRAPHY-LEGACY",
        component_aliases=("cryptography",),
        title="Outdated Python cryptography Library",
        affected_below="41.0.6",
        severity=Severity.HIGH,
        category="Cryptographic Failures",
        description=(
            "Older cryptography package builds bundle outdated OpenSSL internals or lack fixes "
            "for PKCS/X.509 parsing defects used in signing and key-management pipelines."
        ),
        remediation="Upgrade cryptography to >= 42.0.8 and enable automated dependency scanning.",
        standard_ref="NIST SP 800-53 SC-13",
    ),
    Advisory(
        id="SAT-ADV-BUSYBOX-LEGACY",
        component_aliases=("busybox",),
        title="Legacy BusyBox Embedded Userland Baseline",
        affected_below="1.36.0",
        severity=Severity.HIGH,
        category="Firmware Hardening",
        description=(
            "BusyBox releases older than 1.36.0 have multiple documented applet parsing issues "
            "common in embedded SATCOM routers and terminal firmware."
        ),
        remediation=(
            "Upgrade BusyBox to 1.36.1+, remove unused applets (telnetd, ftpd, httpd) from production builds, "
            "and enforce least-privilege execution."
        ),
        standard_ref="CWE-119 / NIST SP 800-53 CM-7",
    ),
    Advisory(
        id="SAT-ADV-PYYAML-LEGACY",
        component_aliases=("pyyaml",),
        title="Outdated PyYAML Library in Mission Config Tooling",
        affected_below="6.0.1",
        severity=Severity.HIGH,
        category="Input Validation & Deserialization",
        description=(
            "Legacy PyYAML releases (< 6.0.1) increase risk when mission pipelines deserialize "
            "untrusted configuration files without SafeLoader enforcement."
        ),
        remediation="Upgrade PyYAML to >= 6.0.1 and exclusively use yaml.safe_load().",
        standard_ref="CWE-502 / NIST SP 800-53 SI-10",
    ),
)

# Risky exposed network services commonly misconfigured in ground-segment / SDR labs.
RISKY_SDR_SERVICES: Dict[str, Tuple[int, Severity, str]] = {
    "rtl_tcp": (
        1234,
        Severity.HIGH,
        "Unauthenticated RTL-SDR IQ streaming server (rtl_tcp) allows passive interception or contention.",
    ),
    "soapyremote": (
        55132,
        Severity.HIGH,
        "Exposed SoapyRemote SDR server allows remote control of receiver/transmitter hardware without strong auth.",
    ),
    "gnuradio_xmlrpc": (
        8080,
        Severity.HIGH,
        "GNU Radio XML-RPC control interface lacks built-in authentication and encryption.",
    ),
    "rotctld": (
        4533,
        Severity.HIGH,
        "Hamlib rotctld antenna-rotator control daemon has no native authentication; exposure risks antenna slewing.",
    ),
    "rigctld": (
        4532,
        Severity.HIGH,
        "Hamlib rigctld radio-control daemon has no native authentication; exposure risks unauthorized retuning.",
    ),
    "gpredict_predict": (
        1210,
        Severity.MEDIUM,
        "Predict/tracking network interface exposed beyond localhost.",
    ),
    "telnet": (
        23,
        Severity.CRITICAL,
        "Cleartext Telnet management service exposed in ground-station configuration.",
    ),
    "ftp": (
        21,
        Severity.HIGH,
        "Cleartext FTP service exposed for telemetry/firmware transfer.",
    ),
    "tftp": (
        69,
        Severity.HIGH,
        "Unauthenticated TFTP service exposed; commonly abused for firmware/config exposure.",
    ),
    "snmp_v1_v2": (
        161,
        Severity.MEDIUM,
        "Legacy SNMP v1/v2 community-based management lacks strong encryption and authentication.",
    ),
}


def normalize_component_name(name: str) -> str:
    return name.strip().lower().replace("_", "-")


_VERSION = re.compile(r"v?([0-9]{1,9})\.([0-9]{1,9})(?:\.([0-9]{1,9}))?([a-z]{0,2})", re.I)


def _release(version: str, openssl: bool = False) -> Optional[Tuple[int, ...]]:
    """Exact releases only. Keep OpenSSL legacy letter patches in the comparison."""
    m = _VERSION.fullmatch(version.strip().lower())
    if not m:
        return None
    numbers = tuple(int(part or 0) for part in m.groups()[:3])
    suffix = m[4]
    if suffix and (not openssl or not m[3] or numbers[0] != 1 or
                   (len(suffix) == 2 and not suffix.startswith("z"))):
        return None
    return numbers + tuple(ord(ch) for ch in suffix)


def match_advisories(component_name: str, version_str: str) -> List[Advisory]:
    """Return candidate matches. Never interpret a constraint as an installed release."""
    norm = normalize_component_name(component_name)
    openssl = norm in {"openssl", "libssl"}
    parsed = _release(version_str, openssl)
    if parsed is None:
        return []
    matches = []
    for adv in ADVISORIES:
        if norm not in adv.component_aliases:
            continue
        for low, high in adv.ranges:
            lower, upper = _release(low, openssl), _release(high, openssl)
            if lower is not None and upper is not None and lower <= parsed < upper:
                matches.append(adv)
                break
    return matches
