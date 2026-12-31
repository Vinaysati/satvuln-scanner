"""Compare local lab measurements with a declared mission baseline.

No external tool execution, networking or resolution of paths from input.
Results describe the supplied records only. Never include raw values in findings.
"""
from __future__ import annotations

import json
import re
from datetime import date, timedelta
from math import isfinite

from satvuln.models import Confidence, Finding, Severity
from .rf_config_audit import _tle_checksum_valid
from .supply_chain import _invalid_constant, _unique_object

FORMAT = "satvuln-assurance-1"
LIMIT = 2 * 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError("Invalid or incomplete mission records")


def text(value):
    require(isinstance(value, str) and 0 < len(value) <= 512 and value == value.strip())
    return value


def rows(value):
    require(isinstance(value, list) and 0 < len(value) <= 10000)
    return value


def integer(value):
    require(type(value) is int and 0 <= value <= 2**63 - 1)
    return value


def number(value):
    require(type(value) in (int, float) and isfinite(value) and value >= 0)
    return value


def flag(value):
    require(type(value) is bool)
    return value


def digest(value):
    require(re.fullmatch(r"[a-fA-F0-9]{64}", text(value)))
    return value.lower()


def firmware(data):
    expected = digest(data["approved_sha256"])
    return sum(digest(data[k]) != expected for k in ("image_sha256", "analysis_sha256"))


def hardware(data):
    limit = number(data["recovery_limit_ms"])
    return sum(flag(row["debug_enabled"]) + (number(row["recovery_ms"]) > limit)
               for row in rows(data["trials"]))


def apid(data):
    def assignments(key):
        result = []
        for row in rows(data[key]):
            ident = integer(row["apid"])
            require(ident < 2047)
            result.append((ident, text(row["handler"])))
        return result
    expected, actual = assignments("approved"), assignments("observed")
    duplicate = sum(len(items) - len({ident for ident, _ in items}) for items in (expected, actual))
    return duplicate + len(set(expected) ^ set(actual))


def source(data):
    # Count unresolved errors/warnings in a supplied SARIF export. A run without
    # successful execution evidence cannot establish a clean build.
    issues = 0
    require(data["version"] == "2.1.0")
    for run in rows(data["runs"]):
        for invocation in rows(run["invocations"]):
            require(flag(invocation["executionSuccessful"]))
        require(isinstance(run["results"], list))
        for result in run["results"]:
            require(isinstance(result, dict))
            level = result.get("level", "warning")
            require(level in ("none", "note", "warning", "error"))
            issues += level in ("error", "warning")
    return issues


def dictionary(data):
    entries = []
    mismatches = int(text(data["approved_revision"]) != text(data["revision"]))
    for row in rows(data["commands"]):
        code = integer(row["apid"])
        require(code < 2047)
        entries.append((code, integer(row["id"])))
        mismatches += integer(row["min_bytes"]) > integer(row["max_bytes"])
    return mismatches + len(entries) - len(set(entries))


def frames(data):
    issues = 0
    for row in rows(data):
        require(row["protocol"] in ("AX.25", "CCSDS"))
        issues += integer(row["expected_bytes"]) != integer(row["observed_bytes"])
        issues += not flag(row["integrity_ok"])
    return issues


def commands(data):
    issues = 0
    for event in rows(data):
        accepted = flag(event["accepted"])
        authorized = flag(event["authorized"])
        logged = flag(event["logged"])
        issues += (accepted and not authorized) or not logged
    return issues


def keys(data):
    on = date.fromisoformat(text(data["as_of"]))
    issues = 0
    for row in rows(data["records"]):
        require(isinstance(row, dict) and set(row) == {"valid_from", "expires", "revoked", "authentication_required"})
        start = date.fromisoformat(text(row["valid_from"]))
        end = date.fromisoformat(text(row["expires"]))
        require(start < end)
        issues += flag(row["revoked"]) + (not flag(row["authentication_required"])) + (not start <= on < end)
    return issues


def freshness(data):
    # Inputs contain monotonically increasing, unwrapped counters in acceptance order.
    last = {}
    issues = 0
    limit = number(data["max_age_ms"])
    for row in rows(data["accepted"]):
        stream = text(row["session"])
        counter = integer(row["counter"])
        issues += number(row["age_ms"]) > limit
        issues += counter <= last.get(stream, -1)
        last[stream] = max(last.get(stream, -1), counter)
    return issues


def channel(data):
    latency, loss = number(data["latency_limit_ms"]), number(data["loss_limit_percent"])
    require(loss <= 100)
    issues = 0
    for row in rows(data["measurements"]):
        sent, received = integer(row["sent"]), integer(row["received"])
        require(0 < sent and received <= sent)
        issues += 100 * (sent - received) > loss * sent
        issues += number(row["latency_ms"]) > latency
    return issues


def client(data):
    return (int(text(data["approved_version"]) != text(data["installed_version"])) +
            int(digest(data["approved_sha256"]) != digest(data["installed_sha256"])))


def api(spec):
    """Check effective declared auth for OpenAPI 3 HTTP operations."""
    require(re.fullmatch(r"3[.]\d+[.]\d+", text(spec["openapi"])) and isinstance(spec["paths"], dict))
    schemes = spec.get("components", {}).get("securitySchemes", {})
    require(isinstance(schemes, dict))
    count = issues = 0
    for path in spec["paths"].values():
        require(isinstance(path, dict) and "$ref" not in path)
        for verb, op in path.items():
            if verb not in ("get", "put", "post", "delete", "patch", "head", "options", "trace"):
                continue
            count += 1
            require(isinstance(op, dict) and "$ref" not in op)
            security = op.get("security", spec.get("security", []))
            require(isinstance(security, list))
            gap = not security
            for option in security:
                require(isinstance(option, dict))
                # An empty alternative allows anonymous access under OpenAPI.
                gap |= not option
                for name, scopes in option.items():
                    require(isinstance(scopes, list))
                    scheme = schemes.get(name)
                    if scheme is None:
                        gap = True
                    else:
                        require(isinstance(scheme, dict) and "$ref" not in scheme)
                        kind = scheme.get("type")
                        require(kind in ("apiKey", "http", "oauth2", "openIdConnect", "mutualTLS"))
                        if kind == "http":
                            text(scheme["scheme"])
                        if kind == "apiKey":
                            text(scheme["name"])
                            require(scheme["in"] in ("header", "cookie", "query"))
            issues += gap
    require(count)
    return issues


def orbit_fields(data):
    line1, line2 = data["line1"], data["line2"]
    for i, line in enumerate((line1, line2), 1):
        require(isinstance(line, str) and line.isascii() and len(line) == 69 and line.startswith(f"{i} "))
    raw = line1[18:32]
    require(re.fullmatch(r"[0-9]{5}[.][0-9]{8}", raw))
    year = int(raw[:2])
    year += 1900 if year >= 57 else 2000
    day = int(raw[2:5])
    epoch = date(year, 1, 1) + timedelta(days=day - 1)
    require(day > 0 and epoch.year == year)
    age = (date.fromisoformat(text(data["as_of"])) - epoch).days
    limit = integer(data["max_age_days"])
    expected = text(data["catalog_id"])
    require(re.fullmatch("[A-Z0-9]{5}", expected))
    return sum([not _tle_checksum_valid(line1), not _tle_checksum_valid(line2),
                line1[2:7] != expected, line2[2:7] != expected, not 0 <= age <= limit])


def orbit(data):
    return orbit_fields(data) + int(text(data["source"]) != text(data["approved_source"]))


def network(data):
    def flows(key):
        result = set()
        for row in rows(data[key]):
            port = integer(row["port"])
            require(1 <= port <= 65535 and row["transport"] in ("tcp", "udp"))
            result.add((text(row["from"]), text(row["to"]), row["transport"], port))
        return result
    return len(flows("observed") - flows("allowed"))


def inventory(data):
    def components(key):
        result = set()
        for row in rows(data[key]):
            result.add((text(row["name"]), text(row["version"]), digest(row["sha256"])))
        return result
    return len(components("approved") ^ components("installed"))


CHECKS = {
    "space": ("firmware", (firmware, hardware, apid, source, dictionary)),
    "link": ("protocol", (frames, commands, keys, freshness, channel)),
    "ground": ("ground", (client, api, orbit, network, inventory)),
}
REASONS = {
    "firmware": "Image or analysis digest differs from the approved build",
    "hardware": "Debug state or recovery outside lab policy",
    "apid": "Duplicate or inconsistent handler mapping",
    "source": "SARIF warnings or errors present",
    "dictionary": "Command dictionary or mapping differs from policy",
    "frames": "Recorded frame result outside policy",
    "commands": "Unauthorized acceptance or missing audit record",
    "keys": "Authentication or key lifecycle outside policy",
    "freshness": "Stale or non-increasing accepted event",
    "channel": "Loss or latency exceeds the channel budget",
    "client": "Installed version or digest differs from baseline",
    "api": "API declaration or recorded access outside policy",
    "orbit": "Orbital record failed integrity, source or freshness checks",
    "network": "Observed flow outside the approved zone matrix",
    "inventory": "Installed components differ from approved inventory",
}


def assess(path, enabled):
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT)
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    require(isinstance(data, dict) and data.get("format") == FORMAT)
    sections = data.get("segments")
    require(isinstance(sections, dict) and sections and set(sections) <= set(CHECKS))
    outcomes, findings = [], []
    for segment, payload in sections.items():
        module, checks = CHECKS[segment]
        if module not in enabled:
            continue
        require(isinstance(payload, dict) and set(payload) <= {fn.__name__ for fn in checks})
        for check in checks:
            name = check.__name__
            try:
                count = check(payload[name])
            except (KeyError, ValueError, TypeError, AttributeError, OverflowError, RecursionError):
                count = None
            row, gap = outcome(path, segment, module, name, count)
            outcomes.append(row)
            if gap:
                findings.append(gap)
    return outcomes, findings, len(raw), flag(data.get("synthetic", False))


def outcome(path, segment, module, name, count):
    status = "UNASSESSED" if count is None else "GAP" if count else "MATCH"
    row = dict(segment=segment, control=name, status=status, differences=count)
    if not count:
        return row, None
    return row, Finding(
        id="SAT-LAB-" + name.upper(), module=module, title=REASONS[name],
        target=str(path), location=f"segments.{segment}.{name}",
        category="Mission policy comparison", severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM, sparta_id="N/A", sparta_tactic="Policy review",
        evidence=f"{count} difference(s) in supplied records",
        description="This comparison uses the policy and measurements in the same local file.",
        remediation="Reconcile with an independently approved baseline and the original lab logs.",
        metadata={"control": name, "differences": count})
