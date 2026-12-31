"""Read a bounded offline mission evidence archive. Never extract or run members."""
from __future__ import annotations

from collections import Counter
import csv
import hashlib
import io
import json
import re
import stat
import struct
import zipfile
import zlib

from . import assurance as a

FORMAT = "satvuln-evidence-1"
MIB = 1024 * 1024
INPUTS = {
    "firmware": ("firmware.bin", "analysis.json"),
    "hardware": ("hardware.csv",),
    "apid": ("handlers.csv",),
    "source": ("source.sarif",),
    "dictionary": ("dictionary.json",),
    "frames": ("frames.csv",),
    "commands": ("commands.csv",),
    "keys": ("keys.json",),
    "freshness": ("accepted.csv",),
    "channel": ("channel.csv",),
    "client": ("client.bin", "client.json"),
    "api": ("openapi.json", "access.csv"),
    "orbit": ("orbit.tle", "provenance.json"),
    "network": ("flows.csv",),
    "inventory": ("bom.json",),
}
ALLOWED = {"policy.json"} | {item for files in INPUTS.values() for item in files}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse(raw):
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=a._unique_object,
                      parse_constant=a._invalid_constant)


def boolean(value):
    a.require(value in ("true", "false"))
    return value == "true"


def uint(value):
    a.require(re.fullmatch("[0-9]{1,19}", value))
    return a.integer(int(value))


def decimal(value):
    a.require(re.fullmatch(r"[0-9]{1,16}([.][0-9]{1,9})?", value))
    return a.number(float(value))


def table(raw, **schema):
    reader = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    header = next(reader, [])
    a.require(len(header) == len(schema) and set(header) == set(schema))
    records = []
    for values in reader:
        a.require(len(values) == len(header) and len(records) < 10000)
        records.append({k: schema[k](v) for k, v in zip(header, values)})
    return a.rows(records)


def components(bom):
    """Read a CycloneDX inventory, including nested components."""
    a.require(bom["bomFormat"] == "CycloneDX")
    pending = list(a.rows(bom["components"]))
    installed = []
    seen = set()
    while pending:
        item = pending.pop()
        identity = (a.text(item["name"]), a.text(item["version"]))
        a.require(identity not in seen)
        seen.add(identity)
        hashes = [a.digest(h["content"]) for h in a.rows(item["hashes"]) if h["alg"] == "SHA-256"]
        a.require(len(hashes) == 1)
        installed.append(dict(name=identity[0], version=identity[1], sha256=hashes[0]))
        children = item.get("components", [])
        a.require(isinstance(children, list) and len(pending) + len(installed) + len(children) <= 10000)
        pending.extend(children)
    return installed


def access(spec, raw):
    # Compare recorded decisions with logged authorization and declared policy.
    events = table(raw, authorized=boolean, accepted=boolean, logged=boolean, tls_verified=boolean)
    return a.api(spec) + a.commands(events) + sum(not row["tls_verified"] for row in events)


def check_record(name, policy, files):
    first = files[INPUTS[name][0]]
    if name == "firmware":
        report = parse(files["analysis.json"])
        a.require(report["tool"] in ("Ghidra", "IDA Pro") and a.flag(report["completed"]))
        return a.firmware(dict(approved_sha256=policy["firmware_sha256"], image_sha256=sha(first),
                               analysis_sha256=report["image_sha256"]))
    if name == "hardware":
        trials = table(first, debug_enabled=boolean, recovery_ms=decimal, recovered=boolean)
        return a.hardware(dict(recovery_limit_ms=policy["recovery_limit_ms"], trials=trials)) + sum(
            not row["recovered"] for row in trials)
    if name == "apid":
        return a.apid(dict(approved=policy["handlers"], observed=table(first, apid=uint, handler=a.text)))
    if name == "source":
        return a.source(parse(first))
    if name == "dictionary":
        data = parse(first)
        approved = {a.integer(row["apid"]) for row in a.rows(policy["handlers"])}
        return (a.dictionary(dict(approved_revision=policy["revision"], revision=data["revision"],
                                  commands=data["commands"])) +
                sum(row["apid"] not in approved for row in data["commands"]) +
                int(sha(first) != a.digest(policy["dictionary_sha256"])))
    if name == "frames":
        results = table(first, protocol=a.text, expected_bytes=uint, observed_bytes=uint,
                        integrity_ok=boolean, passed=boolean)
        return a.frames(results) + sum(not row["passed"] for row in results)
    if name == "commands":
        return a.commands(table(first, authorized=boolean, accepted=boolean, logged=boolean))
    if name == "keys":
        return a.keys(dict(as_of=policy["as_of"], records=parse(first)))
    if name == "freshness":
        events = table(first, session=a.text, counter=uint, age_ms=decimal)
        # A lone event offers no test of sequence continuity.
        counts = Counter(row["session"] for row in events)
        a.require(min(counts.values()) >= 2)
        return a.freshness(dict(max_age_ms=policy["max_age_ms"], accepted=events))
    if name == "channel":
        runs = table(first, sent=uint, received=uint, latency_ms=decimal)
        return a.channel(dict(measurements=runs, loss_limit_percent=policy["loss_limit_percent"],
                              latency_limit_ms=policy["latency_limit_ms"]))
    if name == "client":
        return a.client(dict(approved_version=policy["client_version"], installed_sha256=sha(first),
                             installed_version=parse(files["client.json"])["version"],
                             approved_sha256=policy["client_sha256"]))
    if name == "api":
        return access(parse(first), files["access.csv"])
    if name == "orbit":
        lines = first.decode("ascii").splitlines()
        a.require(len(lines) == 2)
        return (a.orbit(dict(line1=lines[0], line2=lines[1], source=parse(files["provenance.json"])["source"],
                             catalog_id=policy["catalog_id"], approved_source=policy["approved_source"],
                             max_age_days=policy["max_age_days"], as_of=policy["as_of"])) +
                int(sha(first) != a.digest(policy["tle_sha256"])))
    if name == "network":
        flows = table(first, **{"from": a.text, "to": a.text, "transport": a.text, "port": uint})
        return a.network(dict(allowed=policy["allowed"], observed=flows))
    if name == "inventory":
        approved = a.rows(policy["approved"])
        a.require(len({(r["name"], r["version"]) for r in approved}) == len(approved))
        return a.inventory(dict(approved=approved, installed=components(parse(first))))
    raise ValueError("Unknown control")


def read_members(path):
    from .direct_inputs import INPUTS as direct_inputs
    from .mission_measurements import INPUTS as measured

    names = ALLOWED | {"source.c", "source.cpp"} | {k for group in direct_inputs.values() for k in group}
    names.update(k for group in measured.values() for k in group)
    a.require(path.stat().st_size <= 64 * MIB)
    files = {}
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            a.require(0 < len(members) <= len(names) and sum(m.file_size for m in members) <= 64 * MIB)
            for item in members:
                name = item.filename
                limit = 32 * MIB if name.endswith(".bin") or name == "packages.zip" else a.LIMIT
                a.require(item.orig_filename == name and name in names and name not in files)
                a.require(stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG))
                a.require(not item.flag_bits & 1 and item.file_size <= limit)
                a.require(item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
                with archive.open(item) as stream:
                    files[name] = stream.read(limit + 1)
                a.require(len(files[name]) == item.file_size)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, zlib.error) as exc:
        raise ValueError("Unreadable mission archive") from exc
    return files


def assess_archive(path, enabled, policy_sha256=None):
    from . import direct_inputs as direct, mission_measurements as measured

    files = read_members(path)
    a.require(files.get("policy.json"))
    if policy_sha256 is not None:
        if not re.fullmatch("[a-fA-F0-9]{64}", policy_sha256) or sha(files["policy.json"]) != policy_sha256.lower():
            raise PermissionError("Policy fingerprint does not match the supplied SHA-256.")
    policy = parse(files["policy.json"])
    a.require(isinstance(policy, dict) and policy.get("format") in (FORMAT, direct.FORMAT, measured.FORMAT))
    automatic = policy["format"] != FORMAT
    measures = {}
    inputs = dict(INPUTS)
    if automatic:
        inputs.update(direct.INPUTS)
        measures.update(direct.CHECKS)
    if policy["format"] == measured.FORMAT:
        inputs.update(measured.INPUTS)
        measures.update(measured.CHECKS)
    sections = policy.get("segments")
    a.require(isinstance(sections, dict) and sections and set(sections) <= set(a.CHECKS))
    synthetic = a.flag(policy.get("synthetic"))
    allowed = {"policy.json"}
    for segment in sections:
        a.require(isinstance(sections[segment], dict))
        if automatic and segment == "space":
            name = sections[segment].get("source_file", "source.py")
            a.require(name in ("source.py", "source.c", "source.cpp"))
            inputs["source"] = (name,)
        for check in a.CHECKS[segment][1]:
            allowed.update(inputs[check.__name__])
    a.require(set(files) <= allowed)
    fingerprints = {k: sha(v) for k, v in files.items()}
    outcomes, findings = [], []
    for segment, settings in sections.items():
        module, checks = a.CHECKS[segment]
        if module not in enabled:
            continue
        for check in checks:
            name = check.__name__
            expected = inputs[name]
            measure = measures.get(name)
            metrics, dependency_missing = {}, False
            missing = [k for k in expected if not files.get(k)]
            try:
                if missing:
                    count = None
                elif measure:
                    count, metrics = measure(settings, files)
                else:
                    count = check_record(name, settings, files)
            except ImportError:
                count, dependency_missing = None, True
            except (ValueError, KeyError, IndexError, TypeError, AttributeError, OverflowError,
                    RecursionError, csv.Error, SyntaxError, struct.error):
                count = None
            row, gap = a.outcome(path, segment, module, name, count)
            if gap and measure:
                gap.title = measured.TITLES.get(name, gap.title)
                gap.evidence = f"{count} difference(s) measured from local inputs"
                gap.remediation = "Check the input files against an independently approved policy."
            row["mode"] = "direct" if measure else "records"
            row["measurements"] = metrics
            row["artifacts"] = {k: fingerprints[k] for k in ("policy.json", *expected) if k in files}
            if missing:
                row["detail"] = "Missing or empty " + ", ".join(missing)
            elif dependency_missing:
                row["detail"] = "Install the optional cryptography package for signature verification."
            elif count is None:
                row["detail"] = "Invalid policy or incomplete evidence in " + ", ".join(expected)
            else:
                row["detail"] = ("Check " if count else "Compared ") + ", ".join(expected)
            if measure:
                detail = " · ".join(f"{k}={v}" for k, v in metrics.items())
                row["detail"] = ("Direct · " + row["detail"] + (" · " + detail if detail else ""))[:256]
            outcomes.append(row)
            if gap:
                findings.append(gap)
    return outcomes, findings, path.stat().st_size, synthetic
