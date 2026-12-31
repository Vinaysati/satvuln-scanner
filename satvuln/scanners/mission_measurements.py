"""Offline tests of sampled signals, passive captures, policy and release files."""
from __future__ import annotations

import io
import re
import stat
import zipfile
import zlib

from . import assurance as a
from .direct_inputs import packets
from .mission_archive import parse, sha
from .rf_config_audit import _tle_checksum_valid

FORMAT = "satvuln-inputs-2"
INPUTS = {
    "hardware": ("signals.bin",),
    "frames": ("frame.ax", "telemetry.ccsds"),
    "commands": ("access.json",),
    "orbit": ("orbit.tle", "orbit.sig"),
    "inventory": ("packages.zip",),
}
TITLES = {
    "hardware": "Sampled debug state or recovery time outside policy",
    "frames": "Frame integrity or packet size outside policy",
    "commands": "Offline access rules differ from the approved role matrix",
    "orbit": "TLE signature, identity, age or orbital values outside policy",
    "inventory": "Package contents differ from the approved release",
}


def hardware(policy, files):
    """One sample per byte. Measure from reset release to first ready sample."""
    samples = files["signals.bin"]
    interval = a.integer(policy["sample_period_us"])
    limit = a.number(policy["recovery_limit_ms"])
    a.require(0 < interval <= 1_000_000 and len(samples) >= 3)
    a.require(not samples[0] & 1 and samples[-1] & 1)
    start = None
    ready = False
    trials = late = failures = debug = peak = 0
    for i, value in enumerate(samples):
        a.require(value < 8)
        debug += bool(value & 4)
        if not value & 1:
            a.require(not value & 2)
            failures += start is not None and not ready
            ready, start = False, None
            continue
        if start is None:
            trials += 1
            start = i
        if value & 2 and not ready:
            delay = (i - start) * interval
            peak = max(peak, delay)
            late += delay > limit * 1000
            ready = True
        elif ready and not value & 2:
            failures += 1
            ready = False
    # A trace ending while the final release is still pending is inconclusive.
    a.require(ready and trials)
    return late + failures + int(debug > 0), dict(
        releases=trials, peak_us=peak, late=late, interruptions=failures, debug_samples=debug)


def _fcs(raw):
    """AX.25 CRC-16/X-25 over an already delimited, unstuffed capture."""
    value = 0xffff
    for byte in raw:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0x8408 if value & 1 else 0)
    return value ^ 0xffff


def frames(policy, files):
    raw = files["frame.ax"]
    # Only the two-address UI profile with a trailing little-endian FCS.
    a.require(18 <= len(raw) <= 274 and not raw[6] & 1 and raw[13] & 1)
    a.require(raw[14:16] == b"\x03\xf0")
    for offset in (0, 7):
        name = raw[offset:offset+6]
        a.require(all(not b & 1 for b in name))
        a.require(re.fullmatch(rb"[A-Z0-9]+ *", bytes(b >> 1 for b in name)))
        a.require(raw[offset+6] & 0x60 == 0x60)
    valid = _fcs(raw[:-2]) == int.from_bytes(raw[-2:], "little")
    records = packets(files)
    limit = a.integer(policy["max_packet_bytes"])
    a.require(7 <= limit <= 65542)
    oversize = sum(row["frame_len"] > limit for row in records)
    return int(not valid) + oversize, dict(ax_bytes=len(raw), fcs_ok=int(valid),
                                           ccsds_packets=len(records), oversize=oversize)


def commands(policy, files):
    """Evaluate a local allowlist for every declared role and operation."""
    expected = policy["role_matrix"]
    rules = parse(files["access.json"])
    actual = rules["roles"]
    actions = a.rows(policy["operations"])
    a.require(0 < len(actions) <= 256 and len({a.text(v) for v in actions}) == len(actions))
    for matrix in (expected, actual):
        a.require(isinstance(matrix, dict) and 0 < len(matrix) <= 128)
        for role, grants in matrix.items():
            a.text(role)
            a.require(isinstance(grants, list) and len(grants) <= 256)
            a.require(len({a.text(g) for g in grants}) == len(grants))
    a.require(all(set(row) <= set(actions) for row in expected.values()))
    default = rules["default"]
    a.require(default in ("allow", "deny"))
    audit = a.flag(rules["audit"])
    tests = excess = missing = 0
    for role in expected.keys() | actual.keys():
        grants, required = set(actual.get(role, [])), set(expected.get(role, []))
        for action in set(actions) | grants:
            tests += 1
            permitted = action in grants or default == "allow"
            excess += permitted and action not in required
            missing += not permitted and action in required
    mismatch = len(expected.keys() ^ actual.keys())
    return excess + missing + mismatch + int(default != "deny") + int(not audit), dict(
        decisions=tests, excess=excess, missing=missing, role_changes=mismatch,
        deny_default=int(default == "deny"), audit_enabled=int(audit))


def orbit(policy, files):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw, signature = files["orbit.tle"], files["orbit.sig"]
    lines = raw.decode("ascii").splitlines()
    a.require(len(lines) == 2 and len(signature) == 64)
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(a.digest(policy["orbit_public_hex"])))
    try:
        public.verify(signature, raw)
        signed = True
    except InvalidSignature:
        signed = False
    first, second = lines
    # The pinned signing key identifies the source in this format.
    basic = a.orbit_fields(dict(line1=first, line2=second, catalog_id=policy["catalog_id"],
                         max_age_days=policy["max_age_days"], as_of=policy["as_of"]))
    a.require(re.fullmatch(r"[0-9]{7}", second[26:33]))
    fields = [second[i:j].strip() for i, j in ((8, 16), (17, 25), (34, 42), (43, 51), (52, 63))]
    a.require(all(re.fullmatch(r"[0-9]+\.[0-9]+", field) for field in fields))
    inc, node, perigee, anomaly, motion = map(float, fields)
    sane = inc <= 180 and max(node, perigee, anomaly) < 360 and 0.05 <= motion <= 20
    digest_ok = sha(raw) == a.digest(policy["tle_sha256"])
    return basic + int(not signed) + int(not sane) + int(not digest_ok), dict(
        signature_verified=int(signed), checksum_count=sum(map(_tle_checksum_valid, lines)),
        digest_ok=int(digest_ok), elements_ok=int(sane), line_or_age_gaps=basic)


def inventory(policy, files):
    """Hash package bytes without extracting, installing or executing them."""
    expected = {}
    for item in a.rows(policy["approved"]):
        filename = a.text(item["file"])
        a.require(filename not in expected and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,191}", filename))
        a.text(item["name"])
        a.text(item["version"])
        expected[filename] = a.digest(item["sha256"])
    actual = {}
    try:
        with zipfile.ZipFile(io.BytesIO(files["packages.zip"])) as bundle:
            entries = bundle.infolist()
            a.require(0 < len(entries) <= 256 and sum(e.file_size for e in entries) <= 32 * 1024**2)
            for e in entries:
                a.require(e.orig_filename == e.filename and e.filename not in actual)
                a.require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,191}", e.filename))
                a.require(stat.S_IFMT(e.external_attr >> 16) in (0, stat.S_IFREG))
                a.require(not e.flag_bits & 1 and 0 < e.file_size)
                a.require(e.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
                actual[e.filename] = sha(bundle.read(e))
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, zlib.error, NotImplementedError) as exc:
        raise ValueError("Invalid package bundle") from exc
    missing = len(expected.keys() - actual.keys())
    extra = len(actual.keys() - expected.keys())
    changed = sum(actual[k] != expected[k] for k in actual.keys() & expected.keys())
    return missing + extra + changed, dict(hashed=len(actual), missing=missing, extra=extra, changed=changed)


CHECKS = {fn.__name__: fn for fn in (hardware, frames, commands, orbit, inventory)}
