"""Defensive measurements from inert local inputs. No code execution or radio I/O."""
from __future__ import annotations

import ipaddress
import struct
from collections import Counter
from math import ceil

from . import assurance as a
from .mission_archive import parse, sha, table, uint
from .protocol_audit import _parse_ccsds_packets
from .pcap_audit import _parse_classic_pcap, _extract_ip_transport_payload
from ..rf_capture import compute_psd_spectrum, decode_iq_bytes

FORMAT = "satvuln-inputs-1"
INPUTS = {
    "firmware": ("firmware.bin",),
    "apid": ("routes.json", "telemetry.ccsds"),
    "source": ("source.py",),
    "dictionary": ("dictionary.json", "routes.json"),
    "keys": ("telemetry.ccsds", "telemetry.sig"),
    "freshness": ("telemetry.ccsds", "clock.csv"),
    "channel": ("channel.cu8", "timing.csv"),
    "client": ("client.bin", "settings.json"),
    "api": ("openapi.json",),
    "network": ("network.pcap",),
}


def firmware(policy, files):
    """Measure ELF identity and file-backed load ranges, without loading the image."""
    raw = files["firmware.bin"]
    a.require(raw[:4] == b"\x7fELF" and len(raw) >= 52 and raw[4] in (1, 2)
              and raw[5] in (1, 2) and raw[6] == 1)
    wide = raw[4] == 2
    endian = "<" if raw[5] == 1 else ">"
    header = struct.Struct(endian + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"))
    program = struct.Struct(endian + ("IIQQQQQQ" if wide else "IIIIIIII"))
    kind, machine, version, _, offset, _, _, size, stride, count, *_ = header.unpack_from(raw, 16)
    a.require(version == 1 and kind in (2, 3) and size == header.size + 16 and stride == program.size
              and 0 < count <= 4096 and size <= offset <= len(raw) - stride * count)
    loads = 0
    for i in range(count):
        fields = program.unpack_from(raw, offset + stride * i)
        if fields[0] == 1:
            start, length, memory = (fields[2], fields[5], fields[6]) if wide else (fields[1], fields[4], fields[5])
            a.require(length <= memory and start + length <= len(raw))
            loads += int(length > 0)
    a.require(loads and a.integer(policy["elf_bits"]) in (32, 64))
    bits = 64 if wide else 32
    return sum((sha(raw) != a.digest(policy["firmware_sha256"]), bits != policy["elf_bits"],
                machine != a.integer(policy["elf_machine"]))), dict(bits=bits, machine=machine, load_segments=loads)


def packets(files):
    data = files["telemetry.ccsds"]
    records = _parse_ccsds_packets(data)
    a.require(records and sum(p["frame_len"] for p in records) == len(data))
    a.require(all(p["type"] == 0 and p["seq_flags"] == 3 and p["apid"] != 2047 for p in records))
    return records


def apid(policy, files):
    observed = parse(files["routes.json"])["handlers"]
    gaps = a.apid(dict(approved=policy["handlers"], observed=observed))
    records = packets(files)
    ids = {row["apid"] for row in records}
    required = {a.integer(i) for i in a.rows(policy["telemetry_apids"])}
    a.require(max(required) < 2047)
    gaps += len(ids ^ required)
    return gaps, dict(packets=len(records), distinct_apids=len(ids), handlers=len(observed))


def source(policy, files):
    from .fsw_sast import _scan_c_source, _scan_python_ast

    name = a.text(policy["source_file"])
    a.require(name in ("source.c", "source.cpp", "source.py"))
    code = files[name].decode("utf-8-sig")
    a.require(code.strip() and "\0" not in code)
    analyzer = _scan_python_ast if name == "source.py" else _scan_c_source
    issues = analyzer(code, name)
    return len(issues), dict(lines=len(code.splitlines()), static_notices=len(issues))


def dictionary(policy, files):
    raw = files["dictionary.json"]
    declared, compiled = parse(raw), parse(files["routes.json"])
    gaps = int(sha(raw) != a.digest(policy["dictionary_sha256"]))
    signatures = []
    for doc in (declared, compiled):
        gaps += a.dictionary(dict(approved_revision=policy["revision"], revision=doc["revision"],
                                  commands=doc["commands"]))
        signatures.append({(r["apid"], r["id"], r["min_bytes"], r["max_bytes"]) for r in doc["commands"]})
    handlers = {a.integer(row["apid"]) for row in a.rows(compiled["handlers"])}
    gaps += len(signatures[0] ^ signatures[1]) + len({s[0] for s in signatures[0]} - handlers)
    return gaps, dict(declared=len(signatures[0]), registered=len(signatures[1]))


def keys(policy, files):
    """Verify a detached archive signature using the approved public key only."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(a.digest(policy["ed25519_public_hex"])))
    gaps = a.keys(dict(as_of=policy["as_of"], records=[policy["signer"]]))
    a.require(len(files["telemetry.sig"]) == 64)
    try:
        public.verify(files["telemetry.sig"], files["telemetry.ccsds"])
    except InvalidSignature:
        return gaps + 1, dict(signature_verified=0)
    return gaps, dict(signature_verified=1)


def freshness(policy, files):
    records = packets(files)
    clock = table(files["clock.csv"], created_ms=uint, received_ms=uint)
    a.require(len(records) == len(clock))
    limit = a.number(policy["max_age_ms"])
    last, ages, gaps = {}, [], 0
    for record, stamps in zip(records, clock):
        ident, value = record["apid"], record["seq_count"]
        age = stamps["received_ms"] - stamps["created_ms"]
        a.require(age >= 0)
        ages.append(age)
        gaps += age > limit
        if ident in last:
            delta = (value - last[ident]) % 16384
            if not 0 < delta < 8192:
                gaps += 1
                continue
        last[ident] = value
    a.require(min(Counter(p["apid"] for p in records).values()) >= 2)
    return gaps, dict(packets=len(records), max_age_ms=max(ages))


def channel(policy, files):
    raw = files["channel.cu8"]
    a.require(len(raw) == 16384)
    rate, center = a.number(policy["sample_rate_hz"]), a.number(policy["center_mhz"])
    a.require(0 < rate <= 1e9 and 0 < center <= 1e6)
    spectrum = compute_psd_spectrum(decode_iq_bytes(raw, "cu8"), center, rate)
    trials = table(files["timing.csv"], packet_id=uint, sent_ms=uint,
                   received_ms=lambda v: None if v == "" else uint(v))
    a.require(len(set(r["packet_id"] for r in trials)) == len(trials))
    delays = sorted(r["received_ms"] - r["sent_ms"] for r in trials if r["received_ms"] is not None)
    a.require(not delays or delays[0] >= 0)
    p95 = delays[ceil(.95 * len(delays)) - 1] if delays else 0
    gaps = a.channel(dict(loss_limit_percent=policy["loss_limit_percent"],
                          latency_limit_ms=policy["latency_limit_ms"],
                          measurements=[dict(sent=len(trials), received=len(delays), latency_ms=p95)]))
    clipping = 100 * (raw.count(0) + raw.count(255)) / len(raw)
    limit = a.number(policy["max_clip_percent"])
    a.require(limit <= 100)
    gaps += int(not delays) + int(clipping > limit) + int(spectrum["peak_power_dbfs"] <= -119)
    measured = dict(sent=len(trials), received=len(delays), loss_percent=round(100*(1-len(delays)/len(trials)), 4),
                    clipping_percent=round(clipping, 4), peak_dbfs=spectrum["peak_power_dbfs"])
    if delays:
        measured["p95_ms"] = p95
    return gaps, measured


def client(policy, files):
    settings = parse(files["settings.json"])
    gaps = a.client(dict(approved_version=policy["client_version"], installed_version=settings["version"],
                         approved_sha256=policy["client_sha256"], installed_sha256=sha(files["client.bin"])))
    flags = ("tls_enabled", "verify_tls", "auth_required", "audit_logging_enabled")
    disabled = sum(not a.flag(settings[k]) for k in flags)
    return gaps + disabled, dict(settings_checked=len(flags), disabled=disabled)


def api(policy, files):
    spec = parse(files["openapi.json"])
    gaps = a.api(spec)
    expected = policy["operation_auth"]
    a.require(isinstance(expected, dict) and expected)
    for key, value in expected.items():
        a.text(key)
        a.text(value)
    ids = set()
    for path in spec["paths"].values():
        for method, op in path.items():
            if method not in ("get", "put", "post", "delete", "patch", "head", "options", "trace"):
                continue
            ident = a.text(op["operationId"])
            a.require(ident not in ids)
            ids.add(ident)
            options = op.get("security", spec.get("security", []))
            if ident in expected and any(expected[ident] not in option for option in options):
                gaps += 1
    gaps += len(set(expected) ^ ids)
    return gaps, dict(operations=len(ids), expected=len(expected))


def network(policy, files):
    zones = [(ipaddress.IPv4Network(row["cidr"]), a.text(row["zone"])) for row in a.rows(policy["zones"])]
    a.require(len(zones) <= 128 and all(not net.overlaps(other) for i, (net, _) in enumerate(zones)
                                      for other, _ in zones[:i]))
    link, frames = _parse_classic_pcap(files["network.pcap"])
    a.require(link == 101 and frames)
    flows = set()
    unknown = 0
    for raw in frames:
        a.require(len(raw) >= 20 and not (int.from_bytes(raw[6:8], "big") & 0x3fff))
        items = _extract_ip_transport_payload(raw, link)
        a.require(len(items) == 1)
        protocol, _, port, _ = items[0]
        endpoints = [ipaddress.IPv4Address(raw[i:i+4]) for i in (12, 16)]
        src, dst = [next((zone for net, zone in zones if addr in net), None) for addr in endpoints]
        if not src or not dst:
            unknown += 1
        else:
            flows.add((src, dst, protocol.lower(), port))
    # Validate the declared policy even when all observed zones are unknown.
    a.network(dict(allowed=policy["allowed"], observed=policy["allowed"]))
    allowed = {(r["from"], r["to"], r["transport"], r["port"]) for r in policy["allowed"]}
    return unknown + len(flows - allowed), dict(packets=len(frames), flows=len(flows), unmapped=unknown)


CHECKS = {f.__name__: f for f in (firmware, apid, source, dictionary, keys, freshness, channel, client, api, network)}
