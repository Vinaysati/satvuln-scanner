"""Create a synthetic offline archive. The binary fixtures are inert text."""
import hashlib
import json
import zipfile
from pathlib import Path


def sample_files():
    def dump(data):
        return (json.dumps(data, indent=2) + "\n").encode()

    def sha(data):
        return hashlib.sha256(data).hexdigest()

    files = {
        "firmware.bin": b"SYNTHETIC TRAINING IMAGE\n",
        "client.bin": b"SYNTHETIC TRAINING CLIENT\n",
        "hardware.csv": b"debug_enabled,recovery_ms,recovered\nfalse,120,true\n",
        "handlers.csv": b"apid,handler\n104,lab-status\n",
        "source.sarif": dump({"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "Synthetic checker"}},
            "invocations": [{"executionSuccessful": True}], "results": []}]}),
        "dictionary.json": dump({"revision": "rev-3", "commands": [
            {"apid": 104, "id": 1, "min_bytes": 6, "max_bytes": 48}]}),
        "frames.csv": (b"protocol,expected_bytes,observed_bytes,integrity_ok,passed\n"
                       b"AX.25,63,63,true,true\nCCSDS,21,21,true,true\n"),
        "commands.csv": b"authorized,accepted,logged\nfalse,false,true\ntrue,true,true\n",
        "keys.json": dump([{"valid_from": "2026-01-01", "expires": "2026-07-01",
                            "revoked": False, "authentication_required": True}]),
        "accepted.csv": b"session,counter,age_ms\nlab,10,50\nlab,11,200\n",
        "channel.csv": b"sent,received,latency_ms\n100,99,170\n",
        "client.json": dump({"version": "3.2"}),
        "openapi.json": dump({
            "openapi": "3.0.3", "info": {"title": "Training", "version": "1"},
            "components": {"securitySchemes": {"station": {"type": "http", "scheme": "bearer"}}},
            "security": [{"station": []}],
            "paths": {"/status": {"get": {"responses": {"200": {"description": "OK"}}}}}}),
        "access.csv": b"authorized,accepted,logged,tls_verified\ntrue,true,true,true\nfalse,false,true,true\n",
        "orbit.tle": (b"1 25544U 98067A   26001.50000000  .00016717  00000-0  29812-3 0  9991\n"
                      b"2 25544  51.6416 247.4627 0006703 130.5360 325.0288 15.72125391563537\n"),
        "provenance.json": dump({"source": "lab"}),
        "flows.csv": b"from,to,transport,port\nlab,archive,tcp,443\n",
        "bom.json": dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                          "components": [{"type": "library", "name": "demo", "version": "1.0",
                                          "hashes": [{"alg": "SHA-256", "content": "ab" * 32}]}]}),
    }
    files["analysis.json"] = dump({"tool": "Ghidra", "completed": True,
                                  "image_sha256": sha(files["firmware.bin"])})
    files["policy.json"] = dump({
        "format": "satvuln-evidence-1", "synthetic": True,
        "segments": {
            "space": {"firmware_sha256": sha(files["firmware.bin"]), "recovery_limit_ms": 200,
                      "handlers": [{"apid": 104, "handler": "lab-status"}], "revision": "rev-3",
                      "dictionary_sha256": sha(files["dictionary.json"])},
            "link": {"as_of": "2026-02-02", "max_age_ms": 500, "latency_limit_ms": 350,
                     "loss_limit_percent": 1},
            "ground": {"client_version": "3.2", "client_sha256": sha(files["client.bin"]),
                       "approved_source": "lab", "catalog_id": "25544",
                       "as_of": "2026-01-02", "max_age_days": 3, "tle_sha256": sha(files["orbit.tle"]),
                       "allowed": [{"from": "lab", "to": "archive", "transport": "tcp", "port": 443}],
                       "approved": [{"name": "demo", "version": "1.0", "sha256": "ab" * 32}]},
        }})
    return files


def write_example(output, *, direct=False):
    path = Path(output)
    if not path.name.lower().endswith(".mission.zip"):
        raise ValueError("Choose a new file ending in .mission.zip.")
    files = direct_files() if direct else sample_files()
    with zipfile.ZipFile(path, "x") as archive:
        for name, data in sorted(files.items()):
            archive.writestr(zipfile.ZipInfo(name), data)
    return path


def direct_files():
    """Inert fixtures with a fresh, disposable signer. No private key is exported."""
    import random
    import struct
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    files = sample_files()
    policy = json.loads(files["policy.json"])
    policy["format"] = "satvuln-inputs-1"
    segments = policy["segments"]
    for name in ("analysis.json", "handlers.csv", "source.sarif", "keys.json", "accepted.csv",
                 "channel.csv", "client.json", "access.csv", "flows.csv"):
        del files[name]
    # A minimal ELF-shaped data fixture without executable instructions.
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    program = struct.pack("<IIQQQQQQ", 1, 4, 120, 0, 0, 8, 8, 1)
    files["firmware.bin"] = ident + header + program + b"TRAINING"
    files["source.py"] = b"def status():\n    return 'training'\n"
    routes = json.loads(files["dictionary.json"])
    routes["handlers"] = segments["space"]["handlers"]
    files["routes.json"] = json.dumps(routes).encode()
    segments["space"].update(elf_bits=64, elf_machine=183, source_file="source.py", telemetry_apids=[104],
                             firmware_sha256=hashlib.sha256(files["firmware.bin"]).hexdigest())
    files["telemetry.ccsds"] = b"".join(struct.pack(">HHH", 104, 0xc000 | seq, 2) + b"LAB"
                                       for seq in (16383, 0, 1))
    files["clock.csv"] = b"created_ms,received_ms\n0,50\n100,160\n200,250\n"
    files["timing.csv"] = b"packet_id,sent_ms,received_ms\n1,0,50\n2,100,160\n3,200,250\n"
    rng = random.Random(9)
    files["channel.cu8"] = bytes(rng.randrange(90, 166) for _ in range(16384))
    key = Ed25519PrivateKey.generate()
    files["telemetry.sig"] = key.sign(files["telemetry.ccsds"])
    segments["link"].update(ed25519_public_hex=key.public_key().public_bytes_raw().hex(),
                            signer=dict(valid_from="2026-01-01", expires="2026-07-01",
                                        revoked=False, authentication_required=True),
                            sample_rate_hz=2048000, center_mhz=1575.42, max_clip_percent=1)
    files["settings.json"] = json.dumps(dict(version="3.2", tls_enabled=True, verify_tls=True,
                                             auth_required=True, audit_logging_enabled=True)).encode()
    api = json.loads(files["openapi.json"])
    api["paths"]["/status"]["get"]["operationId"] = "status"
    files["openapi.json"] = json.dumps(api).encode()
    # Documentation-only addresses, synthetic unfragmented IPv4/UDP capture.
    raw = bytes.fromhex("4500001f0000000040110000c0000201c6336401") + struct.pack(">HHHH", 5555, 443, 11, 0) + b"LAB"
    files["network.pcap"] = (struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
                             + struct.pack("<IIII", 0, 0, len(raw), len(raw)) + raw)
    segments["ground"].update(operation_auth={"status": "station"},
                              zones=[dict(zone="lab", cidr="192.0.2.0/24"),
                                     dict(zone="archive", cidr="198.51.100.0/24")])
    segments["ground"]["allowed"][0]["transport"] = "udp"
    files["policy.json"] = json.dumps(policy, indent=2).encode()
    return files
