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


def write_example(output):
    path = Path(output)
    if not path.name.lower().endswith(".mission.zip"):
        raise ValueError("Choose a new file ending in .mission.zip.")
    with zipfile.ZipFile(path, "x") as archive:
        for name, data in sorted(sample_files().items()):
            archive.writestr(zipfile.ZipInfo(name), data)
    return path
