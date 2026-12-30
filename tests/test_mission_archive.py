"""Paired checks for synthetic lab records, never live systems."""
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from satvuln.cli import main
from satvuln.engine import run_scan
from satvuln.gui_server import AppState
from satvuln.mission_example import sample_files
from satvuln.reporting.html_report import render_html_report
from satvuln.reporting.markdown_report import render_markdown_report
from satvuln.scanners.mission_archive import INPUTS


class MissionArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "mission.mission.zip"
        self.files = sample_files()

    def save(self, files, extra=None):
        with zipfile.ZipFile(self.path, "w", zipfile.ZIP_DEFLATED) as z:
            for key, value in files.items():
                z.writestr(key, value)
            if extra:
                z.writestr(*extra)

    def scan(self, **changes):
        self.save({**self.files, **changes})
        return run_scan(str(self.path))

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return main(list(args))

    def test_example_gui_and_cli(self):
        self.assertEqual(self.cli("mission-example", str(self.path)), 0)
        self.assertEqual(self.cli("mission-example", str(self.path)), 1)
        self.assertEqual(self.cli("scan", str(self.path), "--fail-on", "MEDIUM"), 0)
        report = AppState(self.path.parent.resolve()).scan({"target": self.path.name})["metadata"]
        self.assertTrue(report["synthetic"])
        self.assertEqual(len(report["mission_checks"]), 15)
        for row in report["mission_checks"]:
            self.assertEqual(row["status"], "MATCH")
            self.assertEqual(set(row["artifacts"]), {"policy.json", *INPUTS[row["control"]]})
            for name, fingerprint in row["artifacts"].items():
                self.assertEqual(fingerprint, hashlib.sha256(self.files[name]).hexdigest())
        for module in ("firmware", "protocol", "ground"):
            self.assertEqual(len(run_scan(str(self.path), modules=[module]).metadata.mission_checks), 5)

    def test_one_isolated_gap_per_control(self):
        bad = {
            "firmware": ("firmware.bin", b"changed"),
            "hardware": ("hardware.csv", b"false,75,false"),
            "apid": ("handlers.csv", b"105,other"),
            "source": ("source.sarif", self.files["source.sarif"].replace(
                b'"results": []', b'"results": [{"level":"error","message":{"text":"PRIVATE"}}]')),
            "dictionary": ("dictionary.json", self.files["dictionary.json"].replace(b"48", b"49")),
            "frames": ("frames.csv", b"CCSDS,20,20,true,false"),
            "commands": ("commands.csv", b"false,true,true"),
            "keys": ("keys.json", self.files["keys.json"].replace(b"false", b"true")),
            "freshness": ("accepted.csv", b"lab,11,1"),
            "channel": ("channel.csv", b"100,98,100"),
            "client": ("client.bin", b"changed"),
            "api": ("access.csv", b"true,true,true,false"),
            "orbit": ("orbit.tle", self.files["orbit.tle"].replace(b"\n", b"\r\n")),
            "network": ("flows.csv", b"lab,PRIVATE,tcp,443"),
            "inventory": ("bom.json", self.files["bom.json"].replace(b"1.0", b"2.0")),
        }
        self.assertEqual(set(bad), set(INPUTS))
        for control, (name, data) in bad.items():
            with self.subTest(control=control):
                payload = self.files[name] + data + b"\n" if name.endswith(".csv") else data
                result = self.scan(**{name: payload})
                rows = result.metadata.mission_checks
                self.assertEqual([x["control"] for x in rows if x["status"] == "GAP"], [control])
                self.assertEqual(sum(x["status"] == "MATCH" for x in rows), 14)
                self.assertEqual([f.id for f in result.findings], ["SAT-LAB-" + control.upper()])
                for report in [json.dumps(result.to_dict()), render_markdown_report(result), render_html_report(result)]:
                    self.assertIn(name, report)
                    self.assertNotIn("PRIVATE", report)
        self.assertEqual(self.cli("scan", str(self.path), "--fail-on", "MEDIUM"), 2)

    def test_missing_file_is_isolated(self):
        for name, sources in INPUTS.items():
            for source in sources:
                with self.subTest(source=source):
                    self.save({k: v for k, v in self.files.items() if k != source})
                    result = run_scan(str(self.path))
                    self.assertEqual(result.risk_rating, "PARTIAL")
                    rows = result.metadata.mission_checks
                    self.assertEqual([x["control"] for x in rows if x["status"] == "UNASSESSED"], [name])
                    self.assertEqual(sum(x["status"] == "MATCH" for x in rows), 14)
        self.assertEqual(self.cli("scan", str(self.path), "--fail-on", "MEDIUM"), 1)

    def test_invalid_exports_do_not_pass(self):
        result = self.scan(**{
            "commands.csv": b"authorized,accepted,logged\nfalse,1,true\n",
            "channel.csv": b"sent,received,latency_ms\n100,101,2\n",
            "analysis.json": b'{"tool":"Ghidra","completed":false}',
            "accepted.csv": b"session,counter,age_ms\ntraining,4,30\n",
            "bom.json": b'{"bomFormat":"CycloneDX","components":[]}',
            "access.csv": b"logged,logged,accepted,tls_verified\ntrue,true,true,true\n",
            "keys.json": b'[{"secret":"PRIVATE"}]',
        })
        self.assertEqual(sum(c["status"] == "UNASSESSED" for c in result.metadata.mission_checks), 7)
        self.assertNotIn("PRIVATE", json.dumps(result.to_dict()))

    def test_duplicate_names_oversize_and_bad_archives(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            for extra in [("client.bin", b"duplicate"), ("../data", b"bad"), ("file.txt", b"extra")]:
                self.save(self.files, extra)
                self.assertEqual(run_scan(str(self.path)).risk_rating, "UNASSESSED")
        self.assertEqual(self.scan(**{"policy.json": b" " * (2**21+1)}).risk_rating, "UNASSESSED")
        self.path.write_bytes(b"not an archive")
        self.assertEqual(run_scan(str(self.path)).risk_rating, "UNASSESSED")

    def test_approval_pin_and_offline_only(self):
        self.save(self.files)
        pin = hashlib.sha256(self.files["policy.json"]).hexdigest()
        self.assertEqual(self.cli("scan", str(self.path), "--policy-sha256", pin), 0)
        self.assertEqual(self.cli("scan", str(self.path), "--policy-sha256", "0"*64), 1)
        with patch("satvuln.engine.run_integrations") as external:
            with self.assertRaises(ValueError):
                run_scan(str(self.path), integrations=["auto"])
            external.assert_not_called()
        self.path.write_bytes(b"not a zip")
        self.assertEqual(self.cli("scan", str(self.path), "--policy-sha256", pin), 1)

    def test_nested_component_and_auth_alternative(self):
        spec = json.loads(self.files["openapi.json"])
        spec["security"].append({})
        bom = json.loads(self.files["bom.json"])
        child = dict(bom["components"][0], name="new")
        bom["components"][0]["components"] = [child]
        result = self.scan(**{"openapi.json": json.dumps(spec), "bom.json": json.dumps(bom)})
        self.assertEqual({f.id for f in result.findings}, {"SAT-LAB-API", "SAT-LAB-INVENTORY"})

    def test_common_labels_keep_missing_predictions_visible(self):
        from satvuln.control_metrics import decisions, score
        labels = {"space.hardware": "MATCH", "link.frames": "GAP", "ground.api": "GAP"}
        result = score(labels, {"link.frames": "GAP", "space.hardware": "MATCH"})
        self.assertEqual((result["recall"], result["assessed_accuracy"]), (0.5, 1.0))
        self.assertEqual(result["unassessed_gap"], 1)
        self.assertEqual(result["coverage"], result["correct_share"])
        self.assertEqual(score(labels, {})["assessed_accuracy"], None)
        with self.assertRaises(ValueError):
            score(labels, {"space.other": "MATCH"})
        data = self.scan().to_dict()
        self.assertEqual(len(decisions(data)), 15)
        data["metadata"]["mission_checks"].append(data["metadata"]["mission_checks"][0])
        with self.assertRaises(ValueError):
            decisions(data)

    def test_score_synthetic_archive_and_external_mapping(self):
        from satvuln.control_metrics import compare, NAMES
        labels, old, new = [self.path.parent / f"{name}.json" for name in ("labels", "other", "result")]
        labels.write_text(json.dumps({k: "MATCH" for k in NAMES}))
        old.write_text('{"space.hardware":"GAP"}')
        new.write_text(json.dumps(self.scan().to_dict()))
        rows = compare(labels, [old, new])
        self.assertEqual(rows[0]["fp"], 1)
        self.assertEqual(rows[1]["tn"], 15)
        self.assertEqual(self.cli("compare-controls", str(labels), str(old), str(new)), 0)
