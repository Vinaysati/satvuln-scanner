"""Check matches, deviations and insufficient evidence for all 15 controls."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from satvuln.cli import main
from satvuln.engine import run_scan
from satvuln.gui_server import AppState
from satvuln.models import Severity
from satvuln.reporting.html_report import render_html_report
from satvuln.reporting.markdown_report import render_markdown_report
from satvuln.reporting.sarif_report import render_sarif_report

FIXTURE = Path(__file__).resolve().parents[1] / "examples/assurance/lab.mission.json"


class AssuranceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / "bundle.mission.json"
        self.bundle = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.segments = self.bundle["segments"]

    def run_records(self, **options):
        self.file.write_text(json.dumps(self.bundle), encoding="utf-8")
        return run_scan(str(self.file), **options)

    def gate(self):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            return main(["scan", str(self.file), "--fail-on", "MEDIUM"])

    def test_complete_and_scoped(self):
        result = self.run_records()
        self.assertEqual(len(result.metadata.mission_checks), 15)
        self.assertEqual({r["status"] for r in result.metadata.mission_checks}, {"MATCH"})
        self.assertFalse(result.findings)
        self.assertEqual(self.gate(), 0)
        for key, module in [("space","firmware"), ("link","protocol"), ("ground","ground")]:
            report = self.run_records(modules=[module])
            self.assertEqual([row["segment"] for row in report.metadata.mission_checks], [key]*5)
        self.assertEqual(self.run_records(modules=["rf"]).risk_rating, "UNASSESSED")

    def test_missing_control_is_never_a_match(self):
        for group in self.segments.values():
            for name in list(group):
                with self.subTest(control=name):
                    data = group.pop(name)
                    result = self.run_records()
                    rows = [r["control"] for r in result.metadata.mission_checks if r["status"] == "UNASSESSED"]
                    self.assertEqual(rows, [name])
                    self.assertEqual(result.risk_rating, "PARTIAL")
                    self.assertEqual(self.gate(), 1)
                    group[name] = data

    def test_each_deviation_maps_to_one_control(self):
        space, link, ground = (self.segments[name] for name in ("space","link","ground"))
        space["firmware"]["analysis_sha256"] = "00"*32
        space["hardware"]["trials"][0]["recovery_ms"] = 201
        space["apid"]["observed"][0]["handler"] = "new-handler"
        space["source"]["runs"][0]["results"].append({"level":"error","message":{"text":"PRIVATE"}})
        space["dictionary"]["commands"] *= 2
        link["frames"][1]["observed_bytes"] += 1
        link["commands"][0]["accepted"] = True
        link["keys"]["as_of"] = link["keys"]["records"][0]["expires"]
        link["freshness"]["accepted"][1]["counter"] = 10
        link["channel"]["measurements"][0]["received"] = 98
        ground["client"]["installed_version"] = "3.1"
        ground["api"]["paths"]["/status"]["get"]["security"] = []
        ground["orbit"]["catalog_id"] = "00000"
        ground["network"]["observed"][0]["to"] = "PRIVATE"
        ground["inventory"]["installed"][0]["sha256"] = "00"*32
        result = self.run_records()
        self.assertEqual(len(result.findings), 15)
        self.assertEqual(self.gate(), 2)
        self.assertEqual({row["status"] for row in result.metadata.mission_checks}, {"GAP"})
        for row in result.metadata.mission_checks:
            self.assertTrue(any(f.id == "SAT-LAB-"+row["control"].upper() for f in result.findings))
        for rendered in (render_markdown_report(result), render_html_report(result),
                         json.dumps(result.to_dict()), render_sarif_report(result)):
            self.assertIn("GAP", rendered)
            self.assertNotIn("PRIVATE", rendered)
        filtered = self.run_records(min_severity=Severity.HIGH)
        self.assertEqual(filtered.risk_score, result.risk_score)
        self.assertFalse(filtered.findings)
        self.assertEqual(filtered.metadata.mission_checks, result.metadata.mission_checks)

    def test_invalid_measurements_and_unfinished_external_runs(self):
        self.segments["link"]["channel"]["measurements"][0]["received"] = 101
        self.segments["space"]["hardware"]["trials"][0]["debug_enabled"] = "false"
        self.segments["space"]["source"]["runs"][0]["invocations"][0]["executionSuccessful"] = False
        self.segments["ground"]["api"]["paths"] = {}
        self.segments["link"]["keys"]["records"] = []
        result = self.run_records()
        self.assertEqual(sum(r["status"] == "UNASSESSED" for r in result.metadata.mission_checks), 5)
        self.assertFalse(result.findings)
        self.assertEqual(self.gate(), 1)

    def test_gui_openapi_alternative_and_counter_scope(self):
        self.segments["ground"]["api"]["security"].append({})
        second = self.segments["link"]["freshness"]["accepted"][1]
        second.update(session="new session", counter=0)
        self.run_records()
        state = AppState(self.file.parent)
        report = state.scan({"target":self.file.name})
        self.assertEqual([row["id"] for row in report["findings"]], ["SAT-LAB-API"])
        self.assertEqual(len(report["metadata"]["mission_checks"]), 15)

    def test_invalid_format_cannot_fall_through_to_config_readers(self):
        self.bundle["format"] = "unknown"
        self.assertEqual(self.run_records().risk_rating, "UNASSESSED")
        self.assertEqual(self.gate(), 1)
