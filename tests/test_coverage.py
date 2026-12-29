"""Release checks for incomplete inputs, digest evidence and display filters."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from satvuln.cli import main
from satvuln.engine import run_scan
from satvuln.models import Severity
from satvuln.reporting.html_report import render_html_report
from satvuln.reporting.markdown_report import render_markdown_report
from satvuln.reporting.sarif_report import render_sarif_report
from satvuln.rf_review import band_review


class Coverage(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def write(self, name, data):
        path = self.root / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf8")
        return path

    def check_gate(self, path):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", str(path), "--fail-on", "HIGH"]), 1)
        result = run_scan(str(path))
        self.assertFalse(json.loads(render_sarif_report(result))["runs"][0]["invocations"][0]["executionSuccessful"])
        return result

    def test_bad_python_and_json_never_count_as_inspected(self):
        for name, data in [("broken.py", "def task(\n"), ("broken.sbom.json", '{"components": ['),
                           ("bad.json", '{"a":1,"a":2}'), ("bad.json", '{"a":NaN}'),
                           ("bad.json", {"bomFormat":"CycloneDX","components":[None]}),
                           ("bad.json", {"spdxVersion":"SPDX-2.3","packages":{}})]:
            with self.subTest(name=name, data=data):
                result = self.check_gate(self.write(name, data))
                self.assertEqual(result.risk_rating, "UNASSESSED")
                self.assertEqual(result.metadata.files_inspected, 0)
                self.assertEqual(result.metadata.files_unassessed, 1)

    def test_mixed_coverage(self):
        self.write("valid.py", "x=3")
        self.write("bad.py", "def incomplete(")
        result = self.check_gate(self.root)
        self.assertEqual(result.metadata.module_files, {"fsw_sast":1})
        self.assertEqual(result.risk_rating, "PARTIAL")
        self.assertEqual((result.metadata.files_skipped, result.metadata.files_inspected), (1, 1))

    def test_prefix_is_not_a_full_scan(self):
        for name in ["long.c", "long.py"]:
            prefix = "#" if name.endswith("py") else "//"
            path = self.write(name, prefix + "a" * (2 * 1024 * 1024))
            result = self.check_gate(path)
            self.assertEqual(result.metadata.files_partial, 1)
            self.assertEqual(result.metadata.bytes_inspected, 2 * 1024 * 1024)
            self.assertIn("PARTIAL", render_markdown_report(result))
            self.assertIn("PARTIAL", render_html_report(result))

    def test_inventory_checks_every_entry_including_nested(self):
        good = {"alg":"SHA-256", "content":"a"*64}
        data = {"bomFormat":"CycloneDX", "components":[
            {"name":"one", "hashes":[good], "components":[{"name":"nested","hashes":[]}]},
            {"name":"two", "hashes":[dict(good, content="z"*64)]}, {"name":"three"}]}
        finding, = run_scan(str(self.write("bom.json", data))).findings
        self.assertEqual(finding.metadata["missing_count"], 3)
        self.assertIn("components[0].components[0]", finding.metadata["examples"])
        self.assertEqual(finding.metadata["component_count"], 4)

    def test_spdx_digest_format(self):
        data = {"spdxVersion":"SPDX-2.3","packages":[{"name":"one","checksums":[
            {"algorithm":"SHA256","checksumValue":"01"*32}]}]}
        self.assertEqual(run_scan(str(self.write("bom.json", data))).findings, [])
        data["packages"][0]["checksums"][0]["checksumValue"] = "abc"
        self.assertEqual(run_scan(str(self.write("bom.json", data))).findings[0].metadata["missing_count"], 1)

    def test_threshold_hides_rows_only(self):
        path = str(self.write("bom.json", {"bomFormat":"CycloneDX","components":[{"name":"one","hashes":[]}]}))
        full = run_scan(path)
        high = run_scan(path, min_severity=Severity.HIGH)
        self.assertGreater(full.risk_score, 0)
        self.assertEqual((high.risk_score, high.risk_rating), (full.risk_score, full.risk_rating))
        self.assertEqual(high.metadata.findings_hidden, 1)
        self.assertEqual(sum(high.severity_counts.values()), 0)
        self.assertEqual(high.findings, [])

    def test_pooled_spectrum_is_gain_invariant(self):
        # Three fine bands, staggered across the coarser buckets.
        block = [-50.] * 208 + [-43.] * 48 + [-50.] * 256
        spectra = [[v + gain for v in block] for gain in range(9)]
        result = band_review(spectra)
        self.assertEqual(result["method"], "pooled-contrast")
        self.assertEqual(result["pooled_db"], 7)
        self.assertEqual(band_review(spectra[:7])["status"], "no-pattern")
        self.assertEqual(band_review(spectra[:3] + [[-42.] * 512] * 6)["status"], "no-pattern")
        with self.assertRaises(ValueError):
            band_review(spectra + [block[:256]])

    def test_replay_guard_catches_coverage_and_error_regression(self):
        from tools.rf_benchmark import check_replay, metrics
        reference = metrics([(True, True), (False, False)])
        before = {"highway": {"original": reference}}
        check_replay(before, before)
        for changes in ({"tp":0}, {"tp":0, "fn":1}, {"tn":0, "fp":1}):
            with self.assertRaises(ValueError):
                check_replay(before, {"highway":{"original":dict(reference, **changes)}})
