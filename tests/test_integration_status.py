"""Report integrity checks with no external processes or network calls."""
import contextlib
import io
import subprocess
import unittest
from unittest.mock import patch

from satvuln.cli import main
from satvuln.engine import run_scan
from satvuln.integrations import get_tool_status, run_integrations


def report(output, code=0):
    return subprocess.CompletedProcess(["test"], code, output, "private diagnostics")


class ToolStatus(unittest.TestCase):
    @patch("satvuln.integrations.shutil.which", return_value="/fixture")
    def test_timeout_does_not_count_as_execution(self, _which):
        with patch("satvuln.integrations._safe_run", return_value=None):
            findings, executed, notes = run_integrations(__file__, ["auto"])
        self.assertEqual((findings, executed), ([], []))
        self.assertEqual(len(notes), 7)
        self.assertTrue(all("unassessed" in line for line in notes))

    @patch("satvuln.integrations.shutil.which", return_value="/fixture")
    def test_invalid_outputs_are_incomplete_and_private(self, _which):
        for data in [report(""), report("private text"), report("{}"), report('{"Results":[]}', 2)]:
            with patch("satvuln.integrations._safe_run", return_value=data):
                result = run_scan(__file__, integrations=["trivy"])
            self.assertEqual(result.metadata.integrations_executed, [])
            self.assertEqual(result.metadata.integrations_unassessed, ["trivy"])
            self.assertNotIn("private", " ".join(result.metadata.notes))

    @patch("satvuln.integrations.shutil.which", return_value="/fixture")
    def test_empty_valid_result_and_error_are_distinct(self, _which):
        with patch("satvuln.integrations._safe_run", side_effect=[report('{"Results":[]}'), report("{}")]):
            findings, executed, notes = run_integrations(__file__, ["trivy", "osv-scanner"])
        self.assertEqual((findings, executed), ([], ["trivy"]))
        self.assertIn("unassessed", notes[-1])

    def test_missing_requested_tool_blocks_gate(self):
        errors = io.StringIO()
        with patch("satvuln.integrations.shutil.which", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
            code = main(["scan", __file__, "--integrate", "trivy", "--fail-on", "CRITICAL"])
        self.assertEqual(code, 1)
        self.assertIn("Incomplete integration coverage", errors.getvalue())

    def test_version_subcommand_fallback(self):
        def locate(name):
            return "/fixture" if name == "checksec" else None
        with patch("satvuln.integrations.shutil.which", side_effect=locate), \
                patch("satvuln.integrations._safe_run", side_effect=[report(" "), report("Checksec 3.0.0")]):
            versions = {r["key"]: r["version"] for r in get_tool_status()}
        self.assertEqual(versions["checksec"], "Checksec 3.0.0")
