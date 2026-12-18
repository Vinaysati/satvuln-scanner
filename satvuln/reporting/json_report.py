"""Structured JSON report exporter."""

from __future__ import annotations

import json
from pathlib import Path

from satvuln.models import ScanResult


def render_json_report(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), indent=indent, ensure_ascii=False)


def write_json_report(result: ScanResult, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_json_report(result), encoding="utf-8")
    return output_path
