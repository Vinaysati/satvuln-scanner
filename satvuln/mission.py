"""Build the bundled training exercise and a self-contained, network-free review UI."""

from __future__ import annotations

import json
import tempfile
from importlib import resources
from pathlib import Path

from satvuln import __version__
from satvuln.engine import ALL_MODULES, run_scan
from satvuln.knowledge_base import ADVISORIES
from satvuln.lab import generate
from satvuln.rf_capture import BAND_PRESETS, capture_and_analyze

WEB = resources.files("satvuln").joinpath("web")
ASSETS = ("style.css", "review.js", "globe.js", "app.js")


def exercise():
    """Use generated inputs only. Never infer a demo path from the user's workspace."""
    with tempfile.TemporaryDirectory() as parent:
        root = Path(parent) / "lab_mission"
        generate(root)

        def snapshot():
            result = run_scan(str(root))
            result.metadata.synthetic = True
            result.metadata.target_path = root.name
            for finding in result.findings:
                finding.target = (Path(root.name) / Path(finding.target).relative_to(root)).as_posix()
            return result

        before = snapshot()
        cfg = root / "sample_ground_station.json"
        station = json.loads(cfg.read_text(encoding="utf-8"))
        station["auth"].update(auth_required=True, mfa_enabled=True, audit_logging_enabled=True)
        del station["auth"]["admin_password"]
        station["api"].update(bind="127.0.0.1", tls_enabled=True, verify_tls=True,
                              endpoint="https://gs-telemetry.lab.local/api/v1", cors="https://lab.local")
        cfg.write_text(json.dumps(station, indent=2), encoding="utf-8")
        after = snapshot()
        return before, after


def bootstrap(demo, revised):
    return {
        "version": __version__,
        "modules": list(ALL_MODULES),
        "demo": demo.to_dict(),
        "revised": revised.to_dict(),
        "presets": BAND_PRESETS,
        "advisories": [
            dict(id=a.id, title=a.title, category=a.category, severity=a.severity.value,
                 description=a.description, remediation=a.remediation, standard_ref=a.standard_ref,
                 components=list(a.component_aliases), affected_below=a.affected_below,
                 bounds=a.bounds, reference=a.reference)
            for a in ADVISORIES
        ],
    }


def write_portable(output: Path) -> Path:
    if output.suffix.lower() not in (".htm", ".html"):
        raise ValueError("Choose an HTML file name.")
    initial = bootstrap(*exercise())
    initial["rf"] = capture_and_analyze(source="demo")
    data = json.dumps(initial, allow_nan=False, separators=(",", ":")).replace("<", r"\u003c")
    page = (WEB / "index.html").read_text(encoding="utf-8")
    page = page.replace('content="__TOKEN__"', 'content=""')
    page = page.replace("<!-- BOOT -->", '<script id="boot-data" type="application/json">' + data + '</script>')
    for asset in ASSETS:
        content = (WEB / asset).read_text(encoding="utf-8")
        if asset.endswith(".css"):
            page = page.replace(f'<link rel="stylesheet" href="{asset}">', f"<style>{content}</style>")
        else:
            page = page.replace(f'<script src="{asset}"></script>', f"<script>{content}</script>")
    output.parent.mkdir(exist_ok=True, parents=True)
    output.write_text(page, encoding="utf-8")
    return output.resolve()
