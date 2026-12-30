"""Assemble the desktop beta using the standard library. Does not publish anything."""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import zipapp
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from satvuln import __version__
from satvuln.mission_example import write_example

NAME = "SatVulnScan-" + __version__
LAUNCH = """#!/bin/sh
set -eu
cd "$(dirname "$0")"
exec python3 SatVulnScan.pyz gui --port 0
"""
WINDOWS = """@echo off
cd /d "%~dp0"
py -3 SatVulnScan.pyz gui --port 0
if errorlevel 1 pause
"""
GUIDE = """SatVulnScan Pro 3.1 beta
Local assessment and review

1. Extract the whole ZIP. Python 3.9 or later is required for the local app.
2. On macOS, open Launch.command. On Windows with the Python launcher, use Launch.bat.
   On Linux or from a terminal in this folder, run

   python3 SatVulnScan.pyz gui --port 0

3. The browser opens on a local address. Keep the terminal open.
   Start in History to compare two synthetic lab assessments.
   Select a finding and save a review. Export a review file before closing.
   Scan lab.mission.zip for 15 synthetic evidence checks or lab.mission.json for the original record format.
   See MISSION_RECORDS.md for the input format and scope.
   Stop the local process with Ctrl+C.

The GUI defaults to the extracted folder. To select an existing trusted project
as the workspace, launch the app from this folder with

   python3 SatVulnScan.pyz gui --workspace "/path/to/project" --port 0

A portable HTML workspace is included for reports and lab review. Open
MissionControl.html in a modern browser with JavaScript enabled. It works
without a server. A browser preview that disables scripts will not run the app.

Use only data you have permission to review. The executive summary and handover
contain counts. Full reports and review JSON may contain private data.
Read PRODUCT_AUDIT.md for limitations before running a pilot.
"""


def build(destination: Path):
    destination.mkdir(parents=True, exist_ok=True)
    archive = destination / (NAME + ".zip")
    with tempfile.TemporaryDirectory() as temporary:
        stage = Path(temporary) / "source"
        package = Path(temporary) / NAME
        package.mkdir()
        shutil.copytree(ROOT / "satvuln", stage / "satvuln",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
        (stage / "__main__.py").write_text(
            "import sys\nfrom satvuln.cli import main\n"
            "raise SystemExit(main(sys.argv[1:] or ['gui', '--port', '0']))\n", encoding="utf-8")
        app = package / "SatVulnScan.pyz"
        zipapp.create_archive(stage, app, compressed=True)
        write_example(package / "lab.mission.zip")
        shutil.copyfile(ROOT / "examples/assurance/lab.mission.json", package / "lab.mission.json")
        shutil.copyfile(ROOT / "docs/MISSION_RECORDS.md", package / "MISSION_RECORDS.md")
        for doc in ("LICENSE", "PRODUCT_AUDIT.md"):
            shutil.copyfile(ROOT / doc, package / doc)
        (package / "Launch.command").write_bytes(LAUNCH.encode())
        (package / "Launch.command").chmod(0o755)
        (package / "Launch.bat").write_bytes(WINDOWS.replace("\n", "\r\n").encode())
        (package / "START-HERE.txt").write_text(GUIDE, encoding="utf-8")
        subprocess.run([sys.executable, "-I", str(app), "gui", "--portable", "MissionControl.html"],
                       cwd=package, check=True, stdout=subprocess.DEVNULL)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
            for path in sorted(package.iterdir()):
                output.write(path, NAME + "/" + path.name)
    print(archive.resolve())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, nargs="?", default=ROOT / "dist")
    build(parser.parse_args().destination)
