"""Capture the public synthetic exercise for README and check browser interactions.

Development only. Requires Playwright and Chrome. The test starts an isolated
loopback server and never opens the operator's workspace, reports or devices.
"""
from __future__ import annotations

import random
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from satvuln.gui_server import create_server


def capture(url: str, output: Path):
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as runner:
        browser = runner.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1000}, timezone_id="UTC",
                                locale="en-GB", reduced_motion="reduce")
        page.set_default_timeout(12000)
        page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url) else r.abort())
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))

        def shot(name: str, width=1440, height=1000):
            page.set_viewport_size({"width": width, "height": height})
            page.mouse.move(1, 1)
            page.evaluate("window.scrollTo(0,0)")
            page.evaluate("document.fonts.ready")
            assert not errors, errors
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            page.screenshot(path=output / (name + ".png"), animations="disabled")
            print("Captured", name, width, height)

        page.goto(url)
        expect(page.locator("h1")).to_have_text("Mission overview")
        expect(page.locator(".hero .tag")).to_contain_text("Synthetic lab")
        expect(page.locator("#nav-count")).to_have_text("45")
        shot("overview", height=1096)

        page.locator('[data-severity="CRITICAL"]').click()
        expect(page.locator("#results tbody tr")).to_have_count(6)
        shot("findings", width=1280, height=1040)
        page.locator("#results .row-title").first.click()
        expect(page.locator("#review-form")).to_be_visible()
        page.locator('[name="stage"]').select_option("Reviewing")
        page.locator('[name="owner"]').fill("Lab team")
        page.locator('[name="note"]').fill("Confirm the installed version against the approved component inventory.")
        shot("review", width=1280, height=1040)
        page.locator("#review-form button").click()
        expect(page.locator("#results tbody tr").first).to_contain_text("Reviewing")
        page.locator("#toast").wait_for(state="hidden")

        page.locator('nav [data-go="history"]').click()
        expect(page.locator('[data-diff="absent"] b')).to_have_text("11")
        expect(page.locator('[data-diff="same"] b')).to_have_text("34")
        shot("history", height=988)

        page.locator('nav [data-go="rf"]').click()
        expect(page.locator("#source")).to_have_value("demo")
        for _ in range(20):
            with page.expect_response("**/api/rf/capture") as response:
                page.locator("#capture").click()
            assert response.value.ok
            expect(page.locator("#capture")).to_be_enabled()
        expect(page.locator("#spectrum")).to_contain_text("SYNTHETIC DEMO")
        expect(page.locator(".floor-check")).to_contain_text("8 FFT windows")
        page.locator('[data-do="setReference"]').click()
        expect(page.locator('#comparison-note')).to_contain_text("Reference saved")
        with page.expect_response("**/api/rf/capture") as response:
            page.locator("#capture").click()
        assert response.value.ok
        expect(page.locator('#comparison-note')).to_contain_text("Median floor change")
        shot("rf-lab", height=1280)
        page.locator('[data-do="clearReference"]').click()
        expect(page.locator('#comparison-note')).to_contain_text("Compare the next snapshot")

        page.locator("#source").select_option("file")
        page.locator("#preset").select_option(label="GPS L1 · Offline IQ review")
        page.locator('[name="iq_file"]').fill("trial.cs8")
        page.locator('[name="iq_format"]').select_option("cs8")
        page.locator("#capture").click()
        expect(page.locator("#spectrum")).to_contain_text("Full file · 16384 of 16384 samples")
        expect(page.locator("#spectrum")).to_contain_text("Need at least 10 ms")
        page.locator('[data-do="setReference"]').click()
        page.locator('[name="sample_offset"]').fill("8192")
        with page.expect_response("**/api/rf/capture") as response:
            page.locator("#capture").click()
        assert response.value.ok
        assert response.value.json()["baseline_diff"] is not None
        expect(page.locator("#spectrum")).to_contain_text("Partial file")
        expect(page.locator("#spectrum")).to_contain_text("Maximum adjacent-band change")
        print("Archived IQ coverage, short input and reference checks passed.")

        page.locator('nav [data-go="segments"]').click()
        expect(page.locator("[data-control]")).to_have_count(15)
        shot("segments", width=1440, height=975)
        page.locator('[data-control="apid"]').click()
        page.locator('#control-form [name="reference"]').fill("Lab report 12")
        for field in page.locator('#control-form select').all():
            field.select_option("Yes")
        page.locator('#control-form .primary').click()
        expect(page.locator('[data-control="apid"]')).to_contain_text("Reviewed")
        page.locator('[data-segment="0"]').click()
        expect(page.locator('#scan-form input[name="modules"]:checked')).to_have_count(2)
        page.keyboard.press("Escape")
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.locator('nav [data-go="overview"]').click()
        page.set_viewport_size({"width": 390, "height": 844})
        expect(page.locator("h1")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert not errors, errors
        page.locator('.hero [data-do="scan"]').click()
        page.locator('#scan-form [name="target"]').fill("trial.mission.json")
        page.locator('#submit-scan').click()
        expect(page.locator('.training').first).to_contain_text("15 record checks")
        page.locator('.training [data-go="segments"]').click()
        expect(page.locator('[data-outcome="MATCH"]')).to_have_count(15)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        assert not errors, errors
        print("Desktop, mobile width and automatic mission checks passed.")
        browser.close()


def main():
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "trial.mission.json").write_bytes((ROOT / "examples/assurance/lab.mission.json").read_bytes())
        rng = random.Random(812)
        Path(folder, "trial.cs8").write_bytes(bytes(int(rng.gauss(0, 12)) % 256 for _ in range(32768)))
        server, _ = create_server(port=0, workspace=folder)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            capture(f"http://127.0.0.1:{server.server_port}/", ROOT / "docs" / "screenshots")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    main()
