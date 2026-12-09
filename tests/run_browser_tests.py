"""Run production React component regressions in CI Chromium."""

from pathlib import Path
import subprocess
import time
from urllib.error import URLError
from urllib.request import urlopen

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
URL = "http://127.0.0.1:4173/tests/browser-regressions.html"
server = subprocess.Popen(["node", "tests/serve-browser-tests.mjs"], cwd=ROOT)
try:
    deadline = time.monotonic() + 60
    while True:
        if server.poll() is not None:
            raise RuntimeError("Browser regression server exited before startup")
        try:
            with urlopen(URL, timeout=1) as response:
                if response.status == 200:
                    break
        except (URLError, TimeoutError):
            if time.monotonic() >= deadline:
                raise RuntimeError("Browser regression server startup timed out")
            time.sleep(0.2)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(URL)
        page.wait_for_function("window.regressionResult !== undefined", timeout=60000)
        result = page.evaluate("window.regressionResult")
        browser.close()
        if result.get("error") or errors:
            raise RuntimeError(result.get("error") or "\n".join(errors))
        print("\n".join(result["passed"]))
finally:
    server.terminate()
    try:
        server.wait(timeout=10)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait()
