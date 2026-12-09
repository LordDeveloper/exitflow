"""Stage and exercise the exact dashboard payload without publishing a release."""

import copy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.desktop_update import DesktopUpdate, LATEST, MANIFEST, digest, validate
from update_manifest import build_manifest


def main():
    destination = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dashboard-update"
    manifest = build_manifest("0.0.1")
    destination.mkdir(parents=True, exist_ok=True)
    for name, meta in manifest["files"].items():
        source = ROOT / "web-dist" / name if name == "index.html" else ROOT / name
        data = source.read_bytes()
        if len(data) != meta["size"] or digest(data) != meta["sha256"]:
            raise SystemExit(f"Update payload differs from manifest: {name}")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (destination / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
    validate(json.loads((destination / MANIFEST).read_bytes()))

    # Use a compatible installed package and an actual compiled HTML payload.
    # This measures transfer bytes, not live GitHub network traffic or delta patches.
    with tempfile.TemporaryDirectory() as directory:
        base, state = Path(directory) / "installed", Path(directory) / "state"
        shutil.copytree(destination, base)
        previous = copy.deepcopy(manifest)
        previous["version"] = "0.0.0"
        old_html = (base / "index.html").read_bytes() + b"\n<!-- previous dashboard -->"
        (base / "index.html").write_bytes(old_html)
        previous["files"]["index.html"] = {"size": len(old_html), "sha256": digest(old_html)}
        (base / MANIFEST).write_text(json.dumps(previous), encoding="utf-8")
        updater = DesktopUpdate(base, state, "exitflow-linux-amd64.deb")
        transferred = []

        def download(url, limit):
            if url == LATEST:
                return json.dumps({"tag_name": "v0.0.1", "assets": [
                    {"name": "exitflow-linux-amd64.deb"}, {"name": MANIFEST}, {"name": "index.html"},
                ]}).encode()
            if url.endswith("/" + MANIFEST):
                return (destination / MANIFEST).read_bytes()
            if url.endswith("/index.html"):
                data = (destination / "index.html").read_bytes()
                transferred.append(len(data))
                return data
            raise AssertionError(f"Unchanged asset unexpectedly downloaded: {url}")

        with patch("src.desktop_update.read_url", side_effect=download):
            result = updater.check()
            assert result["mode"] == "incremental", result
            updater.apply("v0.0.1")
        assert transferred == [manifest["files"]["index.html"]["size"]], transferred
        updater.confirm("0.0.1")
        restored = DesktopUpdate(base, state, "exitflow-linux-amd64.deb")
        assert restored.asset("index.html").read_bytes() == (destination / "index.html").read_bytes()
        restored.rollback()
        assert restored.asset("index.html").read_bytes() == old_html
        # A downloaded update that never reaches a healthy React mount is reverted.
        with patch("src.desktop_update.read_url", side_effect=download):
            restored.check()
            restored.apply("v0.0.1")
        interrupted = DesktopUpdate(base, state, "exitflow-linux-amd64.deb")
        assert interrupted.asset("index.html").read_bytes() == old_html

    metrics = {
        "scenario": "compatible-installed-package simulation with compiled dashboard",
        "changed_files": 1,
        "payload_download_bytes": transferred[0],
        "manifest_bytes": (destination / MANIFEST).stat().st_size,
        "unchanged_asset_bytes": sum(meta["size"] for name, meta in manifest["files"].items() if name != "index.html"),
        "checks": ["payload hashes", "changed-file-only transfer", "confirmed restart", "manual rollback", "unconfirmed restart recovery"],
    }
    print(json.dumps(metrics, indent=2))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("\n### Dashboard update transfer validation\n\n```json\n" + json.dumps(metrics, indent=2) + "\n```\n")


if __name__ == "__main__":
    main()
