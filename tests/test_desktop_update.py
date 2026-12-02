import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.desktop_update import DesktopUpdate, LATEST, MANIFEST, digest


class DesktopUpdateTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name) / "base"
        self.data = Path(folder.name) / "data"
        self.base.mkdir()
        (self.data).mkdir()
        (self.data / "exitflow.sqlite").write_bytes(b"existing settings")
        (self.base / "fonts").mkdir()
        (self.base / "fonts" / "test.woff2").write_bytes(b"old font")
        (self.base / "index.html").write_bytes(b"old")
        self.installer = "exitflow-linux-amd64.deb"
        self.manifest = self.make_manifest("1.2.0", b"old")
        (self.base / MANIFEST).write_text(json.dumps(self.manifest))
        self.updater = DesktopUpdate(self.base, self.data, self.installer)

    def make_manifest(self, version, html, compatibility="a" * 64):
        files = {"index.html": html, "fonts/test.woff2": b"old font"}
        return {
            "version": version,
            "compatibility": compatibility,
            "commit": "b" * 40,
            "files": {name: {"size": len(data), "sha256": digest(data)} for name, data in files.items()},
        }

    def mock_release(self, manifest, html):
        def read(url, limit):
            if url == LATEST:
                return json.dumps({"tag_name": "v" + manifest["version"],
                    "assets": [{"name": self.installer}, {"name": MANIFEST}]}).encode()
            if url.endswith("/" + MANIFEST):
                return json.dumps(manifest).encode()
            if url.endswith("/index.html"):
                return html
            raise AssertionError(f"Unexpected download: {url}")

        return patch("src.desktop_update.read_url", side_effect=read)

    def test_only_changed_asset_is_downloaded_and_persisted(self):
        target = self.make_manifest("1.2.1", b"updated")
        with self.mock_release(target, b"updated") as downloads:
            self.assertEqual(self.updater.check()["bytes"], 7)
            self.updater.apply("v1.2.1")
            self.assertEqual(downloads.call_count, 3)
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.status(), {"installed_version": "1.2.0", "dashboard_version": "1.2.1"})
        self.assertEqual(restored.asset("index.html").read_bytes(), b"updated")
        self.assertEqual(restored.asset("fonts/test.woff2"), self.base / "fonts/test.woff2")
        self.assertEqual((self.data / "exitflow.sqlite").read_bytes(), b"existing settings")
        with self.mock_release(target, b"updated"):
            self.assertEqual(restored.check()["mode"], "current")

    def test_bad_checksum_does_not_replace_assets(self):
        target = self.make_manifest("1.2.1", b"updated")
        with self.mock_release(target, b"corrupt"):
            self.updater.check()
            with self.assertRaises(ValueError):
                self.updater.apply("v1.2.1")
        self.assertEqual(self.updater.asset("index.html").read_bytes(), b"old")

    def test_runtime_changes_require_installer(self):
        target = self.make_manifest("1.2.1", b"updated", compatibility="c" * 64)
        with self.mock_release(target, b"updated") as downloads:
            self.assertEqual(self.updater.check()["mode"], "installer")
            self.assertEqual(downloads.call_count, 2)
        with patch("src.desktop_update.urlopen") as installer:
            self.updater.open_installer()
            request = installer.call_args.args[0]
            self.assertEqual(request.full_url,
                             "https://github.com/LordDeveloper/exitflow/releases/download/v1.2.1/" + self.installer)
