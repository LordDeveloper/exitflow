import json
import io
from pathlib import Path
import tempfile
from threading import Event
import unittest
from unittest.mock import Mock, patch

from src.desktop_update import DesktopUpdate, LATEST, MANIFEST, RELEASES, digest, load_json, validate
from src.desktop_installer import InstallerError, MAX_INSTALLER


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

    def mock_release(self, manifest, html, include_html=True):
        def read(url, limit):
            if url == LATEST:
                assets = [{"name": self.installer}, {"name": MANIFEST}]
                if include_html:
                    assets.append({"name": "index.html"})
                return json.dumps({"tag_name": "v" + manifest["version"], "assets": assets}).encode()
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
            self.updater.confirm("1.2.1")
            self.assertEqual(downloads.call_count, 3)
            self.assertIn(f"{RELEASES}/v1.2.1/index.html", [call.args[0] for call in downloads.call_args_list])
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.status(), {"installed_version": "1.2.0", "dashboard_version": "1.2.1", "can_rollback": True})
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
        response = io.BytesIO(b"installer")
        response.headers = {"Content-Length": "9"}
        with patch("src.desktop_update.urlopen", return_value=response) as installer:
            with self.updater.open_installer() as verified:
                self.assertEqual(verified.read(), b"installer")
            request = installer.call_args.args[0]
            self.assertEqual(request.full_url,
                             "https://github.com/LordDeveloper/exitflow/releases/download/v1.2.1/" + self.installer)

    def test_missing_dashboard_asset_falls_back_to_installer(self):
        target = self.make_manifest("1.2.1", b"updated")
        with self.mock_release(target, b"updated", include_html=False):
            self.assertEqual(self.updater.check(), {"mode": "installer", "version": "v1.2.1", "reason": "dashboard_asset_missing"})

    def install(self, version, html, confirm=True):
        target = self.make_manifest(version, html)
        with self.mock_release(target, html):
            self.updater.check()
            result = self.updater.apply("v" + version)
            if confirm:
                self.updater.confirm(version)
        return result

    def test_schema_rejects_malformed_fields(self):
        cases = [None, [], {}, {**self.manifest, "version": 1},
                 {**self.manifest, "version": "01.2.0"},
                 {**self.manifest, "compatibility": None},
                 {**self.manifest, "commit": []},
                 {**self.manifest, "files": []},
                 {**self.manifest, "schema_version": True},
                 {**self.manifest, "schema_version": 2},
                 {**self.manifest, "compatibility_algorithm": []}]
        for entry in [None, [], {}, {"sha256": "a" * 64, "size": True},
                      {"sha256": 7, "size": 1}, {"sha256": "a" * 64, "size": -1},
                      {"sha256": "a" * 64, "size": 8 * 1024 * 1024 + 1}]:
            cases.append({**self.manifest, "files": {"index.html": entry}})
        cases.append({**self.manifest, "files": {**self.manifest["files"], "../index.html": self.manifest["files"]["index.html"]}})
        for malformed in cases:
            with self.subTest(manifest=malformed), self.assertRaises(ValueError):
                validate(malformed)
        self.assertIs(validate(self.manifest), self.manifest)

    def test_duplicate_json_fields_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            load_json(b'{"files": {}, "files": {}}')

    def test_legacy_algorithm_requires_initial_installer(self):
        target = {**self.make_manifest("1.2.1", b"updated"), "compatibility_algorithm": "runtime-v2"}
        with self.mock_release(target, b"updated"):
            self.assertEqual(self.updater.check()["reason"], "compatibility_algorithm_changed")
        with self.assertRaises(ValueError):
            self.updater.apply("v1.2.1")

    def test_unchanged_active_content_is_reused(self):
        self.install("1.2.1", b"updated")
        target = self.make_manifest("1.2.2", b"updated")
        with self.mock_release(target, b"updated") as downloads:
            check = self.updater.check()
            self.assertEqual((check["files"], check["bytes"], check["reused_files"], check["reused_bytes"]), (0, 0, 2, 15))
            self.assertEqual(check["total_bytes"], 15)
            applied = self.updater.apply("v1.2.2")
            self.assertEqual((applied["files"], applied["reused_files"]), (0, 2))
            self.assertEqual(downloads.call_count, 2)
        self.assertEqual(self.updater.asset("index.html").read_bytes(), b"updated")

    def test_corrupt_reuse_is_redownloaded(self):
        self.install("1.2.1", b"updated")
        self.updater.asset("index.html").write_bytes(b"broken")
        target = self.make_manifest("1.2.2", b"updated")
        with self.mock_release(target, b"updated") as downloads:
            self.assertEqual(self.updater.check()["bytes"], 7)
            self.assertEqual(self.updater.apply("v1.2.2")["files"], 1)
            self.assertEqual(downloads.call_count, 3)

    def test_changed_font_downloaded_from_pinned_commit(self):
        target = self.make_manifest("1.2.1", b"old")
        font = b"new font"
        target["files"]["fonts/test.woff2"] = {"size": len(font), "sha256": digest(font)}
        original = self.mock_release(target, b"old")
        with original as downloads:
            read = downloads.side_effect
            downloads.side_effect = lambda url, limit: font if url.endswith("/fonts/test.woff2") else read(url, limit)
            self.updater.check()
            self.updater.apply("v1.2.1")
            self.assertIn("/" + "b" * 40 + "/fonts/test.woff2", downloads.call_args.args[0])
        self.assertEqual(self.updater.asset("fonts/test.woff2").read_bytes(), font)

    def test_unconfirmed_activation_rolls_back_on_restart(self):
        self.install("1.2.1", b"first")
        previous = self.updater.active[0]
        self.install("1.2.2", b"second", confirm=False)
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.asset("index.html").read_bytes(), b"first")
        self.assertEqual(restored.active[0], previous)
        self.assertTrue(previous.is_dir())

    def test_unconfirmed_first_activation_recovers_packaged(self):
        self.install("1.2.1", b"first", confirm=False)
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.asset("index.html").read_bytes(), b"old")
        self.assertIsNone(restored.active)

    def test_confirmation_requires_matching_version(self):
        self.install("1.2.1", b"first", confirm=False)
        with self.assertRaises(ValueError):
            self.updater.confirm("1.2.0")
        self.assertTrue((self.updater.directory / "pending").exists())

    def test_unconfirmed_snapshot_cannot_replace_last_known_good(self):
        self.install("1.2.1", b"first", confirm=False)
        target = self.make_manifest("1.2.2", b"second")
        with self.mock_release(target, b"second"):
            self.updater.check()
            with self.assertRaisesRegex(ValueError, "Confirm or roll back"):
                self.updater.apply("v1.2.2")
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.asset("index.html").read_bytes(), b"old")

    def test_previous_snapshot_retained_and_manual_rollback(self):
        self.install("1.2.1", b"first")
        previous = self.updater.active[0]
        self.install("1.2.2", b"second")
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertTrue(previous.is_dir())
        self.assertEqual(restored.rollback()["dashboard_version"], "1.2.1")
        self.assertEqual(restored.asset("index.html").read_bytes(), b"first")
        self.assertFalse(restored.status()["can_rollback"])

    def test_first_snapshot_can_rollback_to_packaged(self):
        self.install("1.2.1", b"first")
        self.assertEqual(self.updater.rollback()["dashboard_version"], "1.2.0")
        self.assertEqual(self.updater.asset("index.html").read_bytes(), b"old")

    def test_corrupt_active_recovers_valid_previous(self):
        self.install("1.2.1", b"first")
        self.install("1.2.2", b"second")
        self.updater.asset("index.html").write_bytes(b"corrupt")
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.asset("index.html").read_bytes(), b"first")

    def test_corrupt_previous_is_not_rollback_candidate(self):
        self.install("1.2.1", b"first")
        previous = self.updater.asset("index.html")
        self.install("1.2.2", b"second")
        previous.write_bytes(b"corrupt")
        self.assertFalse(self.updater.status()["can_rollback"])
        with self.assertRaises(ValueError):
            self.updater.rollback()
        self.assertEqual(self.updater.asset("index.html").read_bytes(), b"second")

    def test_orphaned_staging_snapshot_removed_without_activation(self):
        self.install("1.2.1", b"first")
        orphan = self.updater.directory / "snapshot-interrupted"
        orphan.mkdir()
        (orphan / "index.html").write_bytes(b"partial")
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertFalse(orphan.exists())
        self.assertEqual(restored.asset("index.html").read_bytes(), b"first")

    def test_pointer_write_failure_keeps_active_and_recovers_on_restart(self):
        self.install("1.2.1", b"first")
        target = self.make_manifest("1.2.2", b"second")
        original = self.updater._write_pointer
        def fail_active(name, value):
            if name == "active":
                raise OSError("disk failure")
            original(name, value)
        with self.mock_release(target, b"second"):
            self.updater.check()
            with patch.object(self.updater, "_write_pointer", side_effect=fail_active):
                with self.assertRaises(OSError):
                    self.updater.apply("v1.2.2")
        self.assertEqual(self.updater.asset("index.html").read_bytes(), b"first")
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.asset("index.html").read_bytes(), b"first")

    def test_failure_after_pointer_replace_keeps_committed_files_for_recovery(self):
        self.install("1.2.1", b"first")
        target = self.make_manifest("1.2.2", b"second")
        original = self.updater._write_pointer
        def fail_after_replace(name, value):
            original(name, value)
            if name == "active":
                raise OSError("directory flush failed after commit")
        with self.mock_release(target, b"second"):
            self.updater.check()
            with patch.object(self.updater, "_write_pointer", side_effect=fail_after_replace):
                with self.assertRaises(OSError):
                    self.updater.apply("v1.2.2")
        self.assertEqual(self.updater.asset("index.html").read_bytes(), b"second")
        self.assertTrue(self.updater.active[0].is_dir())
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.asset("index.html").read_bytes(), b"first")

    def test_partial_file_write_failure_does_not_activate(self):
        target = self.make_manifest("1.2.1", b"updated")
        with self.mock_release(target, b"updated"):
            self.updater.check()
            with patch("src.desktop_update.write_durable", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    self.updater.apply("v1.2.1")
        self.assertIsNone(self.updater.active)
        self.assertEqual(list(self.updater.directory.glob("snapshot-*")), [])
        self.assertEqual(self.updater.asset("index.html").read_bytes(), b"old")

    def test_malformed_release_metadata_rejected(self):
        for release in [[], {}, {"tag_name": [], "assets": []},
                        {"tag_name": "v1.2.1", "assets": [None]},
                        {"tag_name": "v1.2.1", "assets": [{"name": self.installer, "digest": "bad"}]},
                        {"tag_name": "v1.2.1", "assets": [{"name": self.installer, "size": True}]},
                        {"tag_name": "v1.2.1", "assets": [{"name": self.installer}] * 2}]:
            with self.subTest(release=release):
                with patch("src.desktop_update.read_url", return_value=json.dumps(release).encode()):
                    with self.assertRaises(ValueError):
                        self.updater.check()
                self.assertIsNone(self.updater.pending)

    def test_failed_download_preserves_previous_snapshot(self):
        self.install("1.2.1", b"first")
        target = self.make_manifest("1.2.2", b"second")
        with self.mock_release(target, b"bad"):
            self.updater.check()
            with self.assertRaises(ValueError):
                self.updater.apply("v1.2.2")
        restored = DesktopUpdate(self.base, self.data, self.installer)
        self.assertEqual(restored.asset("index.html").read_bytes(), b"first")
        self.assertEqual(len(list(restored.directory.glob("snapshot-*"))), 1)

    def test_optional_release_asset_digest_is_verified(self):
        target = self.make_manifest("1.2.1", b"updated")
        with self.mock_release(target, b"updated"):
            self.updater.check()
            self.updater.release_assets["index.html"]["digest"] = "sha256:" + "0" * 64
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                self.updater.apply("v1.2.1")
        self.assertIsNone(self.updater.active)

    def test_optional_manifest_release_digest_is_verified(self):
        target = self.make_manifest("1.2.1", b"updated")
        with self.mock_release(target, b"updated") as downloads:
            original = downloads.side_effect
            def response(url, limit):
                data = original(url, limit)
                if url == LATEST:
                    release = json.loads(data)
                    release["assets"][1]["digest"] = "sha256:" + "0" * 64
                    return json.dumps(release).encode()
                return data
            downloads.side_effect = response
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                self.updater.check()

    def test_installer_integrity_and_bounded_stream(self):
        for body, length, checksum, valid in [
            (b"installer", "9", digest(b"installer"), True),
            (b"installer", "9", "0" * 64, False),
            (b"short", "9", None, False),
            (b"oversized", "3", None, False),
            (b"data", "invalid", None, False),
            (b"data", str(MAX_INSTALLER + 1), None, False),
            (b"data", "\u0664", None, False),
        ]:
            with self.subTest(body=body, length=length):
                self.updater.installer_release = "v1.2.1"
                self.updater.release_assets = {self.installer: {"digest": "sha256:" + checksum} if checksum else {}}
                response = io.BytesIO(body)
                response.headers = {"Content-Length": length}
                with patch("src.desktop_update.urlopen", return_value=response):
                    if valid:
                        with self.updater.open_installer() as verified:
                            self.assertEqual(verified.read(), body)
                            self.assertEqual(verified.headers["Content-Length"], length)
                    else:
                        with self.assertRaises(ValueError):
                            self.updater.open_installer()

    def prepare_installer(self, callback=None, checksum=True):
        self.updater = DesktopUpdate(self.base, self.data, self.installer, install_callback=callback)
        self.updater.installer_release = "v1.2.1"
        self.updater.release_assets = {self.installer: {"size": 9}}
        if checksum:
            self.updater.release_assets[self.installer]["digest"] = "sha256:" + digest(b"installer")

    def response(self, body=b"installer", length="9"):
        response = io.BytesIO(body)
        response.headers = {"Content-Length": length}
        return response

    def finish_installer(self):
        self.updater.installer_job.worker.join(timeout=5)
        self.assertFalse(self.updater.installer_job.worker.is_alive())
        return self.updater.installer_progress()

    def test_progress_remains_responsive_and_operations_are_single_flight(self):
        self.prepare_installer()
        entered, release = Event(), Event()

        class SlowResponse(io.BytesIO):
            headers = {"Content-Length": "9"}

            def read(response, size=-1):
                if response.tell() == 0:
                    return super(SlowResponse, response).read(3)
                entered.set()
                if not release.wait(5):
                    raise TimeoutError("Test download was not released")
                return super(SlowResponse, response).read(size)

        with patch("src.desktop_update.urlopen", return_value=SlowResponse(b"installer")) as download:
            self.updater.start_installer("v1.2.1")
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(self.updater.installer_progress(), {
                    "phase": "downloading", "version": "v1.2.1", "downloaded_bytes": 3,
                    "total_bytes": 9, "auto_install_supported": False})
                for operation in (lambda: self.updater.start_installer("v1.2.1"),
                                  self.updater.open_installer, self.updater.check):
                    with self.assertRaises(InstallerError) as failure:
                        operation()
                    self.assertEqual(failure.exception.code, "installer_busy")
                self.assertEqual(self.updater.installer_release, "v1.2.1")
                self.assertIsNone(self.updater.installer_job.cache)
            finally:
                release.set()
                self.finish_installer()
            self.assertEqual(download.call_count, 1)
        self.assertEqual(self.updater.installer_progress()["phase"], "ready")

    def test_ready_download_is_reused_by_manual_save_and_automatic_install(self):
        callback = Mock()
        self.prepare_installer(callback)
        with patch("src.desktop_update.urlopen", return_value=self.response()) as download:
            self.updater.start_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["phase"], "ready")
            with self.updater.open_installer() as saved:
                self.assertEqual(saved.read(), b"installer")
            self.updater.install_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["phase"], "installing")
            self.assertEqual(download.call_count, 1)
        callback.assert_called_once()
        path = callback.call_args.args[0]
        self.assertTrue(path.is_absolute())
        self.assertEqual(path.read_bytes(), b"installer")

    def test_auto_install_downloads_and_calls_native_only_after_verification(self):
        callback = Mock(side_effect=lambda path: self.assertEqual(path.read_bytes(), b"installer"))
        self.prepare_installer(callback)
        with patch("src.desktop_update.urlopen", return_value=self.response()):
            self.updater.install_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["phase"], "installing")
        callback.assert_called_once()

    def test_bad_digest_or_partial_download_never_exposes_or_executes_installer(self):
        for body in (b"corrupted", b"partial"):
            with self.subTest(body=body):
                callback = Mock()
                self.prepare_installer(callback)
                with patch("src.desktop_update.urlopen", return_value=self.response(body)):
                    self.updater.install_installer("v1.2.1")
                    state = self.finish_installer()
                self.assertEqual(state["phase"], "error")
                self.assertEqual(state["code"], "installer_verification_failed")
                self.assertIsNone(self.updater.installer_job.cache)
                self.assertEqual(list(self.updater.installer_job.directory.glob("*.part")), [])
                callback.assert_not_called()

    def test_error_allows_retry_and_clears_error_state(self):
        self.prepare_installer()
        with patch("src.desktop_update.urlopen", side_effect=OSError("connection failed")):
            self.updater.start_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["phase"], "error")
        with patch("src.desktop_update.urlopen", return_value=self.response()):
            self.updater.start_installer("v1.2.1")
            state = self.finish_installer()
        self.assertEqual(state["phase"], "ready")
        self.assertNotIn("error", state)

    def test_auto_install_requires_native_callback_and_github_digest(self):
        for callback, checksum, code in ((None, True, "auto_install_unsupported"),
                                         (Mock(), False, "installer_digest_required")):
            self.prepare_installer(callback, checksum)
            with patch("src.desktop_update.urlopen") as download:
                with self.assertRaises(InstallerError) as failure:
                    self.updater.install_installer("v1.2.1")
                self.assertEqual(failure.exception.code, code)
                download.assert_not_called()
            self.assertEqual(self.updater.installer_progress()["phase"], "idle")

    def test_stale_and_invalid_versions_do_not_start_downloads(self):
        self.prepare_installer()
        for tag in (None, [], "v01.2.1", "v1.2.1/evil", "1.2.1", "v1.2.2"):
            with self.subTest(tag=tag), patch("src.desktop_update.urlopen") as download:
                with self.assertRaises(InstallerError):
                    self.updater.start_installer(tag)
                download.assert_not_called()

    def test_corrupted_cached_installer_is_redownloaded_before_execution(self):
        callback = Mock()
        self.prepare_installer(callback)
        with patch("src.desktop_update.urlopen", return_value=self.response()):
            self.updater.start_installer("v1.2.1")
            self.finish_installer()
        self.updater.installer_job.cache[2].write_bytes(b"corrupted")
        with patch("src.desktop_update.urlopen", return_value=self.response()) as download:
            self.updater.install_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["phase"], "installing")
            download.assert_called_once()
        self.assertEqual(callback.call_args.args[0].read_bytes(), b"installer")

    def test_launch_failure_keeps_cached_download_and_allows_retry(self):
        callback = Mock()
        self.prepare_installer(callback)
        with patch("src.desktop_update.urlopen", return_value=self.response()) as download:
            self.updater.install_installer("v1.2.1")
            self.finish_installer()
            self.updater.installer_job.launch_failed()
            self.assertEqual(self.updater.installer_progress()["code"], "installer_launch_failed")
            self.updater.install_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["phase"], "installing")
            download.assert_called_once()
        self.assertEqual(callback.call_count, 2)

    def test_install_callback_failure_is_reported_and_retry_reuses_cache(self):
        callback = Mock(side_effect=OSError("pipe closed"))
        self.prepare_installer(callback)
        with patch("src.desktop_update.urlopen", return_value=self.response()) as download:
            self.updater.install_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["phase"], "error")
            callback.side_effect = None
            self.updater.install_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["phase"], "installing")
            download.assert_called_once()

    def test_check_advertises_auto_install_only_with_native_callback_and_digest(self):
        for checksum in (False, True):
            self.prepare_installer(Mock(), checksum)
            release = {"tag_name": "v1.2.1", "assets": [
                {"name": self.installer, **self.updater.release_assets[self.installer]}]}
            with patch("src.desktop_update.read_url", return_value=json.dumps(release).encode()):
                self.assertEqual(self.updater.check()["auto_install"], checksum)

    def test_release_size_mismatch_and_overall_timeout_are_rejected(self):
        self.prepare_installer()
        with patch("src.desktop_update.urlopen", return_value=self.response(b"data", "4")):
            self.updater.start_installer("v1.2.1")
            self.assertIn("size mismatch", self.finish_installer()["error"])
        with patch("src.desktop_update.urlopen", return_value=self.response()), \
                patch("src.desktop_installer.time.monotonic", side_effect=[0, 1000]):
            self.updater.start_installer("v1.2.1")
            self.assertEqual(self.finish_installer()["code"], "installer_timeout")

    def test_check_keeps_ready_same_release_cache(self):
        self.prepare_installer()
        release = {"tag_name": "v1.2.1", "assets": [
            {"name": self.installer, **self.updater.release_assets[self.installer]}]}
        with patch("src.desktop_update.urlopen", return_value=self.response()) as download:
            self.updater.start_installer("v1.2.1")
            self.finish_installer()
            with patch("src.desktop_update.read_url", return_value=json.dumps(release).encode()):
                self.updater.check()
            with self.updater.open_installer() as saved:
                self.assertEqual(saved.read(), b"installer")
            download.assert_called_once()
