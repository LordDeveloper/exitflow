import http.client
import json
from pathlib import Path
import tempfile
from threading import Lock, Thread
import unittest
from unittest.mock import Mock

from server import ProxyHandler, ThreadingHTTPServer
from src.desktop_installer import InstallerError


class DesktopUpdateApiTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        self.updater = self.server.desktop_updater = Mock()
        thread = Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.host = f"127.0.0.1:{self.server.server_port}"

    def post(self, action, payload, origin=None):
        connection = http.client.HTTPConnection(self.host, timeout=5)
        self.addCleanup(connection.close)
        connection.request("POST", f"/dashboard/desktop-update/{action}", json.dumps(payload), {
            "Content-Type": "application/json", "Origin": origin or f"http://{self.host}",
        })
        response = connection.getresponse()
        return response.status, response.read()

    def test_confirms_only_explicit_mounted_dashboard_version(self):
        self.updater.confirm.return_value = {"dashboard_version": "2.1.0"}
        status, body = self.post("confirm", {"version": "2.1.0"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["dashboard_version"], "2.1.0")
        self.updater.confirm.assert_called_once_with("2.1.0")

    def test_rollback_routes_to_updater(self):
        self.updater.rollback.return_value = {"dashboard_version": "2.0.0"}
        status, body = self.post("rollback", {})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["dashboard_version"], "2.0.0")
        self.updater.rollback.assert_called_once_with()

    def test_failed_confirmation_returns_json_error(self):
        self.updater.confirm.side_effect = ValueError("Dashboard version does not match")
        status, body = self.post("confirm", {"version": "stale"})
        self.assertEqual(status, 400)
        self.assertIn("version", json.loads(body)["error"])

    def test_cross_origin_rollback_is_rejected(self):
        status, _ = self.post("rollback", {}, origin="https://example.com")
        self.assertEqual(status, 403)
        self.updater.rollback.assert_not_called()

    def test_installer_start_and_install_route_version_to_updater(self):
        for action, target in (("start", self.updater.start_installer), ("install", self.updater.install_installer)):
            target.return_value = {"phase": "downloading", "version": "v2.1.0"}
            status, body = self.post("installer/" + action, {"version": "v2.1.0"})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["phase"], "downloading")
            target.assert_called_once_with("v2.1.0")

    def test_progress_is_routed_and_cross_origin_request_is_rejected(self):
        self.updater.installer_progress.return_value = {"phase": "downloading", "downloaded_bytes": 3, "total_bytes": 9}
        for origin, status in ((f"http://{self.host}", 200), ("https://example.com", 403)):
            connection = http.client.HTTPConnection(self.host, timeout=5)
            self.addCleanup(connection.close)
            connection.request("GET", "/dashboard/desktop-update/installer/progress", headers={"Origin": origin})
            response = connection.getresponse()
            self.assertEqual(response.status, status)
            body = response.read()
            if status == 200:
                self.assertEqual(json.loads(body)["downloaded_bytes"], 3)
        self.updater.installer_progress.assert_called_once_with()

    def test_cross_origin_start_and_install_are_rejected(self):
        for action in ("start", "install"):
            status, _ = self.post("installer/" + action, {"version": "v2.1.0"}, origin="https://example.com")
            self.assertEqual(status, 403)
        self.updater.start_installer.assert_not_called()
        self.updater.install_installer.assert_not_called()

    def test_busy_installer_returns_conflict_and_stable_code(self):
        self.updater.start_installer.side_effect = InstallerError("An installer operation is already running.", "installer_busy", 409)
        status, body = self.post("installer/start", {"version": "v2.1.0"})
        self.assertEqual(status, 409)
        self.assertEqual(json.loads(body)["code"], "installer_busy")

    def test_installer_routes_require_desktop_token(self):
        self.server.desktop_token = b"secret"
        for method, path in (("POST", "installer/start"), ("POST", "installer/install"),
                             ("GET", "installer/progress"), ("GET", "installer")):
            connection = http.client.HTTPConnection(self.host, timeout=5)
            self.addCleanup(connection.close)
            connection.request(method, "/dashboard/desktop-update/" + path, "{}" if method == "POST" else None,
                               {"Origin": f"http://{self.host}", "Content-Type": "application/json"})
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            response.read()

    def test_manual_installer_rejects_cross_origin_request(self):
        connection = http.client.HTTPConnection(self.host, timeout=5)
        self.addCleanup(connection.close)
        connection.request("GET", "/dashboard/desktop-update/installer", headers={"Origin": "https://example.com"})
        response = connection.getresponse()
        self.assertEqual(response.status, 403)
        response.read()
        self.updater.open_installer.assert_not_called()

    def test_served_html_captures_version_under_snapshot_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            html = Path(directory) / "index.html"
            html.write_text("<html><head></head><body>Dashboard</body></html>", encoding="utf-8")
            self.updater.lock = Lock()
            self.updater.asset.return_value = html

            def status():
                self.assertTrue(self.updater.lock.locked())
                return {"dashboard_version": "2.1.0"}

            self.updater.status.side_effect = status
            connection = http.client.HTTPConnection(self.host, timeout=5)
            self.addCleanup(connection.close)
            connection.request("GET", "/")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertIn(b'window.exitflowDesktopVersion = "2.1.0"', response.read())


if __name__ == "__main__":
    unittest.main()
