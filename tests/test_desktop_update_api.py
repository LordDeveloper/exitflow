import http.client
import json
from pathlib import Path
import tempfile
from threading import Lock, Thread
import unittest
from unittest.mock import Mock

from server import ProxyHandler, ThreadingHTTPServer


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
