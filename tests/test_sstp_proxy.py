import json
import unittest

from server import filter_sstp_response


class SstpProxyTests(unittest.TestCase):
    def test_strips_sensitive_fields_from_routeros_response(self):
        raw = json.dumps([
            {".id": "*1", "name": "sstp-one", "password": "transient-password"},
            {"status": "connected", "nested": {"client-secret": "sensitive"}},
        ])
        self.assertEqual(json.loads(filter_sstp_response(raw)), [
            {".id": "*1", "name": "sstp-one"},
            {"status": "connected", "nested": {}},
        ])


if __name__ == "__main__":
    unittest.main()
