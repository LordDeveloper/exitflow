import unittest
from email.message import Message
from urllib.error import HTTPError
from unittest.mock import patch

from server import SMART_DNS_IMAGE_BASE, resolve_smart_dns_asset


class SmartDnsDownloadTests(unittest.TestCase):
    def redirect(self, location):
        headers = Message()
        headers["Location"] = location
        return HTTPError("", 302, "Found", headers, None)

    def test_resolves_latest_and_passes_direct_asset_url(self):
        image = "exitflow-smart-dns-amd64.tar"
        release = "https://github.com/LordDeveloper/exitflow/releases/download/v2.0.121/" + image
        asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1/image?signature=temporary"
        with patch("server.urllib.request.OpenerDirector.open", side_effect=[self.redirect(release), self.redirect(asset)]) as request:
            self.assertEqual(resolve_smart_dns_asset(SMART_DNS_IMAGE_BASE + image), asset)
            self.assertEqual([call.args[0].get_method() for call in request.call_args_list], ["HEAD", "HEAD"])

    def test_refuses_unrelated_redirect_hosts(self):
        with patch("server.urllib.request.OpenerDirector.open", side_effect=self.redirect("https://example.com/image")):
            with self.assertRaisesRegex(ValueError, "did not return"):
                resolve_smart_dns_asset(SMART_DNS_IMAGE_BASE + "exitflow-smart-dns-arm64.tar")
