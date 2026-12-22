import asyncio
import ssl
import unittest

from agent.smart_dns_policy import DomainPolicy, read_client_hello


class DomainPolicyTests(unittest.TestCase):
    def test_exact_and_wildcard_rules_are_label_boundaries(self):
        policy = DomainPolicy(["account.example", "*.login.example"])
        self.assertTrue(policy.protects("ACCOUNT.example."))
        self.assertTrue(policy.protects("auth.eu.login.example"))
        for name in ("sub.account.example", "login.example", "evil-login.example",
                     "account.example.invalid", "account.example.."):
            self.assertFalse(policy.protects(name))

    def test_default_policy_preserves_download_domains(self):
        policy = DomainPolicy()
        self.assertTrue(policy.protects("xsts.auth.xboxlive.com"))
        self.assertTrue(policy.protects("login.steampowered.com"))
        self.assertFalse(policy.protects("download1.gamepass.com"))
        self.assertFalse(policy.protects("cdn.cloudflare.steamstatic.com"))


class ClientHelloTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_client_hello_with_fragmented_tls_records(self):
        outgoing = ssl.MemoryBIO()
        tls = ssl.create_default_context().wrap_bio(
            ssl.MemoryBIO(), outgoing, server_hostname="login.live.com"
        )
        with self.assertRaises(ssl.SSLWantReadError):
            tls.do_handshake()
        initial = outgoing.read()
        body = initial[5:]

        def record(fragment):
            return initial[:3] + len(fragment).to_bytes(2, "big") + fragment

        wire = record(body[:2]) + record(body[2:17]) + record(body[17:])
        reader = asyncio.StreamReader()
        reader.feed_data(wire + b"following data")
        name, raw = await read_client_hello(reader)
        self.assertEqual(name, "login.live.com")
        self.assertEqual(raw, wire)
        self.assertEqual(await reader.readexactly(14), b"following data")

    async def test_rejects_plaintext(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"GET /")
        with self.assertRaises(ValueError):
            await read_client_hello(reader)
