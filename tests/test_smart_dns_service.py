import unittest
from unittest.mock import AsyncMock, patch

try:
    import dns.message
    import dns.rcode
    import dns.rrset
except ModuleNotFoundError as error:
    raise unittest.SkipTest("The RouterOS container tests require dnspython==2.8.0") from error

from agent.smart_dns_policy import DomainPolicy
from agent.smart_dns_service import SmartDns


class SmartDnsTests(unittest.IsolatedAsyncioTestCase):
    def make_service(self, proxy="172.31.253.1"):
        return SmartDns(router="10.0.0.1", proxy_address=proxy,
                        upstream="9.9.9.9", policy=DomainPolicy(["auth.example"]))

    async def lookup(self, service, domain, rrtype):
        query = dns.message.make_query(domain, rrtype)
        return await service.resolve(query.to_wire())

    async def test_protected_types_never_consult_the_upstream(self):
        service = self.make_service()
        with patch("dns.asyncquery.udp_with_fallback", new_callable=AsyncMock) as upstream:
            reply = await self.lookup(service, "AUTH.example.", "A")
            self.assertEqual(reply.answer[0][0].address, "172.31.253.1")
            for rrtype in ("AAAA", "HTTPS", "SVCB", "CNAME", "ANY"):
                reply = await self.lookup(service, "auth.example", rrtype)
                self.assertEqual(reply.rcode(), dns.rcode.NOERROR)
                self.assertEqual(reply.answer, [])
            upstream.assert_not_awaited()

    async def test_unprotected_answers_keep_real_ipv6_destinations(self):
        query = dns.message.make_query("cdn.example", "AAAA")
        original = dns.message.make_response(query)
        original.answer.append(dns.rrset.from_text("cdn.example.", 900, "IN", "AAAA", "2001:4860::1"))
        with patch("dns.asyncquery.udp_with_fallback", return_value=(original, False)):
            self.assertIs(await self.make_service().resolve(query.to_wire()), original)

    async def test_cname_chain_is_rewritten_with_profile_isolation(self):
        service = self.make_service()
        other_profile = self.make_service("172.31.253.2")
        query = dns.message.make_query("login.example", "A")
        upstream = dns.message.make_response(query)
        upstream.answer.extend([
            dns.rrset.from_text("login.example.", 120, "IN", "CNAME", "intermediate.example."),
            dns.rrset.from_text("intermediate.example.", 120, "IN", "CNAME", "auth.example."),
            dns.rrset.from_text("auth.example.", 120, "IN", "A", "192.0.2.1"),
        ])
        with patch("dns.asyncquery.udp_with_fallback", return_value=(upstream, False)):
            reply = await service.resolve(query.to_wire())
            self.assertEqual(reply.answer[0][0].address, "172.31.253.1")
            self.assertTrue(service.policy.protects("login.example"))
            self.assertFalse(other_profile.policy.protects("login.example"))
            reply = await other_profile.resolve(query.to_wire())
            self.assertEqual(reply.answer[0][0].address, "172.31.253.2")
