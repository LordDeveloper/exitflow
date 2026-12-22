"""One Smart DNS profile for a RouterOS container and its CHR firewall."""

import asyncio
import ipaddress
import os

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from agent.smart_dns_policy import DomainPolicy
from agent.smart_dns_relay import SniRelay


class SmartDns:
    def __init__(self, *, router, proxy_address, upstream, policy):
        self.router = str(ipaddress.IPv4Address(router))
        self.proxy_address = str(ipaddress.IPv4Address(proxy_address))
        self.upstream = str(ipaddress.IPv4Address(upstream))
        self.policy = policy
        self.lookups = asyncio.Semaphore(64)

    def protected_answer(self, query):
        reply = dns.message.make_response(query)
        reply.flags |= dns.flags.RA
        question = query.question[0]
        if question.rdtype == dns.rdatatype.A:
            reply.answer.append(dns.rrset.from_text(
                question.name, self.policy.ttl, "IN", "A", self.proxy_address
            ))
        return reply

    def classify_cname(self, query, answer):
        # Only follow the CNAME records reachable from the original question.
        cname = {
            rrset.name.canonicalize(): (rrset[0].target.canonicalize(), rrset.ttl)
            for rrset in answer.answer
            if rrset.rdtype == dns.rdatatype.CNAME and len(rrset) == 1
        }
        original = query.question[0].name.canonicalize()
        name = original
        ttl = self.policy.ttl
        visited = set()
        while name in cname and name not in visited:
            visited.add(name)
            name, record_ttl = cname[name]
            ttl = min(ttl, record_ttl)
            if self.policy.explicit_target(name.to_text()):
                self.policy.allow_alias(original.to_text(), name.to_text(), ttl)
                return True
        return False

    async def resolve(self, packet):
        try:
            query = dns.message.from_wire(packet)
        except (dns.exception.DNSException, ValueError):
            return None
        if query.flags & dns.flags.QR:
            return None
        reply = dns.message.make_response(query)
        reply.flags |= dns.flags.RA
        if (len(query.question) != 1 or query.opcode() != dns.opcode.QUERY or
                query.question[0].rdclass != dns.rdataclass.IN):
            reply.set_rcode(dns.rcode.REFUSED)
            return reply
        if self.policy.protects(query.question[0].name.to_text()):
            return self.protected_answer(query)
        if self.lookups.locked():
            reply.set_rcode(dns.rcode.SERVFAIL)
            return reply
        try:
            async with self.lookups:
                answer, _ = await dns.asyncquery.udp_with_fallback(query, self.upstream, timeout=4)
            if self.classify_cname(query, answer):
                return self.protected_answer(query)
            return answer
        except (OSError, dns.exception.DNSException):
            reply.set_rcode(dns.rcode.SERVFAIL)
            return reply

    async def tcp(self, reader, writer):
        try:
            if writer.get_extra_info("peername")[0] != self.router:
                return
            for _ in range(64):
                async with asyncio.timeout(10):
                    length = int.from_bytes(await reader.readexactly(2), "big")
                    reply = await self.resolve(await reader.readexactly(length))
                    if reply is None:
                        return
                    packet = reply.to_wire(max_size=65535, prefer_truncation=True)
                    writer.write(len(packet).to_bytes(2, "big") + packet)
                    await writer.drain()
        except (OSError, EOFError):
            pass
        finally:
            writer.close()


class DnsDatagrams(asyncio.DatagramProtocol):
    def __init__(self, service):
        self.service = service
        self.pending = set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, peer):
        if peer[0] != self.service.router or len(self.pending) >= 64:
            return
        work = asyncio.create_task(self.respond(packet, peer))
        self.pending.add(work)
        work.add_done_callback(self.pending.discard)

    async def respond(self, packet, peer):
        reply = await self.service.resolve(packet)
        if reply is not None:
            limit = max(512, min(1232, reply.request_payload or 512))
            self.transport.sendto(reply.to_wire(max_size=limit, prefer_truncation=True), peer)

    def connection_lost(self, _error):
        for task in self.pending:
            task.cancel()


async def health_reply(reader, writer, router):
    try:
        if writer.get_extra_info("peername")[0] != router:
            return
        async with asyncio.timeout(3):
            headers = await reader.readuntil(b"\r\n\r\n")
            if headers.split(b"\r\n", 1)[0].split()[:2] != [b"GET", b"/health"]:
                return
            body = b"exitflow-smart-dns-ready"
            writer.write(
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
            )
            await writer.drain()
    except (OSError, EOFError, ValueError, asyncio.LimitOverrunError):
        pass
    finally:
        writer.close()


async def serve():
    bind = str(ipaddress.IPv4Address(os.environ["EXITFLOW_LISTEN_IP"]))
    router = os.environ["EXITFLOW_ROUTER_IP"]
    policy = DomainPolicy()
    service = SmartDns(router=router, proxy_address=os.environ["EXITFLOW_PROXY_IP"],
                       upstream=os.environ["EXITFLOW_DNS_UPSTREAM"], policy=policy)
    relay = SniRelay(peer_address=router, source_address=bind, wan=os.environ.get("EXITFLOW_DEVICE", "eth0"),
                     policy=policy)
    async with await asyncio.start_server(service.tcp, bind, 53) as dns_tcp:
        async with await asyncio.start_server(relay.handle, bind, 443) as proxy:
            udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: DnsDatagrams(service), local_addr=(bind, 53)
            )
            try:
                async with await asyncio.start_server(
                    lambda reader, writer: health_reply(reader, writer, service.router), bind, 8080, limit=1024
                ) as health:
                    await asyncio.gather(dns_tcp.serve_forever(), proxy.serve_forever(), health.serve_forever())
            finally:
                udp.close()
                await relay.close_sessions()


if __name__ == "__main__":
    asyncio.run(serve())
