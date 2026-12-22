import asyncio
import ssl
import unittest
from unittest.mock import AsyncMock

from agent.smart_dns_policy import DomainPolicy
from agent.smart_dns_relay import SniRelay


def hello(host):
    outgoing = ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=host)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        return outgoing.read()
    raise AssertionError("Expected ClientHello bytes")


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.relay = SniRelay(peer_address="127.0.0.1", source_address="192.0.2.1",
                              wan="eth0", policy=DomainPolicy(["auth.example"]))
        self.server = await asyncio.start_server(self.relay.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        await self.relay.close_sessions()

    async def request(self, name):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write(hello(name))
            writer.write_eof()
            return await asyncio.wait_for(reader.read(), timeout=3)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_unlisted_name_is_rejected_before_connection(self):
        self.relay.connect = AsyncMock(side_effect=AssertionError("Unexpected upstream"))
        self.assertEqual(await self.request("other.example"), b"")
        self.relay.connect.assert_not_awaited()

    async def test_unavailable_egress_closes_connection(self):
        self.relay.connect = AsyncMock(side_effect=OSError("Link unavailable"))
        self.assertEqual(await self.request("auth.example"), b"")
        self.relay.connect.assert_awaited_once_with("auth.example")

    async def test_client_hello_is_forwarded_unchanged(self):
        observed = asyncio.get_running_loop().create_future()

        async def destination(reader, writer):
            try:
                observed.set_result(await reader.read())
                writer.write(b"remote reply")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        async with await asyncio.start_server(destination, "127.0.0.1", 0) as remote:
            port = remote.sockets[0].getsockname()[1]

            async def connect(_):
                return await asyncio.open_connection("127.0.0.1", port)

            self.relay.connect = AsyncMock(side_effect=connect)
            initial = hello("auth.example")
            reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
            try:
                writer.write(initial)
                writer.write_eof()
                self.assertEqual(await asyncio.wait_for(reader.read(), timeout=3), b"remote reply")
                self.assertEqual(await observed, initial)
            finally:
                writer.close()
                await writer.wait_closed()
