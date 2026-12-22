"""Per-peer TLS forwarding for ExitFlow Smart DNS on Linux."""

import asyncio
import ipaddress
import socket

from agent.smart_dns_policy import read_client_hello


class SniRelay:
    def __init__(self, *, peer_address, source_address, wan, policy, limit=64):
        self.peer_address = ipaddress.IPv4Address(peer_address)
        self.source_address = str(ipaddress.IPv4Address(source_address))
        self.wan = wan.encode("ascii") + b"\0"
        self.policy = policy
        self.limit = limit
        self.sessions = set()

    async def connect(self, name):
        loop = asyncio.get_running_loop()
        addresses = await loop.getaddrinfo(name + ".", 443, family=socket.AF_INET,
                                          type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        for _, _, _, _, destination in addresses:
            address = ipaddress.IPv4Address(destination[0])
            if not address.is_global or address.is_multicast:
                continue
            outbound = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                outbound.setblocking(False)
                outbound.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.wan)
                outbound.bind((self.source_address, 0))
                await loop.sock_connect(outbound, destination)
                return await asyncio.open_connection(sock=outbound)
            except OSError:
                outbound.close()
            except BaseException:
                outbound.close()
                raise
        raise OSError("No reachable public IPv4 destination for this peer")

    @staticmethod
    async def forward(reader, writer):
        while data := await asyncio.wait_for(reader.read(65536), timeout=300):
            writer.write(data)
            await asyncio.wait_for(writer.drain(), timeout=30)
        writer.write_eof()

    async def handle(self, reader, writer):
        upstream = None
        task = asyncio.current_task()
        try:
            peer = writer.get_extra_info("peername")
            if not peer or peer[0] != str(self.peer_address) or len(self.sessions) >= self.limit:
                return
            self.sessions.add(task)
            async with asyncio.timeout(10):
                name, initial = await read_client_hello(reader)
                target = self.policy.target(name)
                if not target:
                    return
                upstream_reader, upstream = await self.connect(target)
                upstream.write(initial)
                await upstream.drain()
            async with asyncio.TaskGroup() as transfers:
                transfers.create_task(self.forward(reader, upstream))
                transfers.create_task(self.forward(upstream_reader, writer))
        except (OSError, EOFError, ValueError, ExceptionGroup):
            # Reject failed inspection, failed peer egress, and broken streams.
            pass
        finally:
            self.sessions.discard(task)
            if upstream:
                upstream.close()
            writer.close()

    async def close_sessions(self):
        sessions = tuple(self.sessions)
        for task in sessions:
            task.cancel()
        await asyncio.gather(*sessions, return_exceptions=True)
