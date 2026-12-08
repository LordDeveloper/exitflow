"""Bounded asynchronous HTTP/1.1 endpoint over TLS for the ExitFlow agent."""

import asyncio
import hmac
import json
import ssl

from src.agent_transport import MAX_REQUEST, auth_header


class AgentHTTP:
    def __init__(self, config, operate, error_type):
        self.authorization = auth_header(config["USER"], config["PASSWORD"], config["PSK"]).encode("ascii")
        self.operate = operate
        self.error_type = error_type
        self.connections = 0
        self.waiting = 0
        self.write_lock = asyncio.Lock()

    async def serve(self, reader, writer):
        self.connections += 1
        status, response = 400, {"error": "Invalid request."}
        try:
            if self.connections > 32:
                status, response = 503, {}
            else:
                status, response = await self.route(reader)
        except (ValueError, EOFError, TimeoutError, asyncio.LimitOverrunError):
            pass
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                data = json.dumps(response, ensure_ascii=False).encode()
                reason = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 503: "Service Unavailable"}[status]
                writer.write((f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
                              f"Cache-Control: no-store\r\nConnection: close\r\nContent-Length: {len(data)}\r\n\r\n").encode() + data)
                await asyncio.wait_for(writer.drain(), 5)
            except (OSError, TimeoutError):
                pass
            finally:
                writer.close()
                self.connections -= 1

    async def route(self, reader):
        async with asyncio.timeout(8):
            raw = await reader.readuntil(b"\r\n\r\n")
            request, *headers = raw[:-4].split(b"\r\n")
            if request != b"POST /v1/exits HTTP/1.1":
                raise ValueError
            fields = {}
            for line in headers:
                key, value = line.split(b":", 1)
                key = key.lower()
                if key in fields:
                    raise ValueError
                fields[key] = value.strip()
            if not hmac.compare_digest(fields.get(b"authorization", b""), self.authorization):
                return 401, {}
            size = fields.get(b"content-length", b"")
            if (b"transfer-encoding" in fields or not size.isdigit() or len(size) > 4
                    or not 1 <= int(size) <= MAX_REQUEST or fields.get(b"content-type") != b"application/json"):
                raise ValueError
            request = json.loads(await reader.readexactly(int(size)))
        if self.waiting >= 4:
            return 503, {}
        self.waiting += 1
        try:
            async with self.write_lock:
                return 200, {"result": await asyncio.to_thread(self.operate, request)}
        except self.error_type as error:
            return 400, {"error": str(error)}
        except (ValueError, OSError):
            return 400, {"error": "The operation failed on the server."}
        finally:
            self.waiting -= 1


async def run(config, certificate, key, operate, error_type, ready):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(certificate, key)
    handler = AgentHTTP(config, operate, error_type)
    server = await asyncio.start_server(handler.serve, config["BIND"], int(config["PORT"]),
                                        ssl=tls, ssl_handshake_timeout=6, limit=8192, backlog=32)
    async with server:
        ready()
        await server.serve_forever()
