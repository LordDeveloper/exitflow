"""Bounded asynchronous HTTP/1.1 endpoint over TLS for the ExitFlow agent."""

import asyncio
import hmac
import json
import re
import ssl

from src.agent_transport import MAX_REQUEST, auth_header


INTERFACE_ROUTE = re.compile(rb"/api/interfaces(?:/(ef[0-9a-f]{8})(?:/(config|restart))?)?")


class InterfaceNotFound(Exception):
    pass


class InterfaceConflict(Exception):
    pass


def interface_operation(method, path, body):
    match = INTERFACE_ROUTE.fullmatch(path)
    if not match:
        return 404, {"error": "Route not found."}
    node_id, resource = match.groups()
    if not node_id:
        actions = {b"GET": "list", b"POST": "create"}
    elif resource == b"config":
        actions = {b"GET": "export"}
    elif resource == b"restart":
        actions = {b"POST": "restart"}
    else:
        actions = {b"GET": "get", b"PATCH": "update", b"DELETE": "remove"}
    if method not in actions:
        return 405, {"error": "Method not allowed.", "_allow": b", ".join(actions).decode("ascii")}
    action = actions[method]
    operation = {**body, "action": action}
    if node_id:
        operation["id"] = node_id.decode("ascii")
    return (201 if action == "create" else 200), operation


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
                headers = ""
                if status == 405:
                    headers = f"Allow: {response.pop('_allow')}\r\n"
                elif status == 201:
                    node_id = response.get("result", {}).get("id", "")
                    if isinstance(node_id, str) and re.fullmatch(r"ef[0-9a-f]{8}", node_id):
                        headers = f"Location: /api/interfaces/{node_id}\r\n"
                data = json.dumps(response, ensure_ascii=False).encode()
                reason = {200: "OK", 201: "Created", 400: "Bad Request", 401: "Unauthorized",
                          404: "Not Found", 405: "Method Not Allowed", 409: "Conflict", 503: "Service Unavailable"}[status]
                writer.write((f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
                              f"{headers}Cache-Control: no-store\r\nConnection: close\r\nContent-Length: {len(data)}\r\n\r\n").encode() + data)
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
            method, path, version = request.split(b" ")
            if version != b"HTTP/1.1":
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
            size = fields.get(b"content-length", b"0")
            if (b"transfer-encoding" in fields or not size.isdigit() or len(size) > 4
                    or int(size) > MAX_REQUEST):
                raise ValueError
            has_body = int(size) > 0
            needs_body = ((method == b"POST" and path in {b"/v1/exits", b"/api/interfaces"})
                          or (method == b"PATCH" and INTERFACE_ROUTE.fullmatch(path)))
            if has_body != bool(needs_body) or (has_body and fields.get(b"content-type") != b"application/json"):
                raise ValueError
            body = json.loads(await reader.readexactly(int(size))) if has_body else {}
            if not isinstance(body, dict):
                raise ValueError
            legacy = method == b"POST" and path == b"/v1/exits"
            status, operation = (200, body) if legacy else interface_operation(method, path, body)
            if status >= 400:
                return status, operation
        if self.waiting >= 4:
            return 503, {}
        self.waiting += 1
        try:
            async with self.write_lock:
                result = await asyncio.to_thread(self.operate, operation)
                if not legacy and operation["action"] == "list":
                    result = {**result, "addresses": result["interfaces"], "interfaces": result["exits"]}
                    del result["exits"]
                return status, {"result": result}
        except InterfaceNotFound as error:
            return 404, {"error": str(error)}
        except InterfaceConflict as error:
            return 409, {"error": str(error)}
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
