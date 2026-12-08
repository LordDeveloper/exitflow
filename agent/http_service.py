"""Bounded aiohttp endpoint over TLS for the ExitFlow agent."""

import asyncio
import hmac
import json
import logging
import re
import ssl

from aiohttp import web
from aiohttp.abc import AbstractAccessLogger

from src.agent_transport import MAX_REQUEST, auth_header


INTERFACE_ROUTE = re.compile(rb"/api/interfaces(?:/(ef[0-9a-f]{8})(?:/(config|restart))?)?")


class HTTPAccessLogger(AbstractAccessLogger):
    def log(self, request, response, time):
        path = request.path
        if path != "/v1/exits" and not INTERFACE_ROUTE.fullmatch(path.encode("utf-8")):
            path = "<unknown>"
        method = request.method if request.method in {"GET", "POST", "PATCH", "DELETE", "PUT", "HEAD", "OPTIONS"} else "<unknown>"
        self.logger.info("%s %s %s %s %.3fs", request.remote or "-", method, path, response.status, time)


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

    async def serve(self, request):
        self.connections += 1
        status, response = 400, {"error": "Invalid request."}
        try:
            if self.connections > 32:
                status, response = 503, {}
            else:
                status, response = await self.route(request)
        except (ValueError, TimeoutError, web.HTTPRequestEntityTooLarge, ConnectionError, OSError):
            pass
        finally:
            self.connections -= 1
        headers = {"Cache-Control": "no-store"}
        if status == 405:
            headers["Allow"] = response.pop("_allow")
        elif status == 201:
            node_id = response.get("result", {}).get("id", "")
            if isinstance(node_id, str) and re.fullmatch(r"ef[0-9a-f]{8}", node_id):
                headers["Location"] = f"/api/interfaces/{node_id}"
        result = web.json_response(response, status=status, headers=headers)
        result.force_close()
        return result

    async def route(self, request):
        async with asyncio.timeout(8):
            method, path = request.method.encode("ascii"), request.raw_path.encode("ascii")
            if len(method) + len(path) + 16 + sum(len(key) + len(value) + 4
                                                for key, value in request.raw_headers) > 8192:
                raise ValueError
            fields = {}
            for key, value in request.raw_headers:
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
            raw = await request.read()
            if len(raw) != int(size):
                raise ValueError
            body = json.loads(raw) if has_body else {}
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
    logger = logging.getLogger("exitflow.http")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    output = logging.StreamHandler()
    output.setFormatter(logging.Formatter("HTTP %(message)s"))
    logger.addHandler(output)
    handler = AgentHTTP(config, operate, error_type)
    runner = web.AppRunner(application(handler), access_log=logger, access_log_class=HTTPAccessLogger,
                           keepalive_timeout=5, lingering_time=0)
    await runner.setup()
    try:
        site = web.TCPSite(runner, config["BIND"], int(config["PORT"]), ssl_context=tls, backlog=32)
        await site.start()
        logger.info("Listening on %s:%s (HTTPS)", config["BIND"], config["PORT"])
        ready()
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
        logger.removeHandler(output)
        output.close()


def application(handler):
    # Bound parser allocations before authentication as well as the total in route().
    app = web.Application(client_max_size=MAX_REQUEST, handler_args={
        "max_headers": 8, "max_line_size": 1024, "max_field_size": 1024,
        "auto_decompress": False,
    })
    app.router.add_route("*", "/{path:.*}", handler.serve)
    return app
