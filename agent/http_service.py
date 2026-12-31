"""Bounded aiohttp endpoint over TLS for the ExitFlow agent."""

import asyncio
import hmac
import json
import logging
import re
import ssl

from aiohttp import web
from aiohttp.abc import AbstractAccessLogger

from agent.operations import Operations, OperationRejected, TERMINAL
from src.agent_transport import MAX_REQUEST, auth_header


INTERFACE_ROUTE = re.compile(rb"/api/interfaces(?:/(ef[0-9a-f]{8})(?:/(config|restart))?)?")
OPERATION_ROUTE = re.compile(rb"/api/operations/([0-9a-f]{32})")


class HTTPAccessLogger(AbstractAccessLogger):
    def log(self, request, response, time):
        path = request.path
        if (path not in {"/v1/exits", "/health", "/api/health", "/api/agent/update"}
                and not INTERFACE_ROUTE.fullmatch(path.encode("utf-8"))
                and not OPERATION_ROUTE.fullmatch(path.encode("utf-8"))):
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
        actions = {b"GET": "list", b"POST": "create", b"DELETE": "bulk-remove"}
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
    def __init__(self, config, operate, error_type, *, version=None, start_update=None):
        self.authorization = auth_header(config["USER"], config["PASSWORD"], config["PSK"]).encode("ascii")
        self.operate = operate
        self.error_type = error_type
        self.connections = 0
        self.version = version
        self.start_update = start_update
        self.operations = Operations(operate, self.classify, config.get("_STATE_ROOT"))

    def classify(self, error):
        if isinstance(error, OperationRejected):
            return error.status, error.code, str(error)
        if isinstance(error, InterfaceNotFound):
            return 404, "INTERFACE_NOT_FOUND", str(error)
        if isinstance(error, InterfaceConflict):
            return 409, "INTERFACE_CONFLICT", str(error)
        if isinstance(error, self.error_type):
            return 400, "OPERATION_FAILED", str(error)
        logging.getLogger("exitflow.operations").error("Unexpected operation failure", exc_info=error)
        return 500, "OPERATION_FAILED", "The operation failed on the server. Inspect the Agent journal."

    @staticmethod
    def operation_response(record, success=200, modern=True):
        response = {"operation": Operations.public(record)}
        if record["state"] not in TERMINAL:
            return 202, response
        if record["state"] == "completed":
            result = record["result"]
            if modern and record["action"] == "list":
                result = {**{key: value for key, value in result.items() if key != "exits"},
                          "addresses": result["interfaces"], "interfaces": result["exits"]}
            return success, {**response, "result": result}
        return record["status"], {**response, "error": record["error"], "code": record["code"]}

    async def serve(self, request):
        self.connections += 1
        status, response = 400, {"error": "Invalid request."}
        try:
            if self.connections > 32:
                status, response = 503, {"error": "Too many Agent connections.", "code": "CONNECTION_LIMIT"}
            else:
                status, response = await self.route(request)
        except OperationRejected as error:
            status, response = error.status, {"error": str(error), "code": error.code}
        except TimeoutError:
            status, response = 408, {"error": "Request body deadline exceeded.", "code": "REQUEST_TIMEOUT"}
        except (ValueError, web.HTTPRequestEntityTooLarge, ConnectionError, OSError):
            pass
        except Exception:
            logging.getLogger("exitflow.http").exception("Agent request failed")
            status, response = 503, {"error": "Agent could not persist or execute the operation. Inspect its journal.",
                                     "code": "AGENT_UNAVAILABLE"}
        finally:
            self.connections -= 1
        headers = {"Cache-Control": "no-store"}
        if status == 405:
            headers["Allow"] = response.pop("_allow")
        elif status == 202:
            headers["Location"] = "/api/operations/" + response["operation"]["id"]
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
                          or (method == b"DELETE" and path == b"/api/interfaces")
                          or (method == b"PATCH" and INTERFACE_ROUTE.fullmatch(path)))
            if has_body != bool(needs_body) or (has_body and fields.get(b"content-type") != b"application/json"):
                raise ValueError
            raw = await request.read()
            if len(raw) != int(size):
                raise ValueError
            body = json.loads(raw) if has_body else {}
            if not isinstance(body, dict):
                raise ValueError
            if path in {b"/health", b"/api/health"}:
                if method != b"GET":
                    return 405, {"error": "Method not allowed.", "_allow": "GET"}
                return 200, {"result": {**self.operations.health(), "version": self.version,
                                        "can_update": self.start_update is not None}}
            if path == b"/api/agent/update" and self.start_update is not None:
                if method != b"POST":
                    return 405, {"error": "Method not allowed.", "_allow": "POST"}
                try:
                    await asyncio.to_thread(self.start_update)
                except self.error_type:
                    return 409, {"error": "Could not start the agent update. Check its systemd journal."}
                return 200, {"result": {"started": True}}
            owner = fields.get(b"x-exitflow-dashboard")
            if owner is not None and not re.fullmatch(rb"[a-f0-9]{32}", owner):
                raise ValueError
            tracked = OPERATION_ROUTE.fullmatch(path)
            if tracked:
                operation_id = tracked[1].decode("ascii")
                record = self.operations.records.get(operation_id)
                if record is None or record.get("dashboard_owner") != (owner.decode("ascii") if owner else None):
                    raise OperationRejected(404, "OPERATION_NOT_FOUND", "Operation not found.")
                if method == b"DELETE":
                    record = await self.operations.cancel(operation_id)
                elif method != b"GET":
                    return 405, {"error": "Method not allowed.", "_allow": "GET, DELETE"}
                return self.operation_response(record)
            legacy = method == b"POST" and path == b"/v1/exits"
            status, operation = (200, body) if legacy else interface_operation(method, path, body)
            if status >= 400:
                return status, operation
        operation.pop("dashboard_owner", None)
        if owner:
            operation["dashboard_owner"] = owner.decode("ascii")
        record = await self.operations.submit(operation)
        if fields.get(b"prefer") != b"respond-async":
            await self.operations.wait(record)
        return self.operation_response(record, status, modern=not legacy)


async def run(config, certificate, key, operate, error_type, ready, *, version=None, start_update=None, monitor=None):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(certificate, key)
    logger = logging.getLogger("exitflow.http")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    output = logging.StreamHandler()
    output.setFormatter(logging.Formatter("HTTP %(message)s"))
    logger.addHandler(output)
    execution_logger = logging.getLogger("exitflow.execution")
    execution_logger.setLevel(logging.INFO)
    execution_logger.propagate = False
    execution_output = logging.StreamHandler()
    execution_output.setFormatter(logging.Formatter("EXEC %(message)s"))
    execution_logger.addHandler(execution_output)
    handler = AgentHTTP(config, operate, error_type, version=version, start_update=start_update)
    runner = web.AppRunner(application(handler), access_log=logger, access_log_class=HTTPAccessLogger,
                           keepalive_timeout=5, lingering_time=0)
    await runner.setup()
    monitoring = None
    try:
        site = web.TCPSite(runner, config["BIND"], int(config["PORT"]), ssl_context=tls, backlog=32)
        await site.start()
        logger.info("Listening on %s:%s (HTTPS)", config["BIND"], config["PORT"])
        await asyncio.to_thread(ready)
        if monitor is not None:
            monitoring = asyncio.create_task(monitor(), name="exitflow-network-monitor")
        await asyncio.Event().wait()
    finally:
        if monitoring is not None:
            monitoring.cancel()
            await asyncio.gather(monitoring, return_exceptions=True)
        await runner.cleanup()
        logger.removeHandler(output)
        output.close()
        execution_logger.removeHandler(execution_output)
        execution_output.close()


def application(handler):
    # Bound parser allocations before authentication as well as the total in route().
    app = web.Application(client_max_size=MAX_REQUEST, handler_args={
        "max_headers": 8, "max_line_size": 1024, "max_field_size": 1024,
        "auto_decompress": False,
    })
    app.router.add_route("*", "/{path:.*}", handler.serve)
    async def startup(app):
        await handler.operations.start()

    async def shutdown(app):
        await handler.operations.close()

    app.on_startup.append(startup)
    app.on_shutdown.append(shutdown)
    return app
