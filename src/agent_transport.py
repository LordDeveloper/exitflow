"""Authenticated HTTPS transport for the ExitFlow server agent."""

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl
import threading
import time
from secrets import compare_digest
from urllib.parse import parse_qs, unquote, urlsplit

LEGACY_ACTIONS = {"list", "create", "start", "stop", "restart", "remove", "export"}
ACTIONS = LEGACY_ACTIONS | {"bulk-remove", "get", "update", "agent-status", "agent-update"}
NODE_ID = re.compile(r"ef[0-9a-f]{8}")
MAX_REQUEST = 8192
MAX_RESPONSE = 2 * 1024 * 1024
REQUEST_TIMEOUT = 75
OPERATION_ID = re.compile(r"[0-9a-f]{32}")


class AgentTransportError(Exception):
    pass


class AgentConnectionRefused(AgentTransportError):
    pass


def parse_link(link):
    if not isinstance(link, str) or len(link) > 4096:
        raise ValueError("Invalid ExitFlow connection link.")
    # Terminals and messaging apps can wrap a displayed enrollment link or add bidi marks.
    link = re.sub(r"[\s\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", "", link)
    if not link or not link.isascii():
        raise ValueError("Invalid ExitFlow connection link.")
    try:
        url = urlsplit(link)
        query = parse_qs(url.query.replace("+", "%2B"), strict_parsing=True, keep_blank_values=True, max_num_fields=2)
        host, port = url.hostname, url.port
    except ValueError:
        raise ValueError("Invalid ExitFlow connection link.") from None
    if (url.scheme != "exitflow" or url.path not in ("", "/") or url.fragment or not host or not port
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host)
            or not url.username or not url.password or set(query) - {"psk", "pin"}
            or any(len(values) != 1 for values in query.values()) or not query.get("psk", [""])[0]):
        raise ValueError("Invalid ExitFlow connection link.")
    user, password, psk = unquote(url.username), unquote(url.password), query["psk"][0]
    pin = query.get("pin", [""])[0].strip().lower()
    pin = re.sub(r"^sha256(?: fingerprint=|:)", "", pin)
    if re.fullmatch(r"(?:[a-f0-9]{2}:){31}[a-f0-9]{2}", pin):
        pin = pin.replace(":", "")
    if not re.fullmatch(r"[!-~]{1,128}", user) or ":" in user:
        raise ValueError("Invalid ExitFlow username.")
    if not re.fullmatch(r"[ -~]{1,256}", password):
        raise ValueError("Invalid ExitFlow password.")
    if not re.fullmatch(r"[!-~]{1,256}", psk):
        raise ValueError("Invalid ExitFlow PSK.")
    if "pin" in query and not re.fullmatch(r"[a-f0-9]{64}", pin):
        raise ValueError("The ExitFlow certificate fingerprint must contain 64 hexadecimal digits.")
    return host, port, user, password, psk, pin


def auth_header(user, password, psk):
    data = f"{user}:{password}".encode("ascii")
    return "ExitFlow " + base64.b64encode(data).decode("ascii") + "." + psk


def interface_request(request):
    action = request["action"]
    if action == "agent-status":
        return "GET", "/api/health", None
    if action == "agent-update":
        return "POST", "/api/agent/update", None
    root = "/api/interfaces"
    fields = {key: value for key, value in request.items() if key not in {"action", "id"}}
    if action == "list":
        return "GET", root, None
    if action == "create":
        return "POST", root, fields
    if action == "bulk-remove":
        return "DELETE", root, fields
    node_id = request.get("id")
    if not isinstance(node_id, str) or not NODE_ID.fullmatch(node_id):
        raise ValueError("Invalid exit ID.")
    path = f"{root}/{node_id}"
    if action == "restart":
        return "POST", path + "/restart", None
    if action == "export":
        return "GET", path + "/config", None
    if action == "update":
        return "PATCH", path, fields
    if action in ("start", "stop"):
        return "PATCH", path, {"enabled": action == "start"}
    return ("DELETE" if action == "remove" else "GET"), path, None


def dispatch(payload):
    host, port, user, password, psk, pin = parse_link(payload.get("link"))
    request = payload.get("request")
    if not isinstance(request, dict) or not isinstance(request.get("action"), str) or request["action"] not in ACTIONS:
        raise ValueError("Invalid agent request.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if pin:
        # Trust exactly the certificate in the enrollment link, before sending credentials.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context.load_default_certs()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    authorization = auth_header(user, password, psk)
    action = request["action"]
    owner = request.get("dashboard_owner")
    if owner is not None and (not isinstance(owner, str) or not re.fullmatch(r"[a-f0-9]{32}", owner)):
        raise ValueError("Invalid dashboard owner.")
    request = {key: value for key, value in request.items() if key != "dashboard_owner"}
    deadline = time.monotonic() + (8 if action == "agent-status" else REQUEST_TIMEOUT)

    def remaining():
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise AgentTransportError("Agent request timed out. Refresh the server state before retrying the same request.")
        return timeout

    def send(method, path, body):
        data = json.dumps(body, ensure_ascii=False).encode() if body is not None else None
        if data and len(data) > MAX_REQUEST:
            raise ValueError("Agent request is too large.")
        timeout = min(20 if method == "GET" else 70, remaining())
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        watchdog = None
        try:
            try:
                connection.connect()
            except ConnectionRefusedError:
                if action == "agent-status":
                    raise AgentConnectionRefused("The agent port refused the connection.") from None
                raise
            transport_socket = connection.sock

            def interrupt():
                try:
                    transport_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            # Socket timeouts reset on incoming bytes; also bound slow response streams.
            watchdog = threading.Timer(remaining(), interrupt)
            watchdog.daemon = True
            watchdog.start()
            if pin:
                presented = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
                if not compare_digest(presented, pin):
                    raise AgentTransportError(
                        f"The server certificate differs from the ExitFlow link. "
                        f"stage=agent-https-pin target={host}:{port} mode=direct "
                        f"SHA-256 expected={pin} actual={presented}")
            headers = {"Authorization": authorization}
            if owner:
                headers["X-ExitFlow-Dashboard"] = owner
            if data is not None:
                headers["Content-Type"] = "application/json"
            connection.request(method, path, body=data, headers=headers)
            connection.sock.settimeout(min(timeout, remaining()))
            result = connection.getresponse()
            raw = result.read(MAX_RESPONSE + 1)
            remaining()
            if len(raw) > MAX_RESPONSE:
                raise ValueError
            response = json.loads(raw)
            if not isinstance(response, dict):
                raise ValueError
            return result.status, response
        except ssl.SSLError:
            remaining()
            raise AgentTransportError("Could not verify the agent HTTPS certificate.") from None
        except TimeoutError:
            raise AgentTransportError("Agent request timed out. Refresh the server state before retrying the same request.") from None
        except (OSError, ValueError, http.client.HTTPException):
            remaining()
            raise AgentTransportError("Could not complete the HTTPS agent request. Check the address and port.") from None
        finally:
            if watchdog is not None:
                watchdog.cancel()
            connection.close()

    if "ensure_address" in request:
        if type(request["ensure_address"]) is not bool:
            raise ValueError("ensure_address must be a boolean.")
        if request["ensure_address"]:
            if action != "create" or request.get("protocol") != "wireguard" or not NODE_ID.fullmatch(str(request.get("parent_id", ""))):
                raise ValueError("Custom addresses require a WireGuard server peer.")
            capability_status, capability = send("GET", "/api/interfaces", None)
            options = capability.get("result", {}).get("create_options", []) if isinstance(capability.get("result"), dict) else []
            if capability_status == 401:
                raise AgentTransportError("Agent authentication failed. Import its current connection link.")
            if capability_status != 200 or not isinstance(options, list) or "custom_address" not in options:
                raise AgentTransportError("Update the server agent before adding persistent custom IPv4 addresses.")

    host_tcp = {"tcp_bbr", "tcp_mtu_probing"}.intersection(request)
    optimization = {key: request[key] for key in ("mss_enabled", "mss_value", "block_quic", "optimization_profile", *host_tcp) if key in request}
    if optimization:
        if action not in ("create", "update"):
            raise ValueError("Network optimization is only supported when creating or updating a WireGuard node.")
        if host_tcp and action != "update":
            raise ValueError("Host TCP settings require a node update.")
        if "tcp_mtu_probing" in host_tcp and (type(request["tcp_mtu_probing"]) is not int
                                             or request["tcp_mtu_probing"] not in (0, 1, 2)):
            raise ValueError("Invalid TCP MTU probing mode.")
        if "optimization_profile" in optimization and (action != "update"
                or optimization["optimization_profile"] not in ("balanced", "xbox", "speed", "lowMtu", "custom")):
            raise ValueError("Invalid WireGuard optimization profile.")
        for key in ("mss_enabled", "block_quic", "tcp_bbr"):
            if key in optimization and type(optimization[key]) is not bool:
                raise ValueError(f"{key} must be a boolean.")
        if "mss_value" in optimization and (type(optimization["mss_value"]) is not int
                or not 536 <= optimization["mss_value"] <= 65495):
            raise ValueError("TCP MSS must be an integer from 536 to 65495.")
        capability_status, capability = send("GET", "/api/interfaces", None)
        options = capability.get("result", {}).get("create_options", []) if isinstance(capability.get("result"), dict) else []
        if capability_status == 401:
            raise AgentTransportError("Agent authentication failed. Import its current connection link.")
        required = "tcp_optimization" if host_tcp else "wg_optimization"
        if (capability_status != 200 or not isinstance(options, list) or required not in options
                or ("optimization_profile" in optimization and "optimization_profile" not in options)):
            raise AgentTransportError("Update the server agent before configuring WireGuard network optimization.")
    status, response = send(*interface_request(request))
    # Older agents respond with this exact validation error to any request outside /v1/exits.
    legacy = (status == 400 and response.get("error") == "Invalid request.") or (
        status == 404 and response.get("error") == "Route not found.")
    if legacy:
        if action == "agent-status":
            status, response = send("POST", "/v1/exits", {"action": "list"})
        elif action == "agent-update":
            raise AgentTransportError("این ایجنت از به‌روزرسانی راه دور پشتیبانی نمی‌کند.")
        elif action == "bulk-remove":
            raise AgentTransportError("Update the server agent before bulk peer removal.")
        elif action not in LEGACY_ACTIONS:
            raise AgentTransportError("Update the server agent to edit a peer.")
        else:
            status, response = send("POST", "/v1/exits", request)
    operation_id = None
    while status == 202:
        operation = response.get("operation")
        if (not isinstance(operation, dict) or not isinstance(operation.get("id"), str)
                or not OPERATION_ID.fullmatch(operation["id"])
                or operation.get("state") not in {"queued", "running"}
                or operation_id is not None and operation["id"] != operation_id):
            raise AgentTransportError("Invalid agent operation response.")
        operation_id = operation["id"]
        time.sleep(min(0.5, remaining()))
        status, response = send("GET", f"/api/operations/{operation_id}", None)
    if status == 401:
        raise AgentTransportError("Agent authentication failed. Import its current connection link.")
    if status == 503:
        message = response.get("error")
        raise AgentTransportError(message[:500] if isinstance(message, str) and message
                                  else "Agent is busy or unavailable. Refresh the server state before retrying.")
    if 400 <= status <= 599 and isinstance(response.get("error"), str):
        raise AgentTransportError(response["error"][:500])
    operation = response.get("operation")
    if (operation is not None or operation_id is not None) and (
            not isinstance(operation, dict) or operation.get("state") != "completed"
            or operation_id is not None and operation.get("id") != operation_id):
        raise AgentTransportError("Agent operation did not complete. Refresh the server state before retrying.")
    result = response.get("result")
    if status not in (200, 201) or not isinstance(result, dict):
        raise AgentTransportError("Invalid agent response.")
    if optimization and any(type(result.get(key)) is not type(value) or result.get(key) != value
                            for key, value in optimization.items()):
        raise AgentTransportError("Agent did not confirm the requested network optimization settings. Refresh the node before retrying.")
    if action == "agent-status":
        return {"connection": "connected", "version": result.get("version"),
                "can_update": result.get("can_update") is True}
    if action == "list" and not legacy:
        if not isinstance(result.get("interfaces"), list) or not isinstance(result.get("addresses"), list):
            raise AgentTransportError("Invalid agent inventory response.")
        return {**result, "exits": result["interfaces"], "interfaces": result["addresses"], "editable": True}
    return result
