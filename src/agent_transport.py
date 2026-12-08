"""Authenticated HTTPS transport for the ExitFlow server agent."""

import base64
import hashlib
import http.client
import json
import re
import ssl
from secrets import compare_digest
from urllib.parse import parse_qs, unquote, urlsplit

LEGACY_ACTIONS = {"list", "create", "start", "stop", "restart", "remove", "export"}
ACTIONS = LEGACY_ACTIONS | {"get", "update"}
NODE_ID = re.compile(r"ef[0-9a-f]{8}")
MAX_REQUEST = 8192
MAX_RESPONSE = 2 * 1024 * 1024


class AgentTransportError(Exception):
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
    root = "/api/interfaces"
    fields = {key: value for key, value in request.items() if key not in {"action", "id"}}
    if action == "list":
        return "GET", root, None
    if action == "create":
        return "POST", root, fields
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

    def send(method, path, body):
        data = json.dumps(body, ensure_ascii=False).encode() if body is not None else None
        if data and len(data) > MAX_REQUEST:
            raise ValueError("Agent request is too large.")
        connection = http.client.HTTPSConnection(host, port, timeout=70, context=context)
        try:
            connection.connect()
            if pin:
                presented = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
                if not compare_digest(presented, pin):
                    raise AgentTransportError("The server certificate differs from the ExitFlow link.")
            headers = {"Authorization": authorization}
            if data is not None:
                headers["Content-Type"] = "application/json"
            connection.request(method, path, body=data, headers=headers)
            result = connection.getresponse()
            raw = result.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise ValueError
            response = json.loads(raw)
            if not isinstance(response, dict):
                raise ValueError
            return result.status, response
        except ssl.SSLError:
            raise AgentTransportError("Could not verify the agent HTTPS certificate.") from None
        except (OSError, ValueError, http.client.HTTPException):
            raise AgentTransportError("Could not complete the HTTPS agent request. Check the address and port.") from None
        finally:
            connection.close()

    action = request["action"]
    status, response = send(*interface_request(request))
    # Older agents respond with this exact validation error to any request outside /v1/exits.
    legacy = (status == 400 and response.get("error") == "Invalid request.") or (
        status == 404 and response.get("error") == "Route not found.")
    if legacy:
        if action not in LEGACY_ACTIONS:
            raise AgentTransportError("Update the server agent to edit a peer.")
        status, response = send("POST", "/v1/exits", request)
    if status == 401:
        raise AgentTransportError("Agent authentication failed. Import its current connection link.")
    if status == 503:
        raise AgentTransportError("Agent is busy. Refresh the server state before retrying.")
    if status in (400, 404, 405, 409) and isinstance(response.get("error"), str):
        raise AgentTransportError(response["error"][:500])
    result = response.get("result")
    if status not in (200, 201) or not isinstance(result, dict):
        raise AgentTransportError("Invalid agent response.")
    if action == "list" and not legacy:
        if not isinstance(result.get("interfaces"), list) or not isinstance(result.get("addresses"), list):
            raise AgentTransportError("Invalid agent inventory response.")
        return {**result, "exits": result["interfaces"], "interfaces": result["addresses"], "editable": True}
    return result
