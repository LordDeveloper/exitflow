"""Authenticated HTTPS transport for the ExitFlow server agent."""

import base64
import hashlib
import http.client
import json
import re
import ssl
from secrets import compare_digest
from urllib.parse import parse_qs, unquote, urlsplit

ACTIONS = {"list", "create", "start", "stop", "restart", "remove", "export"}
MAX_REQUEST = 8192
MAX_RESPONSE = 2 * 1024 * 1024


class AgentTransportError(Exception):
    pass


def parse_link(link):
    if not isinstance(link, str) or not 1 <= len(link) <= 4096 or not link.isascii():
        raise ValueError("Invalid ExitFlow connection link.")
    try:
        url = urlsplit(link)
        query = parse_qs(url.query, strict_parsing=True, keep_blank_values=True, max_num_fields=2)
        host, port = url.hostname, url.port
    except ValueError:
        raise ValueError("Invalid ExitFlow connection link.") from None
    if (url.scheme != "exitflow" or url.path or url.fragment or not host or not port
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host)
            or not url.username or not url.password or set(query) - {"psk", "pin"}
            or any(len(values) != 1 for values in query.values()) or not query.get("psk", [""])[0]):
        raise ValueError("Invalid ExitFlow connection link.")
    user, password, psk = unquote(url.username), unquote(url.password), query["psk"][0]
    pin = query.get("pin", [""])[0].lower()
    if (not re.fullmatch(r"[A-Za-z0-9._~-]{1,128}", user)
            or not all(re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=:@/-]{8,256}", secret)
                       for secret in (password, psk)) or (pin and not re.fullmatch(r"[a-f0-9]{64}", pin))):
        raise ValueError("Invalid ExitFlow credentials or certificate fingerprint.")
    return host, port, user, password, psk, pin


def auth_header(user, password, psk):
    data = f"{user}:{password}".encode("ascii")
    return "ExitFlow " + base64.b64encode(data).decode("ascii") + "." + psk


def dispatch(payload):
    host, port, user, password, psk, pin = parse_link(payload.get("link"))
    request = payload.get("request")
    if not isinstance(request, dict) or not isinstance(request.get("action"), str) or request["action"] not in ACTIONS:
        raise ValueError("Invalid agent request.")
    data = json.dumps(request, ensure_ascii=False).encode()
    if len(data) > MAX_REQUEST:
        raise ValueError("Agent request is too large.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if pin:
        # Trust exactly the certificate in the enrollment link, before sending credentials.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context.load_default_certs()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection(host, port, timeout=70, context=context)
    try:
        connection.connect()
        if pin:
            presented = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
            if not compare_digest(presented, pin):
                raise AgentTransportError("The server certificate differs from the ExitFlow link.")
        connection.request("POST", "/v1/exits", body=data, headers={
            "Content-Type": "application/json",
            "Authorization": auth_header(user, password, psk),
        })
        result = connection.getresponse()
        if result.status == 401:
            raise AgentTransportError("Agent authentication failed. Import its current connection link.")
        if result.status == 503:
            raise AgentTransportError("Agent is busy. Refresh the server state before retrying.")
        response = json.loads(result.read(MAX_RESPONSE + 1))
        if not isinstance(response, dict):
            raise ValueError
        if result.status == 400 and isinstance(response.get("error"), str):
            raise AgentTransportError(response["error"][:500])
        if result.status != 200 or not isinstance(response.get("result"), dict):
            raise ValueError
        return response["result"]
    except ssl.SSLError:
        raise AgentTransportError("Could not verify the agent HTTPS certificate.") from None
    except (OSError, ValueError, http.client.HTTPException):
        raise AgentTransportError("Could not complete the HTTPS agent request. Check the address and port.") from None
    finally:
        connection.close()
