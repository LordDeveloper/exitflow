"""Desktop-local agent registry. Enrollment secrets stay outside dashboard backups."""

from contextlib import closing
import re
import sqlite3
from urllib.parse import quote

from src import agent_transport, storage


def dispatch(method, payload):
    if method == "GET":
        with closing(storage.connect_database()) as db:
            return {"servers": [dict(zip(("id", "label", "host", "port"), row))
                                for row in db.execute("SELECT id, label, host, port FROM server_agents ORDER BY id")]}
    action = payload.get("action")
    if action in ("register", "update"):
        label = payload.get("label")
        if not isinstance(label, str) or not 1 <= len(label.strip()) <= 60 or not label.strip().isprintable():
            raise ValueError("Enter a server name of 1–60 printable characters.")
    if action == "register":
        link = payload.get("link")
        host, port, *_ = agent_transport.parse_link(link)
        info = agent_transport.dispatch({"link": link, "request": {"action": "list"}})
        with closing(storage.connect_database()) as db, db:
            (server_id,) = db.execute(
                """INSERT INTO server_agents (label, host, port, link) VALUES (?, ?, ?, ?)
                   ON CONFLICT(host, port) DO UPDATE SET label=excluded.label, link=excluded.link
                   RETURNING id""", (label.strip(), host, port, link)).fetchone()
        return {"id": server_id, "info": info}
    server_id = payload.get("id")
    if type(server_id) is not int or server_id < 1:
        raise ValueError("Invalid server ID.")
    if action == "update":
        with closing(storage.connect_database()) as db:
            row = db.execute("SELECT label, link FROM server_agents WHERE id=?", (server_id,)).fetchone()
        if row is None:
            raise ValueError("Server registration was removed.")
        if "link" in payload:
            if "host" in payload or "port" in payload:
                raise ValueError("Provide either an ExitFlow connection link or an address and port.")
            link = payload["link"]
        else:
            host, port = payload.get("host"), payload.get("port")
            if not isinstance(host, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", host.strip().lower()):
                raise ValueError("Enter a valid server address without a scheme or port.")
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError("Enter a server port from 1 to 65535.")
            _, _, user, password, psk, pin = agent_transport.parse_link(row[1])
            link = (f"exitflow://{quote(user, safe='')}:{quote(password, safe='')}@{host.strip().lower()}:{port}"
                    f"?psk={quote(psk, safe='')}" + (f"&pin={pin}" if pin else ""))
        host, port, *_ = agent_transport.parse_link(link)
        with closing(storage.connect_database()) as db:
            duplicate = db.execute("SELECT id FROM server_agents WHERE host=? AND port=? AND id<>?",
                                   (host, port, server_id)).fetchone()
        if duplicate is not None:
            raise ValueError("Another server is already registered at this address and port.")
        info = agent_transport.dispatch({"link": link, "request": {"action": "list"}})
        try:
            with closing(storage.connect_database()) as db, db:
                updated = db.execute(
                    """UPDATE server_agents SET label=?, host=?, port=?, link=?
                       WHERE id=? AND label=? AND link=? RETURNING id""",
                    (label.strip(), host, port, link, server_id, *row)).fetchone()
                if updated is None:
                    raise ValueError("Server registration changed. Refresh the server list and retry.")
        except sqlite3.IntegrityError:
            raise ValueError("Another server is already registered at this address and port.") from None
        return {"id": server_id, "info": info}
    if action == "forget":
        with closing(storage.connect_database()) as db, db:
            db.execute("DELETE FROM server_agents WHERE id=?", (server_id,))
        return {"removed": server_id}
    if action == "request":
        with closing(storage.connect_database()) as db:
            row = db.execute("SELECT link FROM server_agents WHERE id=?", (server_id,)).fetchone()
        if row is None:
            raise ValueError("Server registration was removed.")
        request = payload.get("request")
        if isinstance(request, dict) and request.get("action") == "agent-status":
            try:
                return agent_transport.dispatch({"link": row[0], "request": request})
            except agent_transport.AgentConnectionRefused:
                return {"connection": "offline"}
            except agent_transport.AgentTransportError as error:
                return {"connection": "unreachable", "detail": str(error)}
        return agent_transport.dispatch({"link": row[0], "request": request})
    raise ValueError("Unsupported agent operation.")
