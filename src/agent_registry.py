"""Desktop-local agent registry. Enrollment secrets stay outside dashboard backups."""

from contextlib import closing
import json
import re
import sqlite3
from threading import Lock
from urllib.parse import quote

from src import agent_transport, storage


INVENTORY_LOCKS = tuple(Lock() for _ in range(32))


NODE_FIELDS = ("id", "parent_id", "label", "kind", "protocol", "address", "interface",
               "remote", "endpoint", "endpoint_port", "port", "active", "enabled",
               "activation_pending", "keepalive", "allowed_mode", "mss_enabled", "mss_value",
               "block_quic", "wg_optimization", "optimization_profile", "service_active", "tcp_bbr", "tcp_mtu_probing",
               "node_suspended", "auto_recovery", "last_error", "last_error_at")


def save_inventory(server_id, link, info):
    if not isinstance(info.get("exits"), list):
        return
    snapshot = {
        "host": info.get("host", ""),
        "exits": [{key: node[key] for key in NODE_FIELDS if key in node}
                  for node in info["exits"] if isinstance(node, dict)
                  and isinstance(node.get("id"), str) and node.get("kind") in ("interface", "peer") and node.get("protocol") in ("wireguard", "sstp")],
        "peer_slots": [{key: slot[key] for key in ("parent_id", "address", "available") if key in slot}
                       for slot in info.get("peer_slots", []) if isinstance(slot, dict)],
    }
    with closing(storage.connect_database()) as db, db:
        write_inventory(db, server_id, link, snapshot)


def write_inventory(db, server_id, link, snapshot):
    db.execute("""INSERT INTO server_agent_inventory (server_id, snapshot)
                  SELECT id, ? FROM server_agents WHERE id=? AND link=?
                  ON CONFLICT(server_id) DO UPDATE SET snapshot=excluded.snapshot
                  WHERE server_agent_inventory.snapshot != excluded.snapshot""",
               (json.dumps(snapshot, ensure_ascii=False), server_id, link))


def update_inventory(server_id, link, action, result):
    with closing(storage.connect_database()) as db, db:
        row = db.execute("SELECT snapshot FROM server_agent_inventory WHERE server_id=?", (server_id,)).fetchone()
        snapshot = json.loads(row[0]) if row else {"host": "", "exits": [], "peer_slots": []}
        if action == "bulk-remove":
            removed = set(result.get("removed_ids", []))
            snapshot["exits"] = [node for node in snapshot["exits"] if node["id"] not in removed]
        elif action == "remove":
            removed = result.get("removed")
            if not removed:
                return
            snapshot["exits"] = [node for node in snapshot["exits"]
                                 if node["id"] != removed and node.get("parent_id") != removed]
            snapshot["peer_slots"] = [slot for slot in snapshot["peer_slots"] if slot.get("parent_id") != removed]
        else:
            node_id = result.get("id")
            if not node_id or result.get("kind") not in ("peer", "interface") or result.get("protocol") not in ("wireguard", "sstp"):
                return
            snapshot["exits"] = [node for node in snapshot["exits"] if node["id"] != node_id]
            snapshot["exits"].append({key: result[key] for key in NODE_FIELDS if key in result})
        write_inventory(db, server_id, link, snapshot)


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
        save_inventory(server_id, link, info)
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
        save_inventory(server_id, link, info)
        return {"id": server_id, "info": info}
    if action == "forget":
        with closing(storage.connect_database()) as db, db:
            db.execute("DELETE FROM server_agent_inventory WHERE server_id=?", (server_id,))
            db.execute("DELETE FROM server_agents WHERE id=?", (server_id,))
        return {"removed": server_id}
    if action == "cached-inventory":
        with closing(storage.connect_database()) as db:
            row = db.execute("SELECT snapshot FROM server_agent_inventory WHERE server_id=?", (server_id,)).fetchone()
        return {"inventory": json.loads(row[0]) if row else None}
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
        operation = request.get("action") if isinstance(request, dict) else None
        args = {"link": row[0], "request": request}
        if operation not in ("list", "create", "update", "start", "stop", "restart", "remove", "bulk-remove"):
            return agent_transport.dispatch(args)
        lock = INVENTORY_LOCKS[server_id % len(INVENTORY_LOCKS)]
        if operation == "list":
            with closing(storage.connect_database()) as db:
                before = db.execute("SELECT snapshot FROM server_agent_inventory WHERE server_id=?", (server_id,)).fetchone()
            result = agent_transport.dispatch(args)
            # Live reads must not queue behind a remote write. Only replace
            # the offline cache if no writer has updated it in the meantime.
            if lock.acquire(blocking=False):
                try:
                    with closing(storage.connect_database()) as db:
                        after = db.execute("SELECT snapshot FROM server_agent_inventory WHERE server_id=?", (server_id,)).fetchone()
                    if after == before:
                        save_inventory(server_id, row[0], result)
                finally:
                    lock.release()
            return result
        with lock:
            result = agent_transport.dispatch(args)
            update_inventory(server_id, row[0], operation, result)
            return result
    raise ValueError("Unsupported agent operation.")
