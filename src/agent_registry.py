"""Desktop-local agent registry. Enrollment secrets stay outside dashboard backups."""

from contextlib import closing

from src import agent_transport, storage


def dispatch(method, payload):
    if method == "GET":
        with closing(storage.connect_database()) as db:
            return {"servers": [dict(zip(("id", "label", "host", "port"), row))
                                for row in db.execute("SELECT id, label, host, port FROM server_agents ORDER BY id")]}
    action = payload.get("action")
    if action == "register":
        label = payload.get("label")
        if not isinstance(label, str) or not 1 <= len(label.strip()) <= 60 or not label.strip().isprintable():
            raise ValueError("Enter a server name of 1–60 printable characters.")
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
    if action == "forget":
        with closing(storage.connect_database()) as db, db:
            db.execute("DELETE FROM server_agents WHERE id=?", (server_id,))
        return {"removed": server_id}
    if action == "request":
        with closing(storage.connect_database()) as db:
            row = db.execute("SELECT link FROM server_agents WHERE id=?", (server_id,)).fetchone()
        if row is None:
            raise ValueError("Server registration was removed.")
        return agent_transport.dispatch({"link": row[0], "request": payload.get("request")})
    raise ValueError("Unsupported agent operation.")
