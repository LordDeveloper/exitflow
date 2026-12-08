"""SQLite storage for agent peer metadata and migration from file-based state."""

from contextlib import contextmanager, closing
import json
import os
import re
import sqlite3

NODE_ID = re.compile(r"ef[0-9a-f]{8}")


@contextmanager
def database(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = root / "agent.sqlite3"
    os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    with closing(sqlite3.connect(path, timeout=10)) as db, db:
        if db.execute("PRAGMA user_version").fetchone()[0] == 0:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("PRAGMA user_version").fetchone()[0] == 0:
                db.execute("""CREATE TABLE peers (
                    id TEXT PRIMARY KEY, protocol TEXT NOT NULL, address TEXT NOT NULL, config TEXT NOT NULL,
                    UNIQUE (protocol, address)
                )""")
                for legacy_path in sorted((root / "exits").glob("*/node.json")):
                    if not NODE_ID.fullmatch(legacy_path.parent.name):
                        continue
                    node = json.loads(legacy_path.read_text())
                    if node.get("id") != legacy_path.parent.name:
                        raise ValueError(f"Peer metadata does not match its directory: {legacy_path.parent.name}")
                    save(db, node)
                db.execute("PRAGMA user_version = 1")
            db.commit()
        yield db


def save(db, node):
    db.execute("""INSERT INTO peers (id, protocol, address, config) VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    protocol=excluded.protocol, address=excluded.address, config=excluded.config""",
               (node["id"], node["protocol"], node["address"], json.dumps(node)))
