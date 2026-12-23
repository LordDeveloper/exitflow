"""SQLite storage for agent peer metadata and migration from file-based state."""

from contextlib import contextmanager
import json
import os
import re

from peewee import DatabaseError, SqliteDatabase

from agent import execution

NODE_ID = re.compile(r"ef[0-9a-f]{8}")


@contextmanager
def database(root):
    execution.check()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = root / "agent.sqlite3"
    os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
    db = SqliteDatabase(path, timeout=execution.remaining(10))
    with db.connection_context():
        execution.check()
        if db.user_version < 3:
            with db.atomic("IMMEDIATE"):
                _migrate(db, root)
        with db.atomic():
            yield db


def _migrate(db, root):
    if db.user_version >= 3:
        return
    if db.user_version == 0:
        db.execute_sql("""CREATE TABLE peers (
            id TEXT PRIMARY KEY, protocol TEXT NOT NULL, address TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'legacy', parent_id TEXT, config TEXT NOT NULL
        )""")
        for legacy_path in sorted((root / "exits").glob("*/node.json")):
            if not NODE_ID.fullmatch(legacy_path.parent.name):
                continue
            node = json.loads(legacy_path.read_text())
            if node.get("id") != legacy_path.parent.name:
                raise ValueError(f"Peer metadata does not match its directory: {legacy_path.parent.name}")
            save(db, node)
        db.user_version = 2
    elif db.user_version == 1:
        # Rebuild the old table: its table-level UNIQUE(protocol,address)
        # constraint cannot be removed with an index migration.
        db.execute_sql("ALTER TABLE peers RENAME TO peers_legacy")
        db.execute_sql("""CREATE TABLE peers (
            id TEXT PRIMARY KEY, protocol TEXT NOT NULL, address TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'legacy', parent_id TEXT, config TEXT NOT NULL
        )""")
        db.execute_sql("""INSERT INTO peers (id, protocol, address, config)
                        SELECT id, protocol, address, config FROM peers_legacy""")
        db.execute_sql("DROP TABLE peers_legacy")
        db.user_version = 2
    db.execute_sql("DROP INDEX IF EXISTS peers_parent_address")
    db.execute_sql("""CREATE UNIQUE INDEX peers_parent_address_owner
                    ON peers(parent_id, address, COALESCE(json_extract(config, '$.dashboard_owner'), ''))
                    WHERE parent_id IS NOT NULL""")
    db.user_version = 3


def save(db, node):
    db.execute_sql("""INSERT INTO peers (id, protocol, address, kind, parent_id, config) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    protocol=excluded.protocol, address=excluded.address, kind=excluded.kind,
                    parent_id=excluded.parent_id, config=excluded.config""",
               (node["id"], node["protocol"], node.get("address", ""), node.get("kind", "legacy"),
                node.get("parent_id"), json.dumps(node)))
