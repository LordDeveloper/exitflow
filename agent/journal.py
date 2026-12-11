"""Durable operation records and migration for existing Agent installations."""

from contextlib import closing
import json
import os
import sqlite3
import time


def access(path, record=None):
    if path is None:
        return []
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    os.close(descriptor)
    with closing(sqlite3.connect(path, timeout=1)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS operations "
                   "(id TEXT PRIMARY KEY, record TEXT NOT NULL, finished_at REAL)")
        if "finished_at" not in {row[1] for row in db.execute("PRAGMA table_info(operations)")}:
            db.execute("ALTER TABLE operations ADD COLUMN finished_at REAL")
            existing = db.execute("SELECT id, record FROM operations").fetchall()
            db.executemany("UPDATE operations SET finished_at=? WHERE id=?",
                           [(json.loads(raw).get("finished_at"), operation_id) for operation_id, raw in existing])
        if record is None:
            db.execute("CREATE INDEX IF NOT EXISTS operations_finished_at ON operations(finished_at)")
            return [json.loads(row[0]) for row in db.execute("SELECT record FROM operations")]
        db.execute("INSERT OR REPLACE INTO operations (id, record, finished_at) VALUES (?, ?, ?)",
                   (record["id"], json.dumps(record), record.get("finished_at")))
        if record.get("finished_at") is not None:
            db.execute("DELETE FROM operations WHERE finished_at < ?", (time.time() - 86400,))
            db.execute("DELETE FROM operations WHERE id IN (SELECT id FROM operations "
                       "WHERE finished_at IS NOT NULL ORDER BY finished_at DESC LIMIT -1 OFFSET 512)")
    return []
