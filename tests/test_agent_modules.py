import json
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from aiohttp.test_utils import TestClient, TestServer

from agent import http_service, state
from src.agent_transport import MAX_REQUEST, auth_header


class HTTPModuleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.calls = []
        config = {"USER": "tester", "PASSWORD": "password", "PSK": "shared-key"}
        self.headers = {"Authorization": auth_header(config["USER"], config["PASSWORD"], config["PSK"])}

        def operate(request):
            self.calls.append(request)
            if request.get("id") == "ef00000002":
                raise http_service.InterfaceNotFound("Exit not found.")
            if request["action"] == "list":
                return {"interfaces": [], "exits": []}
            return {"id": "ef00000001"}

        self.handler = http_service.AgentHTTP(config, operate, ValueError)
        self.client = TestClient(TestServer(http_service.application(self.handler)))
        await self.client.start_server()
        self.addAsyncCleanup(self.client.close)

    async def test_auth_routes_and_response_headers(self):
        response = await self.client.get("/api/interfaces")
        self.assertEqual(response.status, 401)
        self.assertEqual(self.calls, [])
        response = await self.client.get("/api/interfaces", headers=self.headers)
        self.assertEqual((await response.json())["result"], {"interfaces": [], "addresses": []})
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        response = await self.client.post("/api/interfaces", json={"label": "test"}, headers=self.headers)
        self.assertEqual(response.status, 201)
        self.assertEqual(response.headers["Location"], "/api/interfaces/ef00000001")
        response = await self.client.put("/api/interfaces/ef00000001", headers=self.headers)
        self.assertEqual(response.status, 405)
        self.assertEqual(response.headers["Allow"], "GET, PATCH, DELETE")
        response = await self.client.get("/api/interfaces/ef00000002", headers=self.headers)
        self.assertEqual(response.status, 404)

    async def test_bulk_delete_accepts_json_and_preserves_dashboard_scope(self):
        owner = 'a' * 32
        response = await self.client.delete('/api/interfaces', json={'ids': ['ef00000001']},
            headers={**self.headers, 'X-ExitFlow-Dashboard': owner})
        self.assertEqual(response.status, 200)
        self.assertEqual(self.calls[-1], {'action': 'bulk-remove', 'ids': ['ef00000001'], 'dashboard_owner': owner})

    async def test_rejects_invalid_and_oversized_bodies(self):
        for body in ("[]", "{", json.dumps({"label": "x" * MAX_REQUEST})):
            response = await self.client.post("/api/interfaces", data=body,
                                              headers={**self.headers, "Content-Type": "application/json"})
            self.assertEqual(response.status, 400)
        self.assertEqual(self.calls, [])

    async def test_queue_limit_and_legacy_endpoint(self):
        self.handler.operations.records = {str(i): {"state": "queued"} for i in range(8)}
        response = await self.client.get("/api/interfaces", headers=self.headers)
        self.assertEqual(response.status, 503)
        self.handler.operations.records.clear()
        response = await self.client.post("/v1/exits", json={"action": "list"}, headers=self.headers)
        self.assertEqual((await response.json())["result"], {"interfaces": [], "exits": []})

    async def test_parser_rejects_excessive_headers_before_authentication(self):
        response = await self.client.get("/api/interfaces", headers={f"X-Test-{i}": "x" * 1000
                                                                    for i in range(100)})
        self.assertEqual(response.status, 400)
        self.assertEqual(self.calls, [])


class SQLiteModuleTests(unittest.TestCase):
    def test_fresh_database_enforces_peer_allocation_per_parent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            peer = {"id": "ef00000001", "kind": "peer", "protocol": "wireguard",
                    "address": "203.0.113.8", "parent_id": "ef00000003"}
            with state.database(root) as db:
                state.save(db, peer)
                with self.assertRaises(state.DatabaseError):
                    state.save(db, {**peer, "id": "ef00000002"})
                state.save(db, {**peer, "id": "ef00000004", "parent_id": "ef00000005"})
                self.assertEqual(db.execute_sql("SELECT count(*) FROM peers").fetchone()[0], 2)

    def test_current_schema_reads_while_another_connection_holds_the_write_reservation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with state.database(root) as db:
                state.save(db, {"id": "ef00000001", "protocol": "wireguard"})
            with closing(sqlite3.connect(root / "agent.sqlite3")) as writer:
                writer.execute("BEGIN IMMEDIATE")
                with state.database(root) as reader:
                    self.assertEqual(reader.execute_sql("SELECT id FROM peers").fetchone()[0], "ef00000001")
                writer.rollback()

    def test_existing_sqlite_schema_is_readable_and_transactions_roll_back(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            node = {"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8"}
            with closing(sqlite3.connect(root / "agent.sqlite3")) as connection, connection:
                connection.execute("CREATE TABLE peers (id TEXT PRIMARY KEY, protocol TEXT NOT NULL, "
                                   "address TEXT NOT NULL, config TEXT NOT NULL, UNIQUE(protocol, address))")
                connection.execute("PRAGMA user_version = 1")
                connection.execute("INSERT INTO peers VALUES (?, ?, ?, ?)",
                                   (node["id"], node["protocol"], node["address"], json.dumps(node)))
            with state.database(root) as db:
                self.assertEqual(json.loads(db.execute_sql("SELECT config FROM peers").fetchone()[0]), node)
            with self.assertRaises(state.DatabaseError):
                with state.database(root) as db:
                    state.save(db, {**node, "address": "203.0.113.9"})
                    state.save(db, {**node, "id": "ef00000002", "address": "203.0.113.9", "parent_id": "ef00000003"})
                    state.save(db, {**node, "id": "ef00000004", "address": "203.0.113.9", "parent_id": "ef00000003"})
            with state.database(root) as db:
                self.assertEqual(json.loads(db.execute_sql("SELECT config FROM peers").fetchone()[0]), node)

    def test_version_two_migration_preserves_peers_and_scopes_address_slots(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            peer = {"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8",
                    "kind": "peer", "parent_id": "ef00000010"}
            with closing(sqlite3.connect(root / "agent.sqlite3")) as connection, connection:
                connection.execute("""CREATE TABLE peers (
                    id TEXT PRIMARY KEY, protocol TEXT NOT NULL, address TEXT NOT NULL DEFAULT '',
                    kind TEXT NOT NULL DEFAULT 'legacy', parent_id TEXT, config TEXT NOT NULL
                )""")
                connection.execute("""CREATE UNIQUE INDEX peers_parent_address
                    ON peers(parent_id, address) WHERE parent_id IS NOT NULL""")
                connection.execute("PRAGMA user_version = 2")
                connection.execute("INSERT INTO peers VALUES (?, ?, ?, ?, ?, ?)",
                                   (*peer.values(), json.dumps(peer)))
            owned = {**peer, "id": "ef00000002", "dashboard_owner": "a" * 32}
            with state.database(root) as db:
                self.assertEqual(db.user_version, 3)
                self.assertEqual(json.loads(db.execute_sql("SELECT config FROM peers").fetchone()[0]), peer)
                state.save(db, owned)
                state.save(db, {**owned, "id": "ef00000003", "dashboard_owner": "b" * 32})
                with self.assertRaises(state.DatabaseError):
                    state.save(db, {**owned, "id": "ef00000004"})

    def test_legacy_migration_runs_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            legacy = root / "exits" / "ef00000001" / "node.json"
            legacy.parent.mkdir(parents=True)
            node = {"id": "ef00000001", "protocol": "sstp", "address": "203.0.113.8"}
            legacy.write_text(json.dumps(node))
            with state.database(root) as db:
                self.assertEqual(db.user_version, 3)
                self.assertEqual(json.loads(db.execute_sql("SELECT config FROM peers").fetchone()[0]), node)
            legacy.write_text("invalid")
            with state.database(root) as db:
                self.assertEqual(db.execute_sql("SELECT count(*) FROM peers").fetchone()[0], 1)
