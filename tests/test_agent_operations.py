"""Exercise the actual HTTP scheduler without requiring privileged networking."""

import asyncio
import json
import sqlite3
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from aiohttp import ClientSession, web

from agent import execution
from agent.http_service import AgentHTTP, application
from agent.operations import DEADLINES, Operations, OperationRejected


CONFIG = {"USER": "tester", "PASSWORD": "secret-password", "PSK": "secret-psk"}


class OperationTests(unittest.IsolatedAsyncioTestCase):
    async def setup_runtime(self, operate, root=None):
        runtime = Operations(operate, lambda error: (400, "TEST_ERROR", str(error)), root)
        await runtime.start()
        self.addAsyncCleanup(runtime.close)
        return runtime

    async def test_legacy_journal_migrates_and_prunes_without_sqlite_json_functions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "operations.sqlite3"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE operations (id TEXT PRIMARY KEY, record TEXT NOT NULL)")
                db.execute("INSERT INTO operations VALUES (?, ?)",
                           ("old", json.dumps({"id": "old", "state": "completed", "finished_at": 1})))
            runtime = await self.setup_runtime(lambda request: {"ok": True}, directory)
            record = await runtime.submit({"action": "restart"})
            await runtime.wait(record)
            self.assertEqual(record["state"], "completed")
            with sqlite3.connect(path) as db:
                rows = db.execute("SELECT id, finished_at FROM operations").fetchall()
            self.assertEqual(rows, [(record["id"], record["finished_at"])])

    async def test_queued_running_completed_and_duplicate_request(self):
        entered, release = threading.Event(), threading.Event()
        calls = []

        def operate(payload):
            calls.append(payload)
            entered.set()
            release.wait(2)
            return {"id": "ef00000001"}

        runtime = await self.setup_runtime(operate)
        try:
            payload = {"action": "create", "request_id": "a" * 32}
            record = await runtime.submit(payload)
            self.assertEqual(record["state"], "queued")
            await asyncio.to_thread(entered.wait, 1)
            self.assertEqual(record["state"], "running")
            self.assertIs(await runtime.submit(payload), record)
            with self.assertRaises(OperationRejected) as rejected:
                await runtime.submit({**payload, "label": "different"})
            self.assertEqual(rejected.exception.status, 409)
            release.set()
            await runtime.wait(record)
            self.assertEqual(record["state"], "completed")
            self.assertEqual(len(calls), 1)
        finally:
            release.set()

    async def test_deadline_marks_terminal_and_cancels_execution_context(self):
        exited = threading.Event()

        def operate(payload):
            try:
                while not execution.current.get().cancelled.wait(0.01):
                    execution.check()
                execution.check()
            finally:
                exited.set()

        runtime = await self.setup_runtime(operate)
        with patch.dict(DEADLINES, create=0.08):
            record = await runtime.submit({"action": "create"})
            await runtime.wait(record)
        self.assertEqual(record["state"], "timed_out")
        self.assertEqual(record["status"], 504)
        self.assertTrue(await asyncio.to_thread(exited.wait, 1))

    async def test_failed_operation_has_actionable_terminal_error(self):
        def fail(payload):
            raise ValueError("WireGuard key generation failed")

        runtime = await self.setup_runtime(fail)
        record = await runtime.submit({"action": "create"})
        await runtime.wait(record)
        self.assertEqual(record["state"], "failed")
        self.assertIn("key generation", record["error"])

    async def test_failed_request_retry_keeps_old_terminal_record_and_can_recover(self):
        calls = 0

        def operate(payload):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise ValueError("Activation interrupted")
            return {"id": "ef00000001"}

        runtime = await self.setup_runtime(operate)
        payload = {"action": "create", "request_id": "recover"}
        first = await runtime.submit(payload)
        await runtime.wait(first)
        await asyncio.sleep(0)
        recovered = await runtime.submit(payload)
        await runtime.wait(recovered)
        self.assertNotEqual(first["id"], recovered["id"])
        self.assertEqual(first["state"], "failed")
        self.assertEqual(recovered["state"], "completed")

    async def test_queued_operation_deadline_expires_without_starting_second_worker(self):
        release = threading.Event()
        entered = threading.Event()
        calls = []

        def operate(payload):
            calls.append(payload["request_id"])
            entered.set()
            release.wait(2)
            return {}

        runtime = await self.setup_runtime(operate)
        try:
            first = await runtime.submit({"action": "create", "request_id": "first"})
            self.assertTrue(await asyncio.to_thread(entered.wait, 1))
            with patch.dict(DEADLINES, create=0.05):
                queued = await runtime.submit({"action": "create", "request_id": "queued"})
                await runtime.wait(queued)
            self.assertEqual(queued["state"], "timed_out")
            self.assertEqual(calls, ["first"])
        finally:
            release.set()
            await runtime.wait(first)

    async def test_queue_is_bounded_and_queued_work_can_be_cancelled(self):
        release = threading.Event()
        runtime = await self.setup_runtime(lambda payload: release.wait(2) or {})
        try:
            records = [await runtime.submit({"action": "create", "request_id": str(i)}) for i in range(8)]
            with self.assertRaises(OperationRejected) as rejected:
                await runtime.submit({"action": "create", "request_id": "overflow"})
            self.assertEqual(rejected.exception.code, "QUEUE_FULL")
            await runtime.cancel(records[-1]["id"])
            self.assertEqual(records[-1]["state"], "cancelled")
        finally:
            release.set()

    async def test_restart_reconciles_interrupted_and_preserves_completed_operations(self):
        with tempfile.TemporaryDirectory() as temp:
            runtime = await self.setup_runtime(lambda payload: {"id": "ef00000001"}, temp)
            record = await runtime.submit({"action": "create", "request_id": "completed"})
            await runtime.wait(record)
            # Model an abrupt process exit after a durable running transition.
            interrupted = {**record, "id": "b" * 32, "request_id": "interrupted", "state": "running"}
            interrupted.pop("finished_at")
            await runtime._persist(interrupted)
            await runtime.close()
            recovered = await self.setup_runtime(lambda payload: self.fail("Must not rerun after restart"), temp)
            self.assertEqual(recovered.records["b" * 32]["code"], "AGENT_RESTARTED")
            self.assertEqual(recovered.records["b" * 32]["state"], "failed")
            replay = await recovered.submit({"action": "create", "request_id": "completed"})
            self.assertEqual(replay["result"], {"id": "ef00000001"})
            self.assertEqual((Path(temp) / "operations.sqlite3").stat().st_mode & 0o777, 0o600)
            await recovered.close()

    async def test_transient_sqlite_lock_retries_before_running_mutation(self):
        calls = []
        runtime = await self.setup_runtime(lambda payload: calls.append(payload["action"]) or {})
        locked = sqlite3.OperationalError("database is locked")
        locked.sqlite_errorcode = sqlite3.SQLITE_BUSY
        journal = runtime._journal

        def write_once_locked(record):
            if record["state"] == "queued" and not attempted:
                attempted.append(record["id"])
                raise locked
            return journal(record)

        attempted = []
        with patch.object(runtime, "_journal", side_effect=write_once_locked):
            record = await runtime.submit({"action": "stop", "id": "ef8068e8a0"})
            await runtime.wait(record)
        self.assertEqual(attempted, [record["id"]])
        self.assertEqual(record["state"], "completed")
        self.assertEqual(calls, ["stop"])

    async def test_journal_timeout_is_reported_without_running_mutation(self):
        runtime = await self.setup_runtime(lambda payload: self.fail("Mutation must not run"))
        release = threading.Event()
        try:
            with patch("agent.operations.JOURNAL_TIMEOUT", 0.01), self.assertLogs("exitflow.operations") as logs, \
                    patch.object(runtime, "_journal", side_effect=lambda record: release.wait(1)):
                with self.assertRaises(OperationRejected) as rejected:
                    await runtime.submit({"action": "stop", "id": "ef8068e8a0"})
        finally:
            release.set()
        self.assertEqual(rejected.exception.code, "JOURNAL_UNAVAILABLE")
        self.assertIn("timed out after 0.01s", logs.output[0])

    async def test_inventory_remains_available_when_journal_blocks_mutations(self):
        calls = []
        runtime = await self.setup_runtime(lambda payload: calls.append(payload["action"]) or {"exits": []})
        with patch.object(runtime, "_journal", side_effect=sqlite3.OperationalError("database is locked")):
            with self.assertRaises(OperationRejected) as rejected:
                await runtime.submit({"action": "stop", "id": "ef8068e8a0"})
            self.assertEqual(rejected.exception.code, "JOURNAL_UNAVAILABLE")
            inventory = await runtime.submit({"action": "list"})
            await runtime.wait(inventory)
            self.assertEqual(inventory["result"], {"exits": []})
            self.assertEqual(calls, ["list"])

    async def test_read_discovery_is_coalesced_and_invalidated_by_mutation(self):
        calls = []
        runtime = await self.setup_runtime(lambda payload: calls.append(payload["action"]) or {})
        first = await runtime.submit({"action": "list"})
        await runtime.wait(first)
        self.assertIs(await runtime.submit({"action": "list"}), first)
        mutation = await runtime.submit({"action": "create"})
        await runtime.wait(mutation)
        second = await runtime.submit({"action": "list"})
        await runtime.wait(second)
        self.assertEqual(calls, ["list", "create", "list"])


class HTTPResponsivenessTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.entered, self.release = threading.Event(), threading.Event()

        def operate(payload):
            if payload["action"] == "create":
                self.entered.set()
                self.release.wait(3)
                execution.check()
                return {"id": "ef00000001"}
            return {"interfaces": [], "exits": []}

        self.handler = AgentHTTP(CONFIG, operate, ValueError)
        self.runner = web.AppRunner(application(self.handler))
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", 0).start()
        self.base = f"http://127.0.0.1:{self.runner.addresses[0][1]}"
        self.client = ClientSession(headers={"Authorization": self.handler.authorization.decode()})

    async def asyncTearDown(self):
        self.release.set()
        await self.client.close()
        await self.runner.cleanup()

    async def test_provisioning_does_not_block_health_or_inventory(self):
        async with self.client.post(self.base + "/api/interfaces", json={"server_interface": True},
                                    headers={"Prefer": "respond-async"}) as response:
            self.assertEqual(response.status, 202)
            operation = (await response.json())["operation"]
        self.assertTrue(await asyncio.to_thread(self.entered.wait, 1))
        async with asyncio.timeout(1):
            async with self.client.get(self.base + "/health") as response:
                health = (await response.json())["result"]
                self.assertEqual(health["active_operations"], 1)
            async with self.client.get(self.base + "/api/interfaces") as response:
                self.assertEqual(response.status, 200)
                self.assertEqual((await response.json())["result"]["interfaces"], [])
        self.release.set()
        await self.handler.operations.wait(self.handler.operations.records[operation["id"]])
        async with self.client.get(self.base + "/api/operations/" + operation["id"]) as response:
            result = await response.json()
            self.assertEqual(result["operation"]["state"], "completed")
            self.assertEqual(result["result"]["id"], "ef00000001")

    async def test_disconnected_request_keeps_owned_operation_until_terminal(self):
        request = asyncio.create_task(self.client.post(self.base + "/api/interfaces", json={}))
        self.assertTrue(await asyncio.to_thread(self.entered.wait, 1))
        request.cancel()
        await asyncio.gather(request, return_exceptions=True)
        self.release.set()
        record = next(iter(self.handler.operations.records.values()))
        await self.handler.operations.wait(record)
        self.assertEqual(record["state"], "completed")

    async def test_cancel_endpoint_reports_terminal_state(self):
        async with self.client.post(self.base + "/api/interfaces", json={},
                                    headers={"Prefer": "respond-async"}) as response:
            operation_id = (await response.json())["operation"]["id"]
        async with self.client.delete(self.base + "/api/operations/" + operation_id) as response:
            self.assertEqual((await response.json())["operation"]["state"], "cancelled")

    async def test_health_and_operation_records_require_authentication(self):
        async with self.client.get(self.base + "/health", headers={"Authorization": "invalid"}) as response:
            self.assertEqual(response.status, 401)
