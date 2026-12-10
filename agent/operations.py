"""Bounded operation scheduling and restart-safe lifecycle records."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import json
import logging
import os
from pathlib import Path
import sqlite3
import time
import uuid

try:
    import resource
except ImportError:
    resource = None

from agent import execution


TERMINAL = {"completed", "failed", "timed_out", "cancelled"}
READ_ACTIONS = {"list", "get", "export"}
DEADLINES = {"list": 20, "get": 15, "export": 15, "create": 60, "update": 60,
             "start": 45, "stop": 45, "restart": 60, "remove": 60}
LOGGER = logging.getLogger("exitflow.operations")
JOURNAL_TIMEOUT = 3


class OperationRejected(Exception):
    def __init__(self, status, code, message):
        self.status, self.code = status, code
        super().__init__(message)


class Operations:
    def __init__(self, operate, classify, root=None):
        self.operate, self.classify = operate, classify
        self.path = Path(root) / "operations.sqlite3" if root else None
        self.records = {}
        self.tasks = {}
        self.contexts = {}
        self.workers = set()
        self.worker_records = {}
        self.read_slots = asyncio.Semaphore(2)
        self.write_slots = asyncio.Semaphore(1)
        self.pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="exitflow-operation")
        self.journal_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="exitflow-journal")
        self.journal_lock = asyncio.Lock()
        self.admission = asyncio.Lock()
        self.closed = False
        self.loop_lag = 0.0
        self.heartbeat = None
        self.last_success = None
        self.read_cache = {}

    def _journal(self, record=None):
        if self.path is None:
            return []
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(descriptor)
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS operations "
                       "(id TEXT PRIMARY KEY, record TEXT NOT NULL, finished_at REAL)")
            if "finished_at" not in {row[1] for row in db.execute("PRAGMA table_info(operations)")}:
                db.execute("ALTER TABLE operations ADD COLUMN finished_at REAL")
                existing = db.execute("SELECT id, record FROM operations").fetchall()
                db.executemany("UPDATE operations SET finished_at=? WHERE id=?",
                               [(json.loads(raw).get("finished_at"), operation_id) for operation_id, raw in existing])
            if record is None:
                return [json.loads(row[0]) for row in db.execute("SELECT record FROM operations")]
            db.execute("INSERT OR REPLACE INTO operations (id, record, finished_at) VALUES (?, ?, ?)",
                       (record["id"], json.dumps(record), record.get("finished_at")))
            db.execute("DELETE FROM operations WHERE finished_at < ?", (time.time() - 86400,))
            db.execute("DELETE FROM operations WHERE id IN (SELECT id FROM operations "
                       "WHERE finished_at IS NOT NULL ORDER BY finished_at DESC LIMIT -1 OFFSET 512)")
        return []

    async def _persist(self, record):
        # Discovery must stay available when the write journal is degraded.
        # Read operations are safe to repeat and require no restart recovery.
        if record.get("action") in READ_ACTIONS and not record.get("request_id"):
            return
        stage = "waiting for journal lock"
        try:
            async with asyncio.timeout(JOURNAL_TIMEOUT), self.journal_lock:
                stage = "waiting for journal writer"
                await asyncio.get_running_loop().run_in_executor(self.journal_pool, self._journal, dict(record))
        except (TimeoutError, sqlite3.Error, OSError) as error:
            detail = (f"timed out after {JOURNAL_TIMEOUT:g}s" if isinstance(error, TimeoutError)
                      else f"{type(error).__name__}: {error}")
            LOGGER.warning("Operation journal write failed for %s (%s) at %s while %s: %s",
                           record.get("action"), record["state"], self.path, stage, detail)
            raise OperationRejected(503, "JOURNAL_UNAVAILABLE",
                                    "Agent operation journal is unavailable. Refresh server state and inspect its storage.") from error

    async def start(self):
        self.loop = asyncio.get_running_loop()
        for record in await self.loop.run_in_executor(self.journal_pool, self._journal):
            self.records[record["id"]] = record
            if record["state"] not in TERMINAL:
                record.update(state="failed", finished_at=time.time(), status=503,
                              code="AGENT_RESTARTED", error="Agent restarted during the operation. "
                              "Refresh server state, then retry the same request to recover provisioning.",
                              progress="Interrupted by Agent restart")
                await self._persist(record)
        successes = [r["finished_at"] for r in self.records.values() if r["state"] == "completed"]
        self.last_success = max(successes, default=None)
        self.heartbeat = asyncio.create_task(self._heartbeat(), name="exitflow-health")

    async def _heartbeat(self):
        while True:
            started = asyncio.get_running_loop().time()
            await asyncio.sleep(1)
            self.loop_lag = max(0, asyncio.get_running_loop().time() - started - 1)

    @staticmethod
    def public(record):
        return {key: value for key, value in record.items()
                if key not in {"fingerprint", "request_id", "result"}}

    async def submit(self, payload):
        submitted = time.time()
        if "action" in payload and not isinstance(payload["action"], str):
            raise OperationRejected(400, "INVALID_ACTION", "Operation action must be a string.")
        seconds = DEADLINES.get(payload.get("action"), 30)
        deadline = time.monotonic() + seconds
        async with asyncio.timeout(5), self.admission:
            if self.closed:
                raise OperationRejected(503, "AGENT_STOPPING", "Agent is shutting down. Retry after restart.")
            fingerprint = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
            request_id = payload.get("request_id")
            if request_id is not None and (not isinstance(request_id, str) or
                                           not 1 <= len(request_id) <= 128):
                raise OperationRejected(400, "INVALID_REQUEST_ID", "Request ID must contain 1 to 128 characters.")
            if request_id:
                for record in reversed(list(self.records.values())):
                    if record.get("request_id") == request_id:
                        if record["fingerprint"] != fingerprint:
                            raise OperationRejected(409, "DUPLICATE_REQUEST", "Request ID was already used with different parameters.")
                        if (record["state"] not in TERMINAL or record["state"] == "completed"
                                or any(r["id"] == record["id"] for r in self.worker_records.values())):
                            return record
                        break
            action = payload.get("action", "unknown")
            self.read_cache = {key: cached for key, cached in self.read_cache.items()
                               if cached["state"] not in TERMINAL or cached["state"] == "completed"
                               and time.time() - cached["finished_at"] < 2}
            if not request_id and action not in READ_ACTIONS:
                duplicate = next((r for r in self.records.values()
                                  if r.get("fingerprint") == fingerprint and r["state"] not in TERMINAL), None)
                if duplicate:
                    return duplicate
            if action in READ_ACTIONS:
                cached = self.read_cache.get(fingerprint)
                if cached and (cached["state"] not in TERMINAL or
                               cached["state"] == "completed" and time.time() - cached["finished_at"] < 2):
                    return cached
            else:
                self.read_cache.clear()
            if sum(record["state"] not in TERMINAL for record in self.records.values()) >= 8:
                raise OperationRejected(503, "QUEUE_FULL", "Agent operation queue is full. Retry after current operations finish.")
            record = {"id": uuid.uuid4().hex, "request_id": request_id, "fingerprint": fingerprint,
                      "action": action, "state": "queued", "created_at": submitted,
                      "deadline_at": submitted + seconds, "progress": "Waiting for an execution slot"}
            # Never acknowledge an operation before its durable queued record exists.
            await self._persist(record)
            self.records[record["id"]] = record
            if action in READ_ACTIONS:
                self.read_cache[fingerprint] = record
            context = execution.Context(deadline,
                                        progress=lambda message: self._progress(record, message))
            self.contexts[record["id"]] = context
            task = asyncio.create_task(self._run(record, payload, context), name=f"operation-{record['id']}")
            self.tasks[record["id"]] = task
            task.add_done_callback(lambda done: self._done(record["id"], done))
            # Keep both memory and durable deduplication history bounded.
            completed = sorted((r for r in self.records.values() if r["state"] in TERMINAL),
                               key=lambda r: r.get("finished_at", 0), reverse=True)
            for old in completed[512:]:
                self.records.pop(old["id"], None)
            if len(self.read_cache) > 512:
                self.read_cache = {key: cached for key, cached in self.read_cache.items()
                                   if cached["id"] in self.records}
            return record

    def _progress(self, record, message):
        # Called from worker threads; marshal updates back onto the owning loop.
        def update():
            if record["state"] not in TERMINAL:
                record.update(progress=str(message)[:300], updated_at=time.time())
        self.loop.call_soon_threadsafe(update)

    def _done(self, operation_id, task):
        self.tasks.pop(operation_id, None)
        self.contexts.pop(operation_id, None)
        if not task.cancelled() and task.exception():
            LOGGER.error("Operation lifecycle persistence failed: %s", operation_id,
                         exc_info=task.exception())

    async def _run(self, record, payload, context):
        self.loop = asyncio.get_running_loop()
        slots = self.read_slots if payload.get("action") in READ_ACTIONS else self.write_slots
        acquired, worker = False, None
        try:
            async with asyncio.timeout_at(context.deadline):
                await slots.acquire()
                acquired = True
                context.check()
                record.update(state="running", started_at=time.time(), progress="Executing operation")
                await self._persist(record)

                def invoke():
                    token = execution.current.set(context)
                    try:
                        context.check()
                        return self.operate(payload)
                    finally:
                        execution.current.reset(token)

                worker = self.loop.run_in_executor(self.pool, invoke)
                self.workers.add(worker)
                self.worker_records[worker] = record
                result = await asyncio.shield(worker)
                context.check()
                if not isinstance(result, dict):
                    raise ValueError("Operation returned an invalid result.")
                record.update(state="completed", status=200, result=result, progress="Completed")
                self.last_success = time.time()
        except TimeoutError:
            context.cancelled.set()
            record.update(state="timed_out", status=504, code="OPERATION_TIMEOUT",
                          error="Operation exceeded its deadline. Refresh server state before retrying; "
                          "inspect the Agent journal for the last completed step.", progress="Execution deadline exceeded")
        except (asyncio.CancelledError, execution.OperationCancelled):
            context.cancelled.set()
            record.update(state="cancelled", status=409, code="OPERATION_CANCELLED",
                          error="Operation was cancelled. Refresh server state before retrying.", progress="Cancelled")
        except Exception as error:
            status, code, message = self.classify(error)
            record.update(state="failed", status=status, code=code, error=message, progress="Failed")
            LOGGER.warning("Operation %s (%s) failed: %s", record["id"], record["action"], message)
        finally:
            if record["state"] not in TERMINAL:
                record.update(state="failed", status=500, code="OPERATION_FAILED", error="Operation execution failed.")
            record["finished_at"] = time.time()
            if payload.get("action") not in READ_ACTIONS:
                self.read_cache.clear()
            try:
                await self._persist(record)
            finally:
                if worker is not None:
                    # Cancellation of a Future cannot stop a Python thread. Retain the
                    # slot until cooperative command cleanup has actually finished.
                    def release(done):
                        self.workers.discard(done)
                        self.worker_records.pop(done, None)
                        if not done.cancelled():
                            done.exception()
                        slots.release()
                    worker.add_done_callback(release)
                elif acquired:
                    slots.release()

    async def wait(self, record):
        task = self.tasks.get(record["id"])
        if task:
            await asyncio.shield(task)
        return record

    async def cancel(self, operation_id):
        record = self.records.get(operation_id)
        if record is None:
            raise OperationRejected(404, "OPERATION_NOT_FOUND", "Operation not found.")
        task = self.tasks.get(operation_id)
        if task:
            self.contexts[operation_id].cancelled.set()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            # A queued coroutine can be cancelled before its first instruction.
            if record["state"] not in TERMINAL:
                record.update(state="cancelled", status=409, code="OPERATION_CANCELLED",
                              error="Operation was cancelled before execution.", progress="Cancelled",
                              finished_at=time.time())
                await self._persist(record)
        return record

    def health(self):
        states = [record["state"] for record in self.records.values()]
        usage = resource.getrusage(resource.RUSAGE_SELF) if resource else None
        stuck = sum(r["deadline_at"] < time.time() for r in self.worker_records.values())
        degraded = self.loop_lag > 2 or len(self.workers) >= 3 or stuck > 0
        return {"status": "degraded" if degraded else "ok", "event_loop_lag_seconds": self.loop_lag,
                "queue_depth": states.count("queued"), "active_operations": states.count("running"),
                "worker_capacity": 3, "busy_workers": len(self.workers), "last_success_at": self.last_success,
                "workers_past_deadline": stuck,
                "longest_execution_seconds": max((time.time() - r["started_at"]
                                                  for r in self.worker_records.values()), default=0),
                "stale_operations": sum(r["state"] not in TERMINAL and r["deadline_at"] < time.time()
                                        for r in self.records.values()),
                "cpu_seconds": usage.ru_utime + usage.ru_stime if usage else None,
                "max_memory_kib": usage.ru_maxrss if usage else None,
                "operations": [self.public(r) for r in self.records.values() if r["state"] not in TERMINAL]}

    async def close(self):
        if self.closed:
            return
        self.closed = True
        await asyncio.gather(*(self.cancel(operation_id) for operation_id in list(self.tasks)),
                             return_exceptions=True)
        if self.heartbeat:
            self.heartbeat.cancel()
            await asyncio.gather(self.heartbeat, return_exceptions=True)
        self.pool.shutdown(wait=False, cancel_futures=True)
        self.journal_pool.shutdown(wait=False, cancel_futures=True)
