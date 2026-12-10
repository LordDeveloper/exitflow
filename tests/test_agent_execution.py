"""Linux subprocess lifecycle checks intended for CI execution."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from agent import execution


class ContextTests(unittest.TestCase):
    def test_cancelled_or_expired_context_rejects_work_before_spawn(self):
        for cancelled, deadline, error in ((True, time.monotonic() + 30, execution.OperationCancelled),
                                           (False, time.monotonic() - 1, TimeoutError)):
            with self.subTest(error=error):
                context = execution.Context(deadline)
                if cancelled:
                    context.cancelled.set()
                token = execution.current.set(context)
                try:
                    with patch.object(execution.subprocess, "Popen") as spawn, self.assertRaises(error):
                        execution.run(["never-start"])
                    spawn.assert_not_called()
                finally:
                    execution.current.reset(token)

    def test_progress_and_remaining_use_current_operation(self):
        updates = []
        token = execution.current.set(execution.Context(105, progress=updates.append))
        try:
            with patch.object(execution.time, "monotonic", return_value=100):
                self.assertEqual(execution.remaining(30), 5)
                self.assertEqual(execution.remaining(2), 2)
                execution.report("Configuring interface")
        finally:
            execution.current.reset(token)
        self.assertEqual(updates, ["Configuring interface"])


@unittest.skipUnless(sys.platform == "linux", "Linux process groups")
class ProcessTests(unittest.TestCase):
    def test_input_output_and_failure_return_codes_remain_available(self):
        result = execution.run([sys.executable, "-c", "import sys; print(sys.stdin.read()); sys.exit(7)"],
                               data="private input", timeout=5)
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout.strip(), "private input")
        self.assertEqual(result.stderr, "")

    def test_deadline_terminates_descendant_that_ignores_term(self):
        with tempfile.TemporaryDirectory() as temp:
            pid_path = Path(temp) / "pid"
            script = (
                "import os,signal,sys,time; "
                "pid=os.fork(); "
                "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                "open(sys.argv[1], 'w').write(str(os.getpid())) if pid == 0 else None; "
                "time.sleep(60)"
            )
            started = time.monotonic()
            try:
                with self.assertRaises(subprocess.TimeoutExpired):
                    execution.run([sys.executable, "-c", script, str(pid_path)], timeout=0.5)
                self.assertLess(time.monotonic() - started, 4)
                pid = int(pid_path.read_text())
                status = Path(f"/proc/{pid}/stat")
                deadline = time.monotonic() + 1
                while status.exists() and status.read_text().split()[2] != "Z" and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(not status.exists() or status.read_text().split()[2] == "Z")
            finally:
                if pid_path.exists():
                    try:
                        os.kill(int(pid_path.read_text()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_cancellation_interrupts_a_running_command_and_reaps_leader(self):
        context = execution.Context(time.monotonic() + 10)
        token = execution.current.set(context)
        timer = threading.Timer(0.2, context.cancelled.set)
        timer.start()
        process = None
        original_spawn = subprocess.Popen

        def spawn(*args, **kwargs):
            nonlocal process
            process = original_spawn(*args, **kwargs)
            return process

        try:
            with patch.object(execution.subprocess, "Popen", side_effect=spawn), \
                    self.assertRaises(execution.OperationCancelled):
                execution.run([sys.executable, "-c", "import time; time.sleep(60)"], timeout=30)
            self.assertIsNotNone(process.returncode)
        finally:
            timer.cancel()
            timer.join()
            execution.current.reset(token)
