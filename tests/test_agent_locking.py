"""Exercise real Linux lock contention and interrupted installation recovery."""

from contextlib import redirect_stderr
import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

if sys.platform == "linux":
    import fcntl
    from agent import locking
    from agent import execution


@unittest.skipUnless(sys.platform == "linux", "Linux flock semantics")
class LockTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "lock"

    def holder(self):
        process = subprocess.Popen([
            sys.executable, "-u", "-c",
            "import fcntl,sys,time; "
            "handle=open(sys.argv[1], 'a'); fcntl.flock(handle, fcntl.LOCK_EX); "
            "print('locked', flush=True); time.sleep(60)", str(self.path),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        def cleanup():
            if process.poll() is None:
                os.kill(process.pid, signal.SIGCONT)
                process.terminate()
            process.communicate(timeout=5)

        self.addCleanup(cleanup)
        self.assertEqual(process.stdout.readline().strip(), "locked")
        return process

    def test_contended_lock_times_out_with_actual_owner_and_progress(self):
        process = self.holder()
        inode = self.path.stat().st_ino
        output = io.StringIO()
        start = time.monotonic()
        with redirect_stderr(output), self.assertRaises(locking.LockTimeout) as error:
            with locking.acquire(self.path, timeout=0.05):
                self.fail("A held lock must not be acquired")
        self.assertLess(time.monotonic() - start, 2)
        self.assertIn(str(self.path), str(error.exception))
        self.assertIn(f"owner PID {process.pid}", str(error.exception))
        self.assertIn("fuser", str(error.exception))
        self.assertIn("Do not delete", str(error.exception))
        self.assertIn("Waiting for lock", output.getvalue())
        self.assertIsNone(process.poll())
        self.assertEqual(self.path.stat().st_ino, inode)

    def test_suspended_holder_is_reported_and_never_stolen(self):
        process = self.holder()
        os.kill(process.pid, signal.SIGSTOP)
        os.waitpid(process.pid, os.WUNTRACED)
        with redirect_stderr(io.StringIO()), self.assertRaisesRegex(locking.LockTimeout, "state T") as error:
            with locking.acquire(self.path, timeout=0.01):
                self.fail("A suspended installer still owns its lock")
        self.assertIn("kill -CONT PID", str(error.exception))
        self.assertIsNone(process.poll())

    def test_dead_holder_leaves_reusable_inode(self):
        process = self.holder()
        inode = self.path.stat().st_ino
        process.terminate()
        process.wait(timeout=5)
        with locking.acquire(self.path, timeout=0):
            self.assertEqual(self.path.stat().st_ino, inode)

    def test_acquisition_after_holder_releases_during_wait(self):
        process = self.holder()

        def release(_):
            process.terminate()
            process.wait(timeout=5)

        with patch.object(locking.time, "sleep", side_effect=release), redirect_stderr(io.StringIO()):
            with locking.acquire(self.path, timeout=1):
                pass

    def test_interrupt_wait_does_not_release_other_holder(self):
        process = self.holder()
        with patch.object(locking.time, "sleep", side_effect=KeyboardInterrupt), \
                redirect_stderr(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            with locking.acquire(self.path):
                self.fail("Interrupted waiter must not acquire the lock")
        with self.path.open("a") as handle:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertIsNone(process.poll())

    def test_interrupted_syscall_still_respects_deadline(self):
        with patch.object(locking.fcntl, "flock", side_effect=InterruptedError), \
                redirect_stderr(io.StringIO()), self.assertRaises(locking.LockTimeout):
            with locking.acquire(self.path, timeout=0):
                self.fail("Interrupted acquisition must not wait indefinitely")

    def test_wait_status_is_repeated_at_five_second_intervals(self):
        self.holder()
        output = io.StringIO()
        with patch.object(locking.time, "monotonic", side_effect=[0, 0, 5, 10]), \
                patch.object(locking.time, "sleep"), redirect_stderr(output), \
                self.assertRaises(locking.LockTimeout):
            with locking.acquire(self.path, timeout=10, progress=True):
                self.fail("Held lock must time out")
        self.assertEqual(output.getvalue().count("Waiting for lock"), 3)

    def test_exception_releases_lock_without_unlinking_or_inheriting(self):
        with patch.object(locking.fcntl, "flock", wraps=fcntl.flock) as flock, \
                self.assertRaises(KeyboardInterrupt):
            with locking.acquire(self.path):
                self.assertFalse(os.get_inheritable(flock.call_args.args[0].fileno()))
                with self.path.open("a") as handle:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                raise KeyboardInterrupt
        inode = self.path.stat().st_ino
        with locking.acquire(self.path, timeout=0):
            self.assertEqual(self.path.stat().st_ino, inode)

    def test_owner_unavailable_does_not_prevent_timeout(self):
        self.holder()
        with patch.object(Path, "read_text", side_effect=PermissionError), \
                redirect_stderr(io.StringIO()), self.assertRaisesRegex(locking.LockTimeout, "PID unavailable"):
            with locking.acquire(self.path, timeout=0):
                self.fail("Missing proc diagnostics must not bypass the lock")

    def test_separate_install_lock_allows_service_operations(self):
        with locking.acquire(self.root / "install.lock"):
            with locking.acquire(self.path, timeout=0):
                pass

    def test_operation_deadline_bounds_lock_wait_and_preserves_holder(self):
        process = self.holder()
        token = execution.current.set(execution.Context(time.monotonic() + 0.05))
        try:
            with redirect_stderr(io.StringIO()), self.assertRaises(TimeoutError):
                with locking.acquire(self.path, timeout=30):
                    self.fail("Expired operation must not acquire the lock")
        finally:
            execution.current.reset(token)
        self.assertIsNone(process.poll())

    def test_cancelled_waiter_never_releases_holder_lock(self):
        process = self.holder()
        context = execution.Context(time.monotonic() + 30)
        token = execution.current.set(context)
        try:
            with patch.object(locking.time, "sleep", side_effect=lambda _: context.cancelled.set()), \
                    redirect_stderr(io.StringIO()), self.assertRaises(execution.OperationCancelled):
                with locking.acquire(self.path):
                    self.fail("Cancelled waiter must not enter its critical section")
        finally:
            execution.current.reset(token)
        self.assertIsNone(process.poll())


if __name__ == "__main__":
    unittest.main()
