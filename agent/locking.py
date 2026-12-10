"""Bounded Linux flock acquisition without removing or stealing live locks."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import sys
import time

from agent import execution


class LockTimeout(Exception):
    pass


def lock_owner(handle):
    """Read the kernel owner, including locks held by older agent versions."""
    stat = os.fstat(handle.fileno())
    try:
        rows = Path("/proc/locks").read_text().splitlines()
    except OSError:
        return "owner PID unavailable"
    for row in rows:
        fields = row.split()
        if len(fields) < 6 or fields[1] != "FLOCK":
            continue
        try:
            major, minor, inode = fields[5].split(":")
            if (int(major, 16), int(minor, 16), int(inode)) != (
                os.major(stat.st_dev), os.minor(stat.st_dev), stat.st_ino
            ):
                continue
            pid = int(fields[4])
            if pid <= 0:
                continue
        except ValueError:
            continue
        status = ""
        try:
            status = next((line.partition(":")[2].strip() for line in
                           Path(f"/proc/{pid}/status").read_text().splitlines()
                           if line.startswith("State:")), "")
        except OSError:
            pass
        return f"owner PID {pid}" + (f", state {status}" if status else "")
    return "owner PID unavailable"


@contextmanager
def acquire(path, timeout=30, progress=False):
    execution.check()
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    started = time.monotonic()
    deadline = started + timeout
    report_at = started
    # Keep the inode stable across interrupted installs and close on exec.
    with path.open("a") as handle:
        if progress:
            print(f"Acquiring lock {path} (timeout {timeout:g}s)...", file=sys.stderr, flush=True)
        while True:
            execution.check()
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except (BlockingIOError, InterruptedError):
                now = time.monotonic()
                if now >= report_at or now >= deadline:
                    owner = lock_owner(handle)
                    execution.report(f"Waiting for lock {path.name}: {owner}")
                    print(f"Waiting for lock {path}: {owner}; {now - started:.0f}s elapsed "
                          f"of {timeout:g}s.", file=sys.stderr, flush=True)
                    report_at = now + 5
                if now >= deadline:
                    raise LockTimeout(
                        f"Timed out after {timeout:g}s waiting for lock {path} ({owner}). "
                        f"Inspect the holder with 'sudo fuser -v {path}' and 'ps -o pid,ppid,stat,args -p PID'. "
                        "If a previous installer is suspended (T), resume it with 'sudo kill -CONT PID' "
                        "and let it finish, or cancel it from its original terminal with Ctrl+C. "
                        "Retry after the holder exits. Do not delete the lock file or kill active services."
                    ) from None
                time.sleep(execution.remaining(min(0.2, deadline - now)))
        try:
            execution.check()
            if progress:
                print(f"Acquired lock {path}.", file=sys.stderr, flush=True)
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
