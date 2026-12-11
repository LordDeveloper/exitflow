"""Cooperative operation deadlines and bounded subprocess tree cleanup."""

from contextvars import ContextVar
import os
import logging
import signal
import subprocess
import sys
import threading
import time


LOGGER = logging.getLogger("exitflow.execution")


class OperationCancelled(Exception):
    pass


class Context:
    def __init__(self, deadline, cancelled=None, progress=None):
        self.deadline = deadline
        self.cancelled = cancelled if cancelled is not None else threading.Event()
        self.progress = progress

    def check(self):
        if self.cancelled.is_set():
            raise OperationCancelled("The operation was cancelled.")
        if time.monotonic() >= self.deadline:
            raise TimeoutError("The operation deadline was exceeded.")


current = ContextVar("exitflow_execution", default=None)


def check():
    context = current.get()
    if context is not None:
        context.check()


def remaining(timeout=None):
    check()
    context = current.get()
    if context is None:
        return timeout
    available = max(0, context.deadline - time.monotonic())
    return available if timeout is None else min(timeout, available)


def report(message):
    context = current.get()
    if context is not None and context.progress is not None:
        context.progress(message)


def terminate(process):
    """Signal descendants even when the group leader has already exited."""
    def send(sig):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass

    try:
        send(signal.SIGTERM)
        send(signal.SIGCONT)
        try:
            process.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            pass
    finally:
        send(signal.SIGKILL)
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()


def run(args, *, data=None, live=False, env=None, timeout=90):
    check()
    started = time.monotonic()
    deadline = None if timeout is None else started + timeout
    name = os.path.basename(str(args[0]))
    process = subprocess.Popen(
        args, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
        stdout=None if live else subprocess.PIPE, stderr=None if live else subprocess.PIPE,
        text=True, env=env, start_new_session=True,
    )
    try:
        message = f"Running {name} (PID {process.pid}, timeout {timeout}s)"
        LOGGER.debug(message)
        report(message)
        if live:
            print(message, file=sys.stderr, flush=True)
        report_at = started + 5
        pending = data
        while True:
            check()
            available = None if deadline is None else deadline - time.monotonic()
            if available is not None and available <= 0:
                raise subprocess.TimeoutExpired(args, timeout)
            wait = remaining(available)
            if current.get() is not None:
                wait = min(0.2, wait)
            elif live:
                wait = 5 if wait is None else min(5, wait)
            try:
                stdout, stderr = process.communicate(input=pending, timeout=wait)
                check()
                return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                pending = None
                now = time.monotonic()
                if live and now >= report_at:
                    print(f"Waiting for {name} (PID {process.pid}, {now - started:.0f}s elapsed)...",
                          file=sys.stderr, flush=True)
                    report_at = now + 5
    except BaseException:
        terminate(process)
        raise
    finally:
        elapsed = time.monotonic() - started
        message = f"Finished {name} (PID {process.pid}, exit {process.returncode}, {elapsed:.3f}s)"
        if elapsed >= 1:
            LOGGER.info(message)
        else:
            LOGGER.debug(message)
        if live:
            print(message, file=sys.stderr, flush=True)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()
