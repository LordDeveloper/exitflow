"""Serialized, verified installer downloads with nonblocking progress snapshots."""

import hashlib
import os
from pathlib import Path
import re
import tempfile
from threading import Lock, Thread
import time
from urllib.request import Request


MAX_INSTALLER = 512 * 1024 * 1024
DOWNLOAD_TIMEOUT = 15 * 60


class InstallerError(ValueError):
    def __init__(self, message, code, status=400):
        super().__init__(message)
        self.code = code
        self.status = status


class DesktopInstaller:
    def __init__(self, directory, name, install_callback=None):
        self.directory = Path(directory) / "installer-updates"
        self.name = name
        self.install_callback = install_callback
        self.lock = Lock()
        self.worker = None
        self.busy = False
        self.cache = None
        self.state = {"phase": "idle", "downloaded_bytes": 0, "total_bytes": 0,
                      "auto_install_supported": install_callback is not None}

    def progress(self):
        with self.lock:
            return self.state.copy()

    def ensure_idle(self):
        with self.lock:
            if self.busy:
                raise InstallerError("An installer operation is already running.", "installer_busy", 409)

    def _update(self, **values):
        with self.lock:
            self.state.update(values)

    def _reserve(self, tag, metadata, install):
        if not isinstance(tag, str) or not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag, re.ASCII):
            raise InstallerError("Invalid installer version.", "invalid_version")
        if install:
            if self.install_callback is None:
                raise InstallerError("Automatic installation is not supported on this platform.", "auto_install_unsupported", 409)
            if not isinstance(metadata.get("digest"), str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", metadata["digest"]):
                raise InstallerError("Automatic installation requires a GitHub SHA256 digest.", "installer_digest_required", 409)
        with self.lock:
            if self.busy:
                raise InstallerError("An installer operation is already running.", "installer_busy", 409)
            self.busy = True
            self.state = {"phase": "downloading", "version": tag, "downloaded_bytes": 0,
                          "total_bytes": metadata.get("size", 0),
                          "auto_install_supported": self.install_callback is not None and bool(metadata.get("digest"))}
            return self.state.copy()

    def start(self, tag, metadata, url, opener, install=False):
        snapshot = self._reserve(tag, metadata, install)
        self.worker = Thread(target=self._run, args=(tag, metadata.copy(), url, opener, install), daemon=True)
        try:
            self.worker.start()
        except Exception:
            self._error("The installer worker could not start.", "installer_worker_failed")
            raise InstallerError("The installer worker could not start.", "installer_worker_failed", 500) from None
        return snapshot

    def open_reserved(self, tag, metadata, url, opener):
        try:
            path = self._prepare(tag, metadata, url, opener)
            result = path.open("rb")
            result.headers = {"Content-Length": str(self.cache[3])}
            self._update(phase="ready")
            with self.lock:
                self.busy = False
            return result
        except Exception as error:
            self._record_error(error)
            raise

    def _run(self, tag, metadata, url, opener, install):
        try:
            path = self._prepare(tag, metadata, url, opener)
            if install:
                self._update(phase="installing")
                self.install_callback(path.resolve())
            else:
                self._update(phase="ready")
                with self.lock:
                    self.busy = False
        except Exception as error:
            self._record_error(error)

    def _error(self, message, code):
        with self.lock:
            self.state.update(phase="error", error=message, code=code)
            self.busy = False

    def launch_failed(self):
        with self.lock:
            if self.state["phase"] == "installing":
                self.state.update(phase="error", error="Windows could not start the installer. Retry or save it manually.",
                                  code="installer_launch_failed")
                self.busy = False

    def _record_error(self, error):
        if isinstance(error, InstallerError):
            self._error(str(error), error.code)
        elif isinstance(error, ValueError):
            self._error(str(error), "installer_verification_failed")
        else:
            self._error("The installer could not be downloaded or started. Check your connection and disk access, then retry.",
                        "installer_download_failed")

    def _prepare(self, tag, metadata, url, opener):
        cached = self.cache
        if cached and cached[:2] == (tag, metadata):
            self._update(phase="verifying", total_bytes=cached[3])
            try:
                self._verify_cached(cached)
            except (OSError, ValueError):
                self.cache = None
                try:
                    cached[2].unlink(missing_ok=True)
                except OSError:
                    pass
            else:
                self._update(downloaded_bytes=cached[3])
                return cached[2]
        self._update(phase="downloading", downloaded_bytes=0)
        path, size, checksum = self._download(metadata, url, opener)
        previous = self.cache
        self.cache = (tag, metadata.copy(), path, size, checksum)
        if previous and previous[2] != path:
            try:
                previous[2].unlink(missing_ok=True)
            except OSError:
                pass
        return path

    @staticmethod
    def _verify_cached(cached):
        _, _, path, size, expected = cached
        if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
            raise ValueError("Invalid installer cache path")
        checksum = hashlib.sha256()
        received = 0
        with path.open("rb") as handle:
            while chunk := handle.read(128 * 1024):
                received += len(chunk)
                if received > size:
                    raise ValueError("Oversized cached installer")
                checksum.update(chunk)
        if received != size or checksum.hexdigest() != expected:
            raise ValueError("Cached installer checksum mismatch")

    def _download(self, metadata, url, opener):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink() or any(parent.is_symlink() for parent in self.directory.parents):
            raise ValueError("Invalid installer cache directory")
        retained = self.cache[2] if self.cache else None
        for stale in self.directory.glob("installer-*"):
            if stale != retained and stale.suffix in {".part", Path(self.name).suffix}:
                try:
                    stale.unlink(missing_ok=True)
                except OSError:
                    pass
        descriptor, temporary = tempfile.mkstemp(prefix="installer-", suffix=".part", dir=self.directory)
        path = Path(temporary)
        ready = path.with_suffix(Path(self.name).suffix)
        deadline = time.monotonic() + DOWNLOAD_TIMEOUT
        try:
            with os.fdopen(descriptor, "wb") as output:
                request = Request(url, headers={"User-Agent": "Exitflow"})
                with opener(request, timeout=30) as response:
                    length = response.headers.get("Content-Length", "")
                    if not length.isascii() or not length.isdecimal() or not 0 < int(length) <= MAX_INSTALLER:
                        raise ValueError("Invalid installer size")
                    expected = int(length)
                    if "size" in metadata and metadata["size"] != expected:
                        raise ValueError("Installer release size mismatch")
                    self._update(total_bytes=expected)
                    checksum = hashlib.sha256()
                    size = 0
                    while True:
                        if time.monotonic() > deadline:
                            raise InstallerError("The installer download timed out.", "installer_timeout")
                        chunk = response.read(min(128 * 1024, expected - size + 1))
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > expected:
                            raise ValueError("Oversized installer")
                        checksum.update(chunk)
                        output.write(chunk)
                        self._update(downloaded_bytes=size)
                    self._update(phase="verifying")
                    if size != expected:
                        raise ValueError("Incomplete installer")
                    if metadata.get("digest") and metadata["digest"] != "sha256:" + checksum.hexdigest():
                        raise ValueError("Installer GitHub digest mismatch")
                    output.flush()
                    os.fsync(output.fileno())
            path.replace(ready)
            return ready, size, checksum.hexdigest()
        except Exception:
            path.unlink(missing_ok=True)
            raise
