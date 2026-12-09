"""Download compatible dashboard assets from a published Exitflow release."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from src.desktop_installer import DesktopInstaller, InstallerError, MAX_INSTALLER


REPOSITORY = "LordDeveloper/exitflow"
RELEASES = f"https://github.com/{REPOSITORY}/releases/download"
LATEST = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
MANIFEST = "exitflow-update.json"
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
COMPATIBILITY_ALGORITHM = "runtime-v2"
ASSET = re.compile(r"(?:index\.html|fonts/[\w-]+\.woff2|assets/flags/[a-z]{2}\.png)", re.ASCII)


def version(value):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", value, re.ASCII) if isinstance(value, str) else None
    if not match:
        raise ValueError("Invalid version")
    return tuple(map(int, match.groups()))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_url(url, limit):
    request = Request(url, headers={"User-Agent": "Exitflow", "Accept": "application/vnd.github+json"})
    for attempt in range(2):
        try:
            with urlopen(request, timeout=15) as response:
                data = response.read(limit + 1)
            break
        except HTTPError as error:
            status = error.code
            error.close()
            if attempt == 0 and status in {500, 502, 503, 504}:
                continue
            if status in {403, 429}:
                raise ValueError(f"GitHub درخواست را محدود یا رد کرد (HTTP {status}).") from None
            raise ValueError(f"دریافت فایل از GitHub انجام نشد (HTTP {status}).") from None
        except (URLError, TimeoutError, ConnectionError):
            if attempt == 1:
                raise ValueError("اتصال به GitHub برقرار نشد یا زمان پاسخ تمام شد.") from None
    if len(data) > limit:
        raise ValueError("Oversized update file")
    return data


def validate(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("Invalid manifest object")
    if type(manifest.get("schema_version", 1)) is not int or manifest.get("schema_version", 1) != 1:
        raise ValueError("Unsupported manifest schema")
    if not all(isinstance(manifest.get(key), str) for key in ("version", "compatibility", "commit")):
        raise ValueError("Missing or invalid manifest fields")
    algorithm = manifest.get("compatibility_algorithm", "legacy")
    if not isinstance(algorithm, str) or not re.fullmatch(r"[a-z0-9-]{1,64}", algorithm):
        raise ValueError("Invalid compatibility algorithm")
    parts = version(manifest["version"])
    if manifest["version"] != ".".join(map(str, parts)):
        raise ValueError("Invalid manifest version")
    if not re.fullmatch(r"[a-f0-9]{64}", manifest["compatibility"]):
        raise ValueError("Invalid compatibility checksum")
    if not re.fullmatch(r"[a-f0-9]{40}", manifest["commit"]):
        raise ValueError("Invalid commit")
    files = manifest.get("files")
    if not isinstance(files, dict) or "index.html" not in files or len(files) > 1024:
        raise ValueError("Invalid file list")
    total = 0
    for name, metadata in files.items():
        if not isinstance(name, str) or not isinstance(metadata, dict):
            raise ValueError("Invalid update entry")
        size = metadata.get("size")
        checksum = metadata.get("sha256")
        if (not ASSET.fullmatch(name) or not isinstance(checksum, str)
                or not re.fullmatch(r"[a-f0-9]{64}", checksum)
                or type(size) is not int or not 0 <= size <= MAX_FILE):
            raise ValueError("Invalid update entry")
        total += size
    if total > MAX_TOTAL:
        raise ValueError("Oversized update")
    return manifest


def load_json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON field")
            result[key] = value
        return result
    try:
        return json.loads(data, object_pairs_hook=unique)
    except (UnicodeError, RecursionError) as error:
        raise ValueError("Invalid update JSON") from error


def sync_directory(path):
    # Windows does not expose directory fsync through os.open.
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_durable(path, data):
    with path.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


class DesktopUpdate:
    def __init__(self, base, data, installer, install_callback=None):
        self.base = Path(base)
        self.directory = Path(data) / "dashboard-updates"
        self.installer = installer
        self.installer_job = DesktopInstaller(data, installer, install_callback)
        self.lock = Lock()
        self.pending = None
        self.installer_release = None
        self.release_assets = {}
        self.active = None
        packaged = self.base / MANIFEST
        self.packaged = validate(load_json(packaged.read_bytes())) if packaged.is_file() else None
        if self.packaged:
            self._load_active()
            self._cleanup()

    def _load_active(self):
        name = self._read_pointer("active")
        pending = self._read_pointer("pending")
        if pending and pending == name:
            previous = self._read_pointer("previous")
            recovered = self._load_snapshot(previous)
            if recovered or previous == "packaged":
                self._write_pointer("active", previous)
                self.active = recovered
                self._clear_pending()
                return
            self._write_pointer("active", "packaged")
            self._clear_pending()
            return
        if pending:
            self._clear_pending()
        if name == "packaged":
            return
        self.active = self._load_snapshot(name)
        if self.active:
            return
        previous = self._read_pointer("previous")
        recovered = self._load_snapshot(previous)
        if recovered or previous == "packaged":
            self._write_pointer("active", previous)
            self.active = recovered

    def _read_pointer(self, pointer):
        try:
            name = (self.directory / pointer).read_bytes()
            if len(name) <= 128:
                name = name.decode("ascii")
                if name == "packaged" or re.fullmatch(r"snapshot-[a-zA-Z0-9_]+", name):
                    return name
        except (OSError, UnicodeError):
            pass
        return None

    def _load_snapshot(self, name):
        try:
            if not name or name == "packaged":
                return None
            folder = self.directory / name
            if folder.is_symlink():
                return None
            manifest = validate(load_json((folder / MANIFEST).read_bytes()))
            if (manifest["compatibility"] == self.packaged["compatibility"]
                    and manifest.get("compatibility_algorithm", "legacy") == self.packaged.get("compatibility_algorithm", "legacy")
                    and version(manifest["version"]) > version(self.packaged["version"])):
                for entry, metadata in manifest["files"].items():
                    if self._verified(self._snapshot_file(folder, entry), metadata) is None:
                        return None
                return folder, manifest
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            pass
        return None

    def _write_pointer(self, name, value):
        descriptor, temporary = tempfile.mkstemp(prefix=".pointer-", dir=self.directory)
        os.close(descriptor)
        path = Path(temporary)
        try:
            write_durable(path, value.encode("ascii"))
            path.replace(self.directory / name)
            sync_directory(self.directory)
        finally:
            path.unlink(missing_ok=True)

    def _cleanup(self):
        keep = {self._read_pointer("active"), self._read_pointer("previous")}
        for folder in self.directory.glob("snapshot-*"):
            if folder.name not in keep and not folder.is_symlink():
                shutil.rmtree(folder, ignore_errors=True)
        for temporary in self.directory.glob(".pointer-*"):
            temporary.unlink(missing_ok=True)

    def _clear_pending(self):
        (self.directory / "pending").unlink(missing_ok=True)
        sync_directory(self.directory)

    @staticmethod
    def _verified(path, metadata):
        try:
            if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
                return None
            with path.open("rb") as handle:
                data = handle.read(metadata["size"] + 1)
            if len(data) == metadata["size"] and digest(data) == metadata["sha256"]:
                return data
        except OSError:
            pass
        return None

    def _reuse(self, name, metadata):
        if self.packaged["files"].get(name) == metadata:
            data = self._verified(self.base / name, metadata)
            if data is not None:
                return "packaged", data
        if self.active and self.active[1]["files"].get(name) == metadata:
            data = self._verified(self.asset(name), metadata)
            if data is not None:
                return "snapshot", data
        return None, None

    def _snapshot_file(self, folder, name):
        override = folder / name
        return override if override.is_file() else self.base / name

    def asset(self, name):
        active = self.active
        if active and ASSET.fullmatch(name):
            folder, manifest = active
            if name not in manifest["files"]:
                return self.base / name
            return self._snapshot_file(folder, name)
        return self.base / name

    def status(self):
        installed = self.packaged["version"] if self.packaged else "0.0.0"
        active = self.active
        previous = self._read_pointer("previous")
        can_rollback = bool(active and previous != active[0].name
                            and (previous == "packaged" or self._load_snapshot(previous)))
        return {"installed_version": installed,
                "dashboard_version": active[1]["version"] if active else installed,
                "can_rollback": can_rollback}

    def open_installer(self):
        with self.lock:
            tag, metadata = self._installer_selection(self.installer_release)
            # Reserve the job while release checks are excluded, then do I/O outside this lock.
            self.installer_job._reserve(tag, metadata, False)
        return self.installer_job.open_reserved(tag, metadata, f"{RELEASES}/{tag}/{self.installer}", urlopen)

    def _installer_selection(self, tag):
        try:
            parts = version(tag)
        except ValueError:
            raise InstallerError("Invalid installer version.", "invalid_version") from None
        if tag != "v" + ".".join(map(str, parts)):
            raise InstallerError("Invalid installer version.", "invalid_version")
        if tag != self.installer_release:
            raise InstallerError("Check for this installer version before downloading.", "installer_version_unavailable", 409)
        asset = self.release_assets.get(self.installer, {})
        return tag, {key: asset[key] for key in ("size", "digest") if key in asset}

    def start_installer(self, tag):
        return self._start_installer(tag, False)

    def install_installer(self, tag):
        return self._start_installer(tag, True)

    def _start_installer(self, tag, install):
        with self.lock:
            tag, metadata = self._installer_selection(tag)
            return self.installer_job.start(tag, metadata, f"{RELEASES}/{tag}/{self.installer}", urlopen, install)

    def installer_progress(self):
        return self.installer_job.progress()

    def _release_file(self, tag, name, limit):
        data = read_url(f"{RELEASES}/{tag}/{quote(name)}", limit)
        metadata = self.release_assets.get(name, {})
        if "size" in metadata and metadata["size"] != len(data):
            raise ValueError("GitHub release asset size mismatch")
        if metadata.get("digest") and metadata["digest"] != "sha256:" + digest(data):
            raise ValueError("GitHub release asset digest mismatch")
        return data

    def check(self):
        with self.lock:
            self.installer_job.ensure_idle()
            self.pending = None
            self.installer_release = None
            self.release_assets = {}
            release = load_json(read_url(LATEST, 1024 * 1024))
            if not isinstance(release, dict) or not isinstance(release.get("assets"), list):
                raise ValueError("Invalid GitHub release")
            tag = release.get("tag_name")
            candidate = version(tag)
            if tag != "v" + ".".join(map(str, candidate)):
                raise ValueError("Invalid release tag")
            current = self.active[1] if self.active else self.packaged
            if current and candidate <= version(current["version"]):
                return {"mode": "current", "version": current["version"]}
            for asset in release["assets"]:
                if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
                    raise ValueError("Invalid GitHub release asset")
                name = asset["name"]
                if name in self.release_assets:
                    raise ValueError("Duplicate GitHub release asset")
                if "size" in asset and (type(asset["size"]) is not int or asset["size"] < 0):
                    raise ValueError("Invalid GitHub release asset size")
                checksum = asset.get("digest")
                if checksum is not None and (not isinstance(checksum, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", checksum)):
                    raise ValueError("Unsupported GitHub release asset digest")
                self.release_assets[name] = asset
            names = self.release_assets.keys()
            if self.installer not in names:
                return {"mode": "unavailable", "version": tag, "reason": "installer_missing"}
            fallback = {"mode": "installer", "version": tag}
            if self.installer_job.install_callback is not None:
                fallback["auto_install"] = bool(self.release_assets[self.installer].get("digest"))
            if "index.html" not in names:
                self.installer_release = tag
                return {**fallback, "reason": "dashboard_asset_missing"}
            self.installer_release = tag
            if not self.packaged:
                return {**fallback, "reason": "installed_manifest_missing"}
            if MANIFEST not in names:
                return {**fallback, "reason": "release_manifest_missing"}
            manifest = validate(load_json(self._release_file(tag, MANIFEST, 256 * 1024)))
            if version(manifest["version"]) != candidate:
                raise ValueError("Release and manifest versions differ")
            if manifest.get("compatibility_algorithm", "legacy") != self.packaged.get("compatibility_algorithm", "legacy"):
                return {**fallback, "reason": "compatibility_algorithm_changed"}
            if manifest["compatibility"] != self.packaged["compatibility"]:
                return {**fallback, "reason": "runtime_changed"}
            changes = [meta for path, meta in manifest["files"].items() if self._reuse(path, meta)[0] is None]
            total_bytes = sum(meta["size"] for meta in manifest["files"].values())
            changed_bytes = sum(meta["size"] for meta in changes)
            self.installer_release = None
            self.pending = manifest
            return {"mode": "incremental", "version": tag,
                    "files": len(changes), "bytes": changed_bytes,
                    "reused_files": len(manifest["files"]) - len(changes),
                    "reused_bytes": total_bytes - changed_bytes, "total_bytes": total_bytes}

    def apply(self, tag):
        with self.lock:
            self.installer_job.ensure_idle()
            if self.active and self._read_pointer("pending") == self.active[0].name:
                raise ValueError("Confirm or roll back the active dashboard before another update")
            manifest = self.pending
            if not manifest or tag != "v" + manifest["version"]:
                raise ValueError("Check for updates first")
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            folder = Path(tempfile.mkdtemp(prefix="snapshot-", dir=self.directory))
            downloaded_files = downloaded_bytes = reused_files = reused_bytes = 0
            try:
                for name, meta in manifest["files"].items():
                    source_type, data = self._reuse(name, meta)
                    if source_type:
                        reused_files += 1
                        reused_bytes += len(data)
                    if source_type == "packaged":
                        continue
                    if data is None:
                        if name == "index.html":
                            data = self._release_file(tag, name, meta["size"])
                        else:
                            source = f"https://raw.githubusercontent.com/{REPOSITORY}/{manifest['commit']}/{quote(name)}"
                            data = read_url(source, meta["size"])
                        downloaded_files += 1
                        downloaded_bytes += len(data)
                    if len(data) != meta["size"] or digest(data) != meta["sha256"]:
                        raise ValueError("هش فایل دانلودشده با نسخهٔ منتشرشده مطابقت ندارد.")
                    path = folder / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    write_durable(path, data)
                write_durable(folder / MANIFEST, json.dumps(manifest).encode("utf-8"))
                for path in sorted((p for p in folder.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
                    sync_directory(path)
                sync_directory(folder)
                sync_directory(self.directory)
                self._write_pointer("previous", self.active[0].name if self.active else "packaged")
                self._write_pointer("pending", folder.name)
                self._write_pointer("active", folder.name)
            except Exception:
                # A directory fsync can fail after replace has already committed.
                if self._read_pointer("active") != folder.name:
                    shutil.rmtree(folder, ignore_errors=True)
                else:
                    self.active = folder, manifest
                    self.pending = None
                raise
            self.active = folder, manifest
            self.pending = None
            self._cleanup()
            return {"version": manifest["version"], "files": downloaded_files, "bytes": downloaded_bytes,
                    "reused_files": reused_files, "reused_bytes": reused_bytes}

    def rollback(self):
        with self.lock:
            self.installer_job.ensure_idle()
            previous = self._read_pointer("previous")
            snapshot = self._load_snapshot(previous)
            if previous != "packaged" and snapshot is None:
                raise ValueError("No valid previous dashboard snapshot")
            self._write_pointer("active", previous)
            self.active = snapshot
            self.pending = None
            self._clear_pending()
            self._cleanup()
            return self.status()

    def confirm(self, dashboard_version):
        with self.lock:
            if dashboard_version != self.status()["dashboard_version"]:
                raise ValueError("Dashboard version changed before confirmation")
            if self.active and self._read_pointer("pending") == self.active[0].name:
                self._clear_pending()
            return self.status()
