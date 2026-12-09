"""Download compatible dashboard assets from a published Exitflow release."""

import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


REPOSITORY = "LordDeveloper/exitflow"
RELEASES = f"https://github.com/{REPOSITORY}/releases/download"
LATEST = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
MANIFEST = "exitflow-update.json"
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
ASSET = re.compile(r"(?:index\.html|fonts/[\w-]+\.woff2|assets/flags/[a-z]{2}\.png)", re.ASCII)


def version(value):
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", value, re.ASCII)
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
    parts = version(manifest["version"])
    if manifest["version"] != ".".join(map(str, parts)):
        raise ValueError("Invalid manifest version")
    if not re.fullmatch(r"[a-f0-9]{64}", manifest["compatibility"]):
        raise ValueError("Invalid compatibility checksum")
    if not re.fullmatch(r"[a-f0-9]{40}", manifest["commit"]):
        raise ValueError("Invalid commit")
    files = manifest["files"]
    if "index.html" not in files or len(files) > 1024:
        raise ValueError("Invalid file list")
    total = 0
    for name, metadata in files.items():
        size = metadata["size"]
        if (not ASSET.fullmatch(name) or not re.fullmatch(r"[a-f0-9]{64}", metadata["sha256"])
                or type(size) is not int or not 0 <= size <= MAX_FILE):
            raise ValueError("Invalid update entry")
        total += size
    if total > MAX_TOTAL:
        raise ValueError("Oversized update")
    return manifest


class DesktopUpdate:
    def __init__(self, base, data, installer):
        self.base = Path(base)
        self.directory = Path(data) / "dashboard-updates"
        self.installer = installer
        self.lock = Lock()
        self.pending = None
        self.installer_release = None
        self.active = None
        packaged = self.base / MANIFEST
        self.packaged = validate(json.loads(packaged.read_bytes())) if packaged.is_file() else None
        if self.packaged:
            self._load_active()
            for folder in self.directory.glob("snapshot-*"):
                if not self.active or folder != self.active[0]:
                    shutil.rmtree(folder, ignore_errors=True)

    def _load_active(self):
        try:
            name = (self.directory / "active").read_text(encoding="ascii")
            if not re.fullmatch(r"snapshot-[a-zA-Z0-9_]+", name):
                return
            folder = self.directory / name
            manifest = validate(json.loads((folder / MANIFEST).read_bytes()))
            if (manifest["compatibility"] == self.packaged["compatibility"]
                    and version(manifest["version"]) > version(self.packaged["version"])):
                for entry, metadata in manifest["files"].items():
                    if digest(self._snapshot_file(folder, entry).read_bytes()) != metadata["sha256"]:
                        return
                self.active = folder, manifest
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            return

    def _snapshot_file(self, folder, name):
        override = folder / name
        return override if override.is_file() else self.base / name

    def asset(self, name):
        active = self.active
        if active and ASSET.fullmatch(name):
            folder, manifest = active
            if name not in manifest["files"]:
                return folder / name
            return self._snapshot_file(folder, name)
        return self.base / name

    def status(self):
        installed = self.packaged["version"] if self.packaged else "0.0.0"
        return {"installed_version": installed,
                "dashboard_version": self.active[1]["version"] if self.active else installed}

    def open_installer(self):
        with self.lock:
            tag = self.installer_release
        if tag is None:
            raise ValueError("ابتدا نسخهٔ جدید را بررسی کنید.")
        request = Request(f"{RELEASES}/{tag}/{self.installer}", headers={"User-Agent": "Exitflow"})
        return urlopen(request, timeout=30)

    def check(self):
        with self.lock:
            self.pending = None
            self.installer_release = None
            release = json.loads(read_url(LATEST, 1024 * 1024))
            tag = release["tag_name"]
            candidate = version(tag)
            if tag != "v" + ".".join(map(str, candidate)):
                raise ValueError("Invalid release tag")
            current = self.active[1] if self.active else self.packaged
            if current and candidate <= version(current["version"]):
                return {"mode": "current", "version": current["version"]}
            names = {asset["name"] for asset in release["assets"]}
            if self.installer not in names:
                return {"mode": "unavailable", "version": tag}
            fallback = {"mode": "installer", "version": tag}
            if "index.html" not in names:
                self.installer_release = tag
                return fallback
            self.installer_release = tag
            if not self.packaged or MANIFEST not in names:
                return fallback
            manifest = validate(json.loads(read_url(f"{RELEASES}/{tag}/{MANIFEST}", 256 * 1024)))
            if version(manifest["version"]) != candidate:
                raise ValueError("Release and manifest versions differ")
            if manifest["compatibility"] != self.packaged["compatibility"]:
                return fallback
            changes = [meta for path, meta in manifest["files"].items()
                       if current["files"].get(path) != meta and self.packaged["files"].get(path) != meta]
            self.installer_release = None
            self.pending = manifest
            return {"mode": "incremental", "version": tag,
                    "files": len(changes), "bytes": sum(meta["size"] for meta in changes)}

    def apply(self, tag):
        with self.lock:
            manifest = self.pending
            if not manifest or tag != "v" + manifest["version"]:
                raise ValueError("Check for updates first")
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            folder = Path(tempfile.mkdtemp(prefix="snapshot-", dir=self.directory))
            try:
                for name, meta in manifest["files"].items():
                    if self.packaged["files"].get(name) == meta:
                        continue
                    data = None
                    if self.active and self.active[1]["files"].get(name) == meta:
                        data = self.asset(name).read_bytes()
                    if data is None or digest(data) != meta["sha256"]:
                        if name == "index.html":
                            source = f"{RELEASES}/v{manifest['version']}/{quote(name)}"
                        else:
                            source = f"https://raw.githubusercontent.com/{REPOSITORY}/{manifest['commit']}/{quote(name)}"
                        data = read_url(source, meta["size"])
                    if len(data) != meta["size"] or digest(data) != meta["sha256"]:
                        raise ValueError("هش فایل دانلودشده با نسخهٔ منتشرشده مطابقت ندارد.")
                    path = folder / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
                (folder / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
                pointer = folder / "pointer"
                pointer.write_text(folder.name, encoding="ascii")
                pointer.replace(self.directory / "active")
            except Exception:
                shutil.rmtree(folder, ignore_errors=True)
                raise
            self.active = folder, manifest
            self.pending = None
            return {"version": manifest["version"]}
