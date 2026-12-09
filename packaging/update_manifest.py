"""Build the same dashboard update manifest for the installer and GitHub release."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.desktop_update import ASSET, COMPATIBILITY_ALGORITHM, digest, validate


# Generate release and packaged manifests with the same Python ABI. Build/CI
# edits alone must not force an installer; bump the contract for bundle changes.
RUNTIME_TOOLCHAIN = f"{sys.implementation.name}-{sys.version_info.major}.{sys.version_info.minor};pyinstaller-onedir;desktop-runtime-1"


def runtime_input(name):
    return (name.startswith(("src/", "storage/")) or name in {
        "server.py", "desktop.py", "windows_backend.py", "generator.py",
        "packaging/requirements-build.lock",
    } or (name.startswith("requirements") and name.endswith(".txt")))


def build_manifest(version):
    git = ["git", "-C", str(ROOT)]
    built_html = ROOT / "web-dist" / "index.html"
    if not built_html.is_file():
        raise SystemExit("The compiled dashboard artifact is required before creating the update manifest")
    commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    tracked = subprocess.check_output(git + ["ls-tree", "-r", "--name-only", "-z", commit]).decode().split("\0")
    compatibility = hashlib.sha256()
    compatibility.update(f"{COMPATIBILITY_ALGORITHM}\0{RUNTIME_TOOLCHAIN}\n".encode())
    files = {}
    for name in sorted(filter(None, tracked)):
        if ASSET.fullmatch(name):
            data = built_html.read_bytes() if name == "index.html" else subprocess.check_output(git + ["show", f"{commit}:{name}"])
            files[name] = {"size": len(data), "sha256": digest(data)}
        elif runtime_input(name):
            file_digest = digest(subprocess.check_output(git + ["show", f"{commit}:{name}"]))
            compatibility.update(f"{name}\0{file_digest}\n".encode())
    return validate({"schema_version": 1, "compatibility_algorithm": COMPATIBILITY_ALGORITHM,
                     "version": version, "commit": commit, "compatibility": compatibility.hexdigest(), "files": files})


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(json.dumps(build_manifest(sys.argv[1])), encoding="utf-8")
