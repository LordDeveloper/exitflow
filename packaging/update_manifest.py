"""Build the same dashboard update manifest for the installer and GitHub release."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.desktop_update import ASSET, digest, validate


def build_manifest(version):
    git = ["git", "-C", str(ROOT)]
    commit = subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip()
    tracked = subprocess.check_output(git + ["ls-tree", "-r", "--name-only", "-z", commit]).decode().split("\0")
    compatibility = hashlib.sha256()
    files = {}
    for name in sorted(filter(None, tracked)):
        if ASSET.fullmatch(name):
            data = subprocess.check_output(git + ["show", f"{commit}:{name}"])
            files[name] = {"size": len(data), "sha256": digest(data)}
        elif name.startswith(("src/", "packaging/", "storage/", "assets/", "fonts/", ".github/workflows/")) or name in {
            "server.py", "desktop.py", "windows_backend.py", "generator.py", "requirements-desktop.txt",
        }:
            compatibility.update(f"{name}\0{digest(subprocess.check_output(git + ["show", f"{commit}:{name}"]))}\n".encode())
    return validate({"version": version, "commit": commit, "compatibility": compatibility.hexdigest(), "files": files})


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(json.dumps(build_manifest(sys.argv[1])), encoding="utf-8")
