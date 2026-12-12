#!/usr/bin/env python3
"""Build a one-file mullvad-ping binary with embedded relays.json."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "mullvad-ping.py"
RELAYS_SRC = ROOT / "storage" / "relays.json"
DIST = ROOT / "dist"
BUILD = ROOT / "build" / "mullvad-ping"


def main() -> int:
    if not SCRIPT.is_file():
        print(f"Missing {SCRIPT}", file=sys.stderr)
        return 1
    if not RELAYS_SRC.is_file():
        print(f"Missing {RELAYS_SRC}", file=sys.stderr)
        return 1

    subprocess.check_call([
        sys.executable, "-m", "pip", "install", "PyInstaller==6.22.3",
        "-c", str(ROOT / "packaging" / "requirements-build.lock"),
    ])

    # Windows uses ; as the add-data separator, Unix uses :
    sep = ";" if os.name == "nt" else ":"
    add_data = f"{RELAYS_SRC}{sep}."

    BUILD.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        "mullvad-ping",
        "--add-data",
        add_data,
        "--distpath",
        str(DIST),
        "--workpath",
        str(BUILD),
        "--specpath",
        str(BUILD),
        str(SCRIPT),
    ]
    print("Running:", " ".join(cmd))
    subprocess.check_call(cmd)

    binary = DIST / ("mullvad-ping.exe" if os.name == "nt" else "mullvad-ping")
    if not binary.is_file():
        print("Build finished but binary was not found.", file=sys.stderr)
        return 1

    size_mb = binary.stat().st_size / (1024 * 1024)
    print(f"Built {binary} ({size_mb:.1f} MB)")
    print("relays.json is embedded inside the binary.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
