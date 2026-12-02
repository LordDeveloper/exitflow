"""Bundle the desktop application on the target operating system."""

import os
from pathlib import Path
import re
import sys
import tempfile

import PyInstaller.__main__


ROOT = Path(__file__).resolve().parents[1]


def main():
    version = sys.argv[1]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise SystemExit("Expected a release version such as 1.1.0")
    os.chdir(ROOT)
    icon_flags = [f"--icon={ROOT / 'assets' / 'exitflow.ico'}"] if sys.platform == "win32" else []
    with tempfile.TemporaryDirectory() as directory:
        version_file = Path(directory) / "desktop-version.txt"
        version_file.write_text(version, encoding="utf-8")
        data = {
            "index.html": ".",
            "fonts": "fonts",
            "assets": "assets",
            "storage/relays.json": "storage",
            str(version_file): ".",
        }
        flags = ["--add-data=" + str(ROOT / source) + ":" + target for source, target in data.items()]
        PyInstaller.__main__.run([
            "--noconfirm", "--clean", "--onedir", "--windowed", "--name=Exitflow",
            "--specpath=build", *icon_flags, *flags, str(ROOT / "desktop.py"),
        ])


if __name__ == "__main__":
    main()
