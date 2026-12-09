"""Bundle the desktop application on the target operating system."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import PyInstaller.__main__

from update_manifest import build_manifest


ROOT = Path(__file__).resolve().parents[1]


def main():
    version = sys.argv[1]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise SystemExit("Expected a release version such as 1.1.0")
    os.chdir(ROOT)
    windows = sys.platform == "win32"
    entry = "windows_backend.py" if windows else "desktop.py"
    output = "exitflow-backend" if windows else "Exitflow"
    mode = "--console" if windows else "--windowed"
    built_html = ROOT / "web-dist" / "index.html"
    if not built_html.is_file():
        raise SystemExit("The compiled dashboard artifact is required before packaging")
    with tempfile.TemporaryDirectory() as directory:
        version_file = Path(directory) / "desktop-version.txt"
        version_file.write_text(version, encoding="utf-8")
        manifest = Path(directory) / "exitflow-update.json"
        metadata = build_manifest(version)
        manifest.write_text(json.dumps(metadata), encoding="utf-8")
        canonical_html = Path(directory) / "index.html"
        canonical_html.write_bytes(built_html.read_bytes())
        data = {
            str(manifest): ".",
            str(canonical_html): ".",
            "fonts": "fonts",
            "assets": "assets",
            "storage/relays.json": "storage",
            str(version_file): ".",
        }
        flags = ["--add-data=" + str(ROOT / source) + ":" + target for source, target in data.items()]
        PyInstaller.__main__.run([
            "--noconfirm", "--clean", "--onedir", mode, f"--name={output}",
            "--specpath=build", *flags, str(ROOT / entry),
        ])
    if not windows:
        qt = ROOT / "dist" / output / "_internal" / "PySide6" / "Qt"
        # The dashboard uses Qt Widgets, with HTML for the UI and Persian strings built in.
        shutil.rmtree(qt / "qml", ignore_errors=True)
        for locale in (qt / "translations" / "qtwebengine_locales").glob("*.pak"):
            if locale.stem not in {"en-US", "fa"}:
                locale.unlink()
        for translation in (qt / "translations").glob("*.qm"):
            if translation.stem.rsplit("_", 1)[-1] not in {"en", "fa"}:
                translation.unlink()


if __name__ == "__main__":
    main()
