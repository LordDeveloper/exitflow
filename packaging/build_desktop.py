"""Bundle the desktop application on the target operating system."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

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
    runtime_only = "--runtime-only" in sys.argv
    overlay_only = "--overlay-only" in sys.argv
    if not runtime_only and not built_html.is_file():
        raise SystemExit("The compiled dashboard artifact is required before packaging")
    if overlay_only:
        bundle = ROOT / "dist" / output / "_internal"
        if not bundle.is_dir():
            raise SystemExit("A verified runtime is required before dashboard overlay")
        for name in ("fonts", "assets", "storage"):
            shutil.rmtree(bundle / name, ignore_errors=True)
        shutil.copytree(ROOT / "fonts", bundle / "fonts")
        shutil.copytree(ROOT / "assets", bundle / "assets")
        (bundle / "storage").mkdir()
        shutil.copyfile(ROOT / "storage/relays.json", bundle / "storage/relays.json")
        shutil.copyfile(built_html, bundle / "index.html")
        (bundle / "desktop-version.txt").write_text(version, encoding="utf-8")
        (bundle / "exitflow-update.json").write_text(json.dumps(build_manifest(version)), encoding="utf-8")
        return
    import PyInstaller.__main__

    with tempfile.TemporaryDirectory() as directory:
        version_file = Path(directory) / "desktop-version.txt"
        version_file.write_text(version, encoding="utf-8")
        manifest = Path(directory) / "exitflow-update.json"
        metadata = {} if runtime_only else build_manifest(version)
        manifest.write_text(json.dumps(metadata), encoding="utf-8")
        canonical_html = Path(directory) / "index.html"
        canonical_html.write_bytes(b"" if runtime_only else built_html.read_bytes())
        data = {
            str(manifest): ".",
            str(canonical_html): ".",
            "fonts": "fonts",
            "assets": "assets",
            "storage/relays.json": "storage",
            str(version_file): ".",
        }
        flags = [] if runtime_only else ["--add-data=" + str(ROOT / source) + ":" + target for source, target in data.items()]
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
