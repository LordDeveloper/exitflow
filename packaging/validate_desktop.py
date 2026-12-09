"""Verify the packaged dashboard matches the shared CI artifact and manifest."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.desktop_update import digest, validate
from update_manifest import build_manifest


bundle = ROOT / "dist" / ("exitflow-backend" if sys.platform == "win32" else "Exitflow") / "_internal"
dashboard = (ROOT / "web-dist" / "index.html").read_bytes()
if not dashboard or (bundle / "index.html").read_bytes() != dashboard:
    raise SystemExit("Packaged dashboard does not match the compiled dashboard artifact")
manifest = validate(json.loads((bundle / "exitflow-update.json").read_text(encoding="utf-8")))
if manifest["files"]["index.html"] != {"size": len(dashboard), "sha256": digest(dashboard)}:
    raise SystemExit("Packaged update manifest does not match the compiled dashboard artifact")
version = (bundle / "desktop-version.txt").read_text(encoding="utf-8")
if manifest != build_manifest(version):
    raise SystemExit("Packaged manifest does not match current source, runtime compatibility and version")
for name, metadata in manifest["files"].items():
    data = (bundle / name).read_bytes()
    if metadata != {"size": len(data), "sha256": digest(data)}:
        raise SystemExit(f"Packaged update asset is invalid: {name}")
print("Packaged dashboard, assets, version and runtime compatibility match the validated inputs")
