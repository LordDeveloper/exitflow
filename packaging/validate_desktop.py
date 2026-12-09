"""Verify the packaged dashboard matches the shared CI artifact and manifest."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.desktop_update import digest, validate


bundle = ROOT / "dist" / ("exitflow-backend" if sys.platform == "win32" else "Exitflow") / "_internal"
dashboard = (ROOT / "web-dist" / "index.html").read_bytes()
if not dashboard or (bundle / "index.html").read_bytes() != dashboard:
    raise SystemExit("Packaged dashboard does not match the compiled dashboard artifact")
manifest = validate(json.loads((bundle / "exitflow-update.json").read_text(encoding="utf-8")))
if manifest["files"]["index.html"] != {"size": len(dashboard), "sha256": digest(dashboard)}:
    raise SystemExit("Packaged update manifest does not match the compiled dashboard artifact")
print("Packaged dashboard and update manifest match the compiled dashboard artifact")
