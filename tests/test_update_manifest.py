import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.desktop_update import digest


spec = importlib.util.spec_from_file_location("exitflow_update_manifest", Path(__file__).resolve().parents[1] / "packaging/update_manifest.py")
update_manifest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update_manifest)


class UpdateManifestTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "web-dist").mkdir()
        (self.root / "web-dist/index.html").write_bytes(b"compiled dashboard")
        self.files = {
            "index.html": b"source template", "src/storage.py": b"backend",
            "server.py": b"server", "storage/relays.json": b"runtime data",
            "requirements-desktop.txt": b"-r requirements-agent.txt",
            "requirements-agent.txt": b"runtime deps", "fonts/test.woff2": b"font",
            "packaging/requirements-build.lock": b"pinned transitive dependencies",
            "assets/flags/us.png": b"flag", "assets/icon.png": b"icon",
            "packaging/build_desktop.py": b"packager", ".github/workflows/build.yml": b"workflow",
            "frontend/src/main.tsx": b"frontend", "package-lock.json": b"web deps",
        }

    def build(self):
        def git(args, **kwargs):
            if args[-2:] == ["rev-parse", "HEAD"]:
                return "b" * 40 + "\n"
            if "ls-tree" in args:
                return "\0".join(self.files).encode() + b"\0"
            if "show" in args:
                return self.files[args[-1].split(":", 1)[1]]
            raise AssertionError(args)
        with patch.object(update_manifest, "ROOT", self.root), patch.object(update_manifest.subprocess, "check_output", side_effect=git):
            return update_manifest.build_manifest("1.2.3")

    def test_manifest_preserves_legacy_fields_and_compiled_html(self):
        result = self.build()
        self.assertTrue({"version", "commit", "compatibility", "files"} <= result.keys())
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["compatibility_algorithm"], "runtime-v2")
        self.assertEqual(result["files"]["index.html"]["sha256"], digest(b"compiled dashboard"))
        self.assertIn("fonts/test.woff2", result["files"])
        self.assertIn("assets/flags/us.png", result["files"])

    def test_workflow_packaging_frontend_and_assets_do_not_change_runtime_hash(self):
        before = self.build()["compatibility"]
        for name in [".github/workflows/build.yml", "packaging/build_desktop.py", "fonts/test.woff2",
                     "assets/flags/us.png", "assets/icon.png", "frontend/src/main.tsx", "package-lock.json"]:
            with self.subTest(name=name):
                self.files[name] += b"changed"
                self.assertEqual(self.build()["compatibility"], before)

    def test_backend_runtime_data_and_transitive_dependencies_change_hash(self):
        for name in ["src/storage.py", "server.py", "storage/relays.json", "requirements-desktop.txt", "requirements-agent.txt", "packaging/requirements-build.lock"]:
            with self.subTest(name=name):
                before = self.build()["compatibility"]
                self.files[name] += b"changed"
                self.assertNotEqual(self.build()["compatibility"], before)

    def test_explicit_python_toolchain_contract_changes_hash(self):
        before = self.build()["compatibility"]
        with patch.object(update_manifest, "RUNTIME_TOOLCHAIN", "cpython-3.13"):
            self.assertNotEqual(self.build()["compatibility"], before)

    def test_compiled_html_required(self):
        (self.root / "web-dist/index.html").unlink()
        with self.assertRaises(SystemExit):
            self.build()
