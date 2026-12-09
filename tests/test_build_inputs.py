"""Build graph and content cache boundary regressions."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "build_inputs", Path(__file__).resolve().parents[1] / "packaging" / "build_inputs.py",
)
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)


class BuildInputsTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.files = {
            "frontend/src/main.tsx": "export default 1;",
            "index.html": "<html></html>",
            "package-lock.json": "{}",
            "vite.config.ts": "export default {};",
            "server.py": "import src.backend\n",
            "src/backend.py": "value = 1\n",
            "src/agent_transport.py": "from src.shared import value\n",
            "src/shared.py": "value = 1\n",
            "agent/exitflow_agent.py": "from src.agent_transport import value\nfrom agent import state\n",
            "agent/state.py": "value = 1\n",
            "requirements-agent.txt": "aiohttp==3.14.5\n",
            "requirements-desktop.txt": "-r requirements-agent.txt\nPyInstaller==6.22.3\n",
            "requirements-build.lock": "altgraph==0.17.4\n",
            "build_mullvad_ping.py": "pass\n",
            "mullvad-ping.py": "pass\n",
            "storage/relays.json": "[]",
            "assets/flags/us.svg": "<svg/>",
            "packaging/build_inputs.py": "pass\n",
            "packaging/build_agent.py": "pass\n",
            "packaging/build_desktop.py": "pass\n",
            ".github/workflows/mullvad-ping.yml": "jobs: {}\n",
            "README.md": "Docs",
        }
        for name, data in self.files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data, encoding="utf-8")

    def plan(self, *changed, full=False):
        return build.classify(list(changed), list(self.files), self.root, full=full)

    def key(self, component, **context):
        return build.fingerprint(self.root, build.inputs(component, list(self.files), self.root), **context)

    def test_documentation_skips_all_application_jobs(self):
        self.assertFalse(any(self.plan("README.md", "docs/design.md").values()))

    def test_frontend_only_validates_and_stages_update_without_binary_jobs(self):
        self.assertEqual(self.plan("frontend/src/main.tsx"), {
            "frontend": True, "frontend_tests": True, "python": False, "ping": False, "agent": False,
            "desktop": False, "update": True,
        })

    def test_backend_requires_desktop_and_frontend_artifact_but_not_agent_or_ping(self):
        plan = self.plan("server.py", "src/backend.py")
        self.assertTrue(all(plan[name] for name in ("frontend", "python", "desktop", "update")))
        self.assertFalse(plan["agent"] or plan["ping"])
        self.assertFalse(plan["frontend_tests"])

    def test_shared_agent_requirements_invalidate_agent_desktop_python(self):
        plan = self.plan("requirements-agent.txt")
        self.assertTrue(all(plan[name] for name in ("agent", "desktop", "python")))
        self.assertFalse(plan["ping"])

    def test_build_constraint_lock_rebuilds_every_binary(self):
        plan = self.plan("packaging/requirements-build.lock")
        self.assertTrue(all(plan[name] for name in ("agent", "desktop", "ping", "python", "frontend", "update")))
        self.assertFalse(plan["frontend_tests"])

    def test_agent_import_closure_includes_transitive_shared_module(self):
        selected = build.inputs("agent", list(self.files), self.root)
        self.assertIn("src/shared.py", selected)
        self.assertIn("agent/state.py", selected)
        self.assertNotIn("src/backend.py", selected)
        self.assertTrue(self.plan("src/shared.py")["agent"])

    def test_agent_only_does_not_build_desktop_or_frontend(self):
        plan = self.plan("agent/state.py")
        self.assertTrue(plan["agent"] and plan["python"])
        self.assertFalse(plan["desktop"] or plan["frontend"] or plan["ping"])

    def test_deleted_runtime_module_conservatively_rebuilds_agent(self):
        self.assertTrue(self.plan("src/deleted.py")["agent"])

    def test_assets_and_packaging_require_full_desktop(self):
        for name in ("assets/exitflow.ico", "packaging/build_desktop.py"):
            with self.subTest(name=name):
                self.assertTrue(self.plan(name)["desktop"])
                self.assertTrue(self.plan(name)["python"])

    def test_dashboard_flags_and_fonts_only_require_frontend_update(self):
        for name in ("assets/flags/us.png", "fonts/dashboard.woff2"):
            with self.subTest(name=name):
                plan = self.plan(name)
                self.assertTrue(plan["frontend"] and plan["frontend_tests"] and plan["update"])
                self.assertFalse(plan["desktop"] or plan["agent"] or plan["ping"] or plan["python"])

    def test_workflow_full_dispatch_unknown_and_initial_build_are_conservative(self):
        for name in (".github/workflows/mullvad-ping.yml", "unknown-input.toml"):
            self.assertTrue(all(self.plan(name).values()))
        self.assertTrue(all(self.plan(full=True).values()))

    def test_backend_edit_does_not_change_frontend_content_key(self):
        before = self.key("frontend", node="22.13.0")
        (self.root / "server.py").write_text("changed", encoding="utf-8")
        self.assertEqual(before, self.key("frontend", node="22.13.0"))

    def test_frontend_lock_config_and_source_change_exact_key(self):
        for name in ("package-lock.json", "vite.config.ts", "frontend/src/main.tsx", "assets/flags/us.svg"):
            before = self.key("frontend")
            with (self.root / name).open("a", encoding="utf-8") as handle:
                handle.write("changed")
            self.assertNotEqual(before, self.key("frontend"), name)

    def test_agent_hash_depends_on_shared_source_lock_version_and_toolchain(self):
        baseline = self.key("agent", version="1.0.0", python="3.12.9", os="Linux", pyinstaller="6.22.3")
        for field, value in (("version", "1.0.1"), ("python", "3.12.10"), ("os", "Windows"), ("pyinstaller", "6.22.4")):
            context = dict(version="1.0.0", python="3.12.9", os="Linux", pyinstaller="6.22.3")
            context[field] = value
            self.assertNotEqual(baseline, self.key("agent", **context))
        for name in ("src/shared.py", "requirements-agent.txt", "requirements-build.lock"):
            before = self.key("agent")
            with (self.root / name).open("a", encoding="utf-8") as handle:
                handle.write("changed")
            self.assertNotEqual(before, self.key("agent"), name)

    def test_ping_hash_tracks_catalog_but_ignores_frontend(self):
        before = self.key("ping")
        (self.root / "frontend/src/main.tsx").write_text("changed", encoding="utf-8")
        self.assertEqual(before, self.key("ping"))
        (self.root / "storage/relays.json").write_text("[1]", encoding="utf-8")
        self.assertNotEqual(before, self.key("ping"))

    def test_hash_is_order_independent_and_tracks_removed_inputs(self):
        names = {"index.html", "package-lock.json"}
        self.assertEqual(build.fingerprint(self.root, names), build.fingerprint(self.root, set(reversed(sorted(names)))))
        self.assertNotEqual(build.fingerprint(self.root, names), build.fingerprint(self.root, {"index.html"}))

    def test_desktop_key_requires_downloaded_html(self):
        with self.assertRaisesRegex(FileNotFoundError, "compiled dashboard"):
            self.key("desktop")

    def test_desktop_key_hashes_actual_html_runtime_assets_packaging_and_lock(self):
        html = self.root / "web-dist/index.html"
        html.parent.mkdir()
        html.write_text("<html>compiled</html>", encoding="utf-8")
        self.assertIn("web-dist/index.html", build.inputs("desktop", list(self.files), self.root))
        for name in ("web-dist/index.html", "server.py", "src/backend.py", "assets/flags/us.svg",
                     "packaging/build_desktop.py", "requirements-build.lock"):
            before = self.key("desktop")
            with (self.root / name).open("a", encoding="utf-8") as handle:
                handle.write("changed")
            self.assertNotEqual(before, self.key("desktop"), name)

    def test_desktop_toolchain_version_and_runner_image_invalidate_key(self):
        html = self.root / "web-dist/index.html"
        html.parent.mkdir()
        html.write_text("compiled", encoding="utf-8")
        baseline = self.key("desktop", version="1.0.0", python="3.12.9", os="Linux",
                            arch="x86_64", image="20261201", pyinstaller="6.22.3", toolchain="dpkg 1.21.1")
        for field, value in (("version", "1.0.1"), ("python", "3.12.10"), ("os", "Windows"),
                             ("arch", "arm64"), ("image", "20261202"), ("pyinstaller", "6.22.4"),
                             ("toolchain", "dpkg 1.22.0")):
            context = dict(version="1.0.0", python="3.12.9", os="Linux", arch="x86_64",
                           image="20261201", pyinstaller="6.22.3", toolchain="dpkg 1.21.1")
            context[field] = value
            self.assertNotEqual(baseline, self.key("desktop", **context), field)


if __name__ == "__main__":
    unittest.main()
