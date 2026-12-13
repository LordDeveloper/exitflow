"""Build graph and content cache boundary regressions."""

import importlib.util
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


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
            "agent/state.py": "from . import release_metadata\nvalue = 1\n",
            "agent/release_metadata.py": "value = 1\n",
            "agent/scripts/wg-optimize.sh": "#!/bin/bash\nexit 0\n",
            "requirements-agent.txt": "aiohttp==3.14.5\npeewee==4.5.3\n",
            "requirements-desktop.txt": '-r requirements-agent.txt\nPyInstaller==6.22.3\nPySide6==6.12.1; sys_platform != "win32"\n',
            "requirements-build.lock": "altgraph==0.17.4\n",
            "packaging/requirements-build.lock": (
                "PyInstaller==6.22.3\naltgraph==0.17.5\npackaging==26.4\n"
                "pyinstaller-hooks-contrib==2026.11\nsetuptools==84.2.1\n"
                'pefile==2024.8.26; sys_platform == "win32"\n'
                'pywin32-ctypes==0.2.3; sys_platform == "win32"\n'
                "aiohttp==3.14.5\npeewee==4.5.3\naiohappyeyeballs==2.7.1\n"
                "aiosignal==1.4.0\nattrs==26.1.0\nfrozenlist==1.8.0\n"
                "idna==3.21\nmultidict==7.2.1\npropcache==0.5.4\nyarl==1.25.1\n"
                'typing_extensions==4.16.0; python_version < "3.13"\n'
                'PySide6==6.12.1; sys_platform != "win32"\n'
                'PySide6_Essentials==6.12.1; sys_platform != "win32"\n'
                'PySide6_Addons==6.12.1; sys_platform != "win32"\n'
                'PySide6_WebEngine==6.12.1.140; sys_platform != "win32"\n'
                'PySide6_Pdf==6.12.1.140; sys_platform != "win32"\n'
                'shiboken6==6.12.1; sys_platform != "win32"\n'
                "unrelated-package==1.0\n"
            ),
            "packaging/build_mullvad_ping.py": "pass\n",
            "mullvad-ping.py": "pass\n",
            "storage/relays.json": "[]",
            "assets/flags/us.svg": "<svg/>",
            "packaging/build_inputs.py": "pass\n",
            "packaging/build_agent.py": "pass\n",
            "packaging/build_desktop.py": "pass\n",
            "desktop.py": "import server\n",
            "windows_backend.py": "import server\n",
            "packaging/windows/Exitflow.csproj": '<Project><PackageReference Include="Microsoft.Web.WebView2" Version="1.0.3912.50" /></Project>',
            "packaging/windows/Program.cs": "class Program {}",
            "packaging/build_deb.sh": "dpkg-deb --build stage\n",
            "packaging/exitflow.iss": "[Setup]\nAppName=Exitflow\n",
            "packaging/update_manifest.py": "pass\n",
            "packaging/component_artifacts.py": "pass\n",
            "packaging/install-exitflow-agent.sh": "echo install\n",
            "VERSION": "1.0.0\n",
            ".github/workflows/mullvad-ping.yml": "jobs: {}\n",
            "README.md": "Docs",
        }
        for name, data in self.files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data, encoding="utf-8")
        self.tracked = mock.patch.object(build, "tracked_files", side_effect=lambda root: sorted(self.files))
        self.tracked.start()
        self.addCleanup(self.tracked.stop)

    def plan(self, *changed, full=False):
        return build.classify(list(changed), list(self.files), self.root, full=full)

    def key(self, component, **context):
        return build.fingerprint(self.root, build.inputs(component, list(self.files), self.root), **context)

    def test_documentation_skips_all_application_jobs(self):
        self.assertFalse(any(self.plan("README.md", "docs/design.md").values()))

    def test_frontend_only_validates_and_stages_update_without_binary_jobs(self):
        self.assertEqual(self.plan("frontend/src/main.tsx"), {
            "frontend": True, "frontend_tests": True, "python": False, "ping": False, "agent": False,
            "desktop": False, "update": True, "pipeline": False,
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

    def test_optimization_script_invalidates_both_agent_architectures(self):
        script = "agent/scripts/wg-optimize.sh"
        self.assertIn(script, build.inputs("agent", list(self.files), self.root))
        plan = self.plan(script)
        self.assertTrue(plan["agent"] and plan["python"])
        before = build.identities(self.root)
        (self.root / script).write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")
        after = build.identities(self.root)
        for component in ("agent-amd64", "agent-arm64"):
            self.assertNotEqual(before[component], after[component])
        self.assertEqual(before["dashboard"], after["dashboard"])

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

    def test_workflows_and_orchestration_only_require_pipeline_regressions(self):
        for name in (".github/workflows/mullvad-ping.yml", "packaging/build_inputs.py", "packaging/component_artifacts.py"):
            with self.subTest(name=name):
                plan = self.plan(name)
                self.assertTrue(plan.pop("pipeline"))
                self.assertFalse(any(plan.values()))

    def test_test_edits_require_regressions_without_compilation(self):
        for name in ("tests/test_build_inputs.py", "tests/test_component_artifacts.py", "tests/browser-smoke.mjs"):
            with self.subTest(name=name):
                plan = self.plan(name)
                self.assertTrue(plan["pipeline"])
                self.assertFalse(any(plan[key] for key in ("frontend", "agent", "ping", "desktop", "update")))

    def test_version_files_skip_independent_binary_jobs(self):
        for name in ("VERSION", "agent-version.txt", "desktop-version.txt"):
            plan = self.plan(name)
            self.assertFalse(any(plan[key] for key in ("frontend", "agent", "ping", "desktop", "python")))
            self.assertTrue(plan["update"])

    def test_full_dispatch_unknown_and_initial_build_are_conservative(self):
        self.assertTrue(all(self.plan("unknown-input.toml").values()))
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

    def test_desktop_explicit_toolchain_and_version_invalidate_legacy_key(self):
        html = self.root / "web-dist/index.html"
        html.parent.mkdir()
        html.write_text("compiled", encoding="utf-8")
        baseline = self.key("desktop", version="1.0.0", python="3.12.9", os="Linux",
                            arch="x86_64", pyinstaller="6.22.3", toolchain="dpkg 1.21.1")
        for field, value in (("version", "1.0.1"), ("python", "3.12.10"), ("os", "Windows"),
                             ("arch", "arm64"), ("pyinstaller", "6.22.4"),
                             ("toolchain", "dpkg 1.22.0")):
            context = dict(version="1.0.0", python="3.12.9", os="Linux", arch="x86_64",
                           pyinstaller="6.22.3", toolchain="dpkg 1.21.1")
            context[field] = value
            self.assertNotEqual(baseline, self.key("desktop", **context), field)

    def identities(self, version="1.0.0"):
        return build.identities(self.root, version)

    def changed_identities(self, name, content=None):
        before = self.identities()
        path = self.root / name
        if content is None:
            content = path.read_text(encoding="utf-8") + "\n# changed\n"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self.files[name] = content
        after = self.identities()
        return {component for component in build.COMPONENTS if before[component] != after[component]}

    def test_component_interface_is_complete_portable_and_deterministic(self):
        hashes = self.identities()
        self.assertEqual(tuple(hashes), build.COMPONENTS)
        self.assertEqual(hashes, self.identities())
        self.assertEqual(len(hashes), 12)
        for value in hashes.values():
            self.assertRegex(value, r"^[a-f0-9]{64}$")
        self.assertNotEqual(hashes["backend-linux"], hashes["backend-windows"])
        self.assertNotEqual(hashes["agent-amd64"], hashes["agent-arm64"])
        with mock.patch.dict(build.os.environ, {"ImageVersion": "irrelevant-runner-patch"}):
            self.assertEqual(hashes, self.identities())

    def test_dashboard_runner_and_native_framework_are_explicit_build_inputs(self):
        with mock.patch.object(build, "fingerprint", wraps=build.fingerprint) as fingerprint:
            self.identities()
        contexts = {call.kwargs["component"]: call.kwargs for call in fingerprint.call_args_list
                    if "component" in call.kwargs}
        self.assertEqual(contexts["dashboard"]["os"], "ubuntu-24.04")
        self.assertEqual(contexts["desktop-windows"]["framework"], "8.0.15")

    def test_dashboard_changes_only_dashboard_and_assemblies(self):
        self.assertEqual(self.changed_identities("frontend/src/main.tsx", "export default 2;"), {
            "dashboard", "installer-linux", "installer-windows", "update", "metadata",
        })

    def test_backend_source_changes_leave_independent_agent_ping_shell_and_dashboard(self):
        self.assertEqual(self.changed_identities("src/backend.py", "value = 2\n"), {
            "backend-linux", "backend-windows", "installer-linux", "installer-windows", "update", "metadata",
        })

    def test_release_version_only_changes_assemblies(self):
        first, second = self.identities("1.0.0"), self.identities("9.0.0")
        self.assertEqual({name for name in first if first[name] != second[name]}, {
            "installer-linux", "installer-windows", "update", "metadata",
        })
        self.assertFalse(self.changed_identities("VERSION", "9.0.0\n"))

    def test_workflow_identity_implementation_and_orchestration_are_not_compilation_inputs(self):
        for name in (".github/workflows/mullvad-ping.yml", "packaging/build_inputs.py"):
            with self.subTest(name=name):
                self.assertFalse(self.changed_identities(name))
        self.assertEqual(self.changed_identities("packaging/component_artifacts.py"), {"metadata"})

    def test_workflow_build_steps_invalidate_only_affected_outputs(self):
        workflow = ".github/workflows/mullvad-ping.yml"
        self.changed_identities(workflow, "jobs:\n  agent:\n    steps: []\n  ping:\n    steps: []\n")
        self.assertEqual(self.changed_identities(workflow, "jobs:\n  agent:\n    steps: []\n  ping:\n    steps: [changed]\n"), {
            "ping-linux", "ping-windows", "metadata",
        })

    def test_actual_build_scripts_only_invalidate_their_outputs_and_dependents(self):
        expected = {
            "packaging/build_mullvad_ping.py": {"ping-linux", "ping-windows", "metadata"},
            "packaging/build_agent.py": {"agent-amd64", "agent-arm64", "metadata"},
            "packaging/build_desktop.py": {"backend-linux", "backend-windows", "installer-linux", "installer-windows", "metadata"},
        }
        for name, components in expected.items():
            with self.subTest(name=name):
                self.assertEqual(self.changed_identities(name), components)

    def test_agent_source_and_shared_transitive_imports(self):
        self.assertEqual(self.changed_identities("agent/state.py", "value = 2\n"), {
            "agent-amd64", "agent-arm64", "metadata",
        })
        self.assertEqual(self.changed_identities("src/shared.py", "value = 2\n"), {
            "agent-amd64", "agent-arm64", "installer-linux", "installer-windows", "update", "metadata",
        })

    def test_agent_updater_helper_is_a_transitive_import_without_backend_interference(self):
        selected = build.local_imports(self.root, {"agent/exitflow_agent.py"})
        self.assertIn("agent/release_metadata.py", selected)
        self.assertEqual(self.changed_identities("agent/release_metadata.py", "value = 2\n"), {
            "agent-amd64", "agent-arm64", "metadata",
        })

    def test_windows_shell_sources_and_webview_pin_are_independent_of_backend(self):
        for name in ("packaging/windows/Program.cs", "packaging/windows/Exitflow.csproj"):
            self.assertEqual(self.changed_identities(name), {"desktop-windows", "installer-windows", "metadata"})

    def test_installer_configuration_is_separate_from_compilation(self):
        self.assertEqual(self.changed_identities("packaging/build_deb.sh"), {"installer-linux", "metadata"})
        self.assertEqual(self.changed_identities("packaging/exitflow.iss"), {"installer-windows", "metadata"})
        self.assertEqual(self.changed_identities("packaging/install-exitflow-agent.sh"), {"metadata"})

    def test_backend_identity_needs_no_compiled_dashboard_or_overlay_assets(self):
        before = self.identities()
        self.changed_identities("web-dist/index.html", "compiled dashboard")
        self.changed_identities("assets/flags/us.svg", "<svg>changed</svg>")
        after = self.identities()
        for component in ("backend-linux", "backend-windows"):
            self.assertEqual(before[component], after[component])

    def test_unrelated_constraint_does_not_invalidate_compilation(self):
        lock = self.files[build.BUILD_LOCK]
        self.assertEqual(self.changed_identities(build.BUILD_LOCK, lock.replace("unrelated-package==1.0", "unrelated-package==2.0")), {
            "installer-linux", "installer-windows", "update", "metadata",
        })

    def test_runtime_constraints_invalidate_agent_backend_but_not_ping(self):
        for package in ("aiohttp", "peewee", "idna", "typing_extensions"):
            with self.subTest(package=package):
                current = (self.root / build.BUILD_LOCK).read_text(encoding="utf-8")
                line = next(line for line in current.splitlines() if line.startswith(package + "=="))
                self.assertEqual(self.changed_identities(build.BUILD_LOCK, current.replace(line, line.replace("==", "==9"))), {
                    "agent-amd64", "agent-arm64", "backend-linux", "backend-windows",
                    "installer-linux", "installer-windows", "update", "metadata",
                })

    def test_linux_qt_closure_does_not_invalidate_windows_backend_agent_or_ping(self):
        for package in ("PySide6", "PySide6_WebEngine", "shiboken6"):
            with self.subTest(package=package):
                current = (self.root / build.BUILD_LOCK).read_text(encoding="utf-8")
                line = next(line for line in current.splitlines() if line.startswith(package + "=="))
                self.assertEqual(self.changed_identities(build.BUILD_LOCK, current.replace(line, line.replace("==", "==9"))), {
                    "backend-linux", "installer-linux", "installer-windows", "update", "metadata",
                })

    def test_windows_build_constraints_only_invalidate_windows_python_outputs(self):
        current = self.files[build.BUILD_LOCK]
        self.assertEqual(self.changed_identities(build.BUILD_LOCK, current.replace("pefile==2024.8.26", "pefile==2025.8.26")), {
            "backend-windows", "ping-windows", "installer-linux", "installer-windows", "update", "metadata",
        })

    def test_shared_build_constraints_invalidate_all_python_compilation_outputs(self):
        current = self.files[build.BUILD_LOCK]
        self.assertEqual(self.changed_identities(build.BUILD_LOCK, current.replace("altgraph==0.17.5", "altgraph==0.17.6")), {
            "backend-linux", "backend-windows", "agent-amd64", "agent-arm64", "ping-linux", "ping-windows",
            "installer-linux", "installer-windows", "update", "metadata",
        })

    def test_requirements_follow_nested_relative_includes_and_constraints(self):
        declarations = {
            "requirements-agent.txt": "-r packaging/deps/runtime.txt\n",
            "packaging/deps/runtime.txt": "-r ../../requirements-common.txt\n-c ../extra.lock\n",
            "requirements-common.txt": "aiohttp==3.14.5\n",
            "packaging/extra.lock": "idna==3.21\nunrelated==1\n",
        }
        for name, data in declarations.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data, encoding="utf-8")
            self.files[name] = data
        self.assertEqual(self.changed_identities("packaging/extra.lock", "idna==3.22\nunrelated==1\n"), {
            "agent-amd64", "agent-arm64", "backend-linux", "backend-windows", "installer-linux", "installer-windows", "metadata",
        })
        self.assertFalse(self.changed_identities("packaging/extra.lock", "idna==3.22\nunrelated==2\n"))

    def test_requirement_target_markers_exclude_windows_qt_declarations(self):
        current = self.files["requirements-desktop.txt"]
        self.assertEqual(self.changed_identities("requirements-desktop.txt", current.replace("PySide6==6.12.1", "PySide6==6.13.0")), {
            "backend-linux", "installer-linux", "installer-windows", "update", "metadata",
        })

    def test_declared_toolchains_and_build_contracts_change_relevant_identities(self):
        before = self.identities()
        for name, value, changed in (
            ("NODE_VERSION", "22.14.0", {"dashboard", "installer-linux", "installer-windows", "update", "metadata"}),
            ("DOTNET_VERSION", "8.0.409", {"desktop-windows", "installer-windows", "metadata"}),
            ("INNO_VERSION", "6.4.4", {"installer-windows", "metadata"}),
            ("PYTHON_VERSION", "3.12.10", set(build.COMPONENTS) - {"dashboard", "desktop-windows"}),
            ("PYINSTALLER_VERSION", "6.22.4", set(build.COMPONENTS) - {"dashboard", "desktop-windows", "update"}),
        ):
            with self.subTest(name=name), mock.patch.object(build, name, value):
                after = self.identities()
                self.assertEqual({key for key in before if before[key] != after[key]}, changed)
        with mock.patch.dict(build.BUILD_CONTRACTS, {"ping": "new-contract"}):
            after = self.identities()
            self.assertEqual({key for key in before if before[key] != after[key]}, {"ping-linux", "ping-windows", "metadata"})

    def test_identities_cli_emits_json(self):
        output = io.StringIO()
        with mock.patch.object(build, "ROOT", self.root), mock.patch("sys.argv", ["build_inputs.py", "identities", "--version", "2.0.0"]), redirect_stdout(output):
            build.main()
        self.assertEqual(json.loads(output.getvalue()), self.identities("2.0.0"))


if __name__ == "__main__":
    unittest.main()
