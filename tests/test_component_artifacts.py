"""Component receipt, provenance, reuse and release assembly regressions."""

from contextlib import ExitStack, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[1]
RELEASE_COMPONENTS = {
    "dashboard", "backend-linux", "backend-windows", "agent-amd64", "agent-arm64",
    "ping-linux", "ping-windows", "desktop-windows", "installer-linux", "installer-windows", "update",
}
SPEC = importlib.util.spec_from_file_location(
    "component_artifacts", ROOT / "packaging" / "component_artifacts.py",
)
artifacts = importlib.util.module_from_spec(SPEC)
with mock.patch.object(sys, "path", [str(ROOT / "packaging"), *sys.path]):
    SPEC.loader.exec_module(artifacts)


class ComponentArtifactsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        previous = Path.cwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(directory.name)
        self.root = Path(directory.name)
        self.environment = mock.patch.dict(os.environ, {
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/component-tests",
            "GITHUB_STEP_SUMMARY": str(self.root / "summary.md"),
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.keys = {name: hashlib.sha256(name.encode()).hexdigest()
                     for name in (*artifacts.BUILD_COMPONENTS, "metadata")}

    def receipt(self, component="agent-amd64", data=b"validated payload"):
        return {
            "schema": artifacts.SCHEMA, "component": component, "identity": self.keys[component],
            "target": artifacts.target(component), "version": "2.0.21",
            "validated": True, "status": "success", "commit": "a" * 40, "run_id": "123",
            "payload": {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
        }

    def write_component(self, component, data=b"validated payload", receipt=None):
        folder = Path("components") / component
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "payload.tar.gz").write_bytes(data)
        receipt = self.receipt(component, data) if receipt is None else receipt
        artifacts.write_json(folder / "receipt.json", receipt)
        return receipt

    def write_plan(self, components):
        artifacts.write_json(".ci/plan.json", {
            "schema": artifacts.SCHEMA, "commit": "a" * 40, "version": "2.0.22",
            "identities": self.keys,
            "components": {name: {"identity": self.keys[name], "build": True,
                                   "version": "2.0.21"} for name in components},
        })

    def test_valid_receipt_requires_exact_contract(self):
        receipt = self.receipt()
        self.assertTrue(artifacts.valid_receipt(receipt, "agent-amd64", self.keys["agent-amd64"]))
        for field, values in {
            "schema": [0, 1, None],
            "identity": ["different", self.keys["agent-amd64"] + "0", None],
            "component": ["agent-arm64", "backend-linux", None],
            "target": [artifacts.target("agent-arm64"), artifacts.target("backend-windows"), None],
            "version": ["v2.0.21", "2.0", "2.0.21-dev", "2.0.21\n", ""],
            "validated": [False, 1, "true", None],
            "status": ["failure", "cancelled", None],
            "commit": ["unknown", None],
            "run_id": ["", "0", None],
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    invalid = {**receipt, field: value}
                    self.assertFalse(artifacts.valid_receipt(invalid, "agent-amd64", self.keys["agent-amd64"]))
        for field in ("schema", "identity", "component", "target", "version", "validated", "status", "commit", "run_id"):
            with self.subTest(missing=field):
                invalid = receipt.copy()
                del invalid[field]
                self.assertFalse(artifacts.valid_receipt(invalid, "agent-amd64", self.keys["agent-amd64"]))

    def test_target_contracts_distinguish_os_architecture_and_runtime(self):
        expected = {
            "agent-amd64": "linux-amd64-glibc2.35-python3.12",
            "agent-arm64": "linux-arm64-glibc2.39-python3.12",
            "backend-windows": "windows-amd64-python3.12",
            "dashboard": "portable-runtime-v2",
            "update": "portable-runtime-v2",
        }
        for component, target in expected.items():
            with self.subTest(component=component):
                self.assertEqual(artifacts.target(component), target)

    def test_verify_payload_rejects_wrong_hash_size_and_empty_payload(self):
        data = b"validated payload"
        receipt = self.receipt(data=data)
        artifacts.verify_payload(receipt, data)
        for field, value in (("sha256", "0" * 64), ("size", len(data) + 1),
                             ("size", len(data) - 1), ("size", 0), ("size", -1)):
            with self.subTest(field=field, value=value):
                invalid = copy.deepcopy(receipt)
                invalid["payload"][field] = value
                with self.assertRaisesRegex(ValueError, "Corrupt component: agent-amd64"):
                    artifacts.verify_payload(invalid, data)
        with self.assertRaises(ValueError):
            artifacts.verify_payload(self.receipt(data=b""), b"")

    def trusted_run(self):
        return {"conclusion": "success", "event": "push", "path": artifacts.WORKFLOW,
                "head_repository": {"full_name": artifacts.REPOSITORY}, "head_sha": "b" * 40}

    def test_trusted_run_accepts_only_successful_first_party_ancestors(self):
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event), mock.patch.object(artifacts.subprocess, "call", return_value=0) as call:
                run = {**self.trusted_run(), "event": event, "path": artifacts.WORKFLOW + "@refs/heads/main"}
                self.assertTrue(artifacts.trusted_run(run))
                call.assert_called_once_with(
                    ["git", "merge-base", "--is-ancestor", "b" * 40, "origin/main"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )

    def test_trusted_run_rejects_pr_fork_workflow_failure_and_invalid_sha(self):
        invalid_fields = (
            ("event", "pull_request"), ("event", "pull_request_target"),
            ("head_repository", {"full_name": "attacker/exitflow"}),
            ("path", ".github/workflows/other.yml"), ("conclusion", "failure"),
            ("conclusion", "cancelled"), ("conclusion", None),
            ("head_sha", "bad"), ("head_sha", "b" * 40 + "\n"),
        )
        for field, value in invalid_fields:
            with self.subTest(field=field, value=value), mock.patch.object(artifacts.subprocess, "call") as call:
                self.assertFalse(artifacts.trusted_run({**self.trusted_run(), field: value}))
                call.assert_not_called()

    def test_trusted_run_rejects_nonancestor(self):
        with mock.patch.object(artifacts.subprocess, "call", return_value=1):
            self.assertFalse(artifacts.trusted_run(self.trusted_run()))

    def classification(self, **enabled):
        result = dict.fromkeys(("frontend", "frontend_tests", "python", "ping", "agent",
                                "desktop", "update", "pipeline"), False)
        result.update(enabled)
        return result

    def test_selected_components_match_targeted_change_scopes(self):
        cases = (
            ({"frontend": True}, {"dashboard", "update"}),
            ({"frontend_tests": True}, {"dashboard"}),
            ({"update": True}, {"dashboard", "update"}),
            ({"agent": True}, {"agent-amd64", "agent-arm64"}),
            ({"ping": True}, {"ping-linux", "ping-windows"}),
            ({}, set()),
        )
        for enabled, expected in cases:
            with self.subTest(enabled=enabled):
                self.assertEqual(artifacts.selected_components(self.classification(**enabled), False), expected)
        self.assertEqual(artifacts.selected_components(self.classification(), True), set(artifacts.BUILD_COMPONENTS))

    def test_docs_only_change_selects_no_components(self):
        classification = artifacts.classify(["docs/install.md", "README.md"], [])
        self.assertEqual(artifacts.selected_components(classification, False), set())

    def test_inventory_contains_current_plan_and_component_versions(self):
        self.assertEqual(set(artifacts.BUILD_COMPONENTS), RELEASE_COMPONENTS)
        self.write_plan(artifacts.BUILD_COMPONENTS)
        receipts = {name: self.write_component(name) for name in artifacts.BUILD_COMPONENTS}
        result = artifacts.inventory()
        self.assertEqual(result["components"], receipts)
        self.assertEqual(result["version"], "2.0.22")
        self.assertEqual(result["commit"], "a" * 40)
        self.assertEqual(result["run_id"], "123")
        self.assertEqual(result["metadata_identity"], self.keys["metadata"])
        self.assertEqual(artifacts.read_json("inventory/exitflow-components.json"), result)

    def test_inventory_refuses_missing_invalid_or_corrupt_required_component(self):
        component = "agent-amd64"
        self.write_plan([component])
        with self.assertRaises(FileNotFoundError):
            artifacts.inventory()
        receipt = self.receipt()
        receipt["validated"] = False
        self.write_component(component, receipt=receipt)
        with self.assertRaisesRegex(ValueError, "Required component failed validation"):
            artifacts.inventory()
        self.write_component(component)
        (Path("components") / component / "payload.tar.gz").write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "Corrupt component"):
            artifacts.inventory()
        self.assertFalse(Path("inventory/exitflow-components.json").exists())

    def test_assemble_requires_every_current_release_component(self):
        for missing in artifacts.BUILD_COMPONENTS:
            with self.subTest(missing=missing):
                selected = [name for name in artifacts.BUILD_COMPONENTS if name != missing]
                self.write_plan(selected)
                for name in selected:
                    self.write_component(name)
                with self.assertRaisesRegex(ValueError, "Production release requires every component"):
                    artifacts.assemble()
                self.assertFalse(Path("release-files").exists())

    def tar_payload(self, name, content=b"dashboard", link=None):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as bundle:
            member = tarfile.TarInfo(name)
            if link is None:
                member.size = len(content)
                bundle.addfile(member, io.BytesIO(content))
            else:
                member.type = tarfile.SYMTYPE
                member.linkname = link
                bundle.addfile(member)
        return stream.getvalue()

    def test_unpack_extracts_valid_data_using_data_filter(self):
        self.write_plan(["dashboard"])
        self.write_component("dashboard", self.tar_payload("nested/index.html"))
        with mock.patch.object(tarfile.TarFile, "extractall", autospec=True,
                               side_effect=tarfile.TarFile.extractall) as extract:
            artifacts.unpack("dashboard", "output")
        self.assertEqual(Path("output/nested/index.html").read_bytes(), b"dashboard")
        self.assertEqual(extract.call_args.kwargs["filter"], "data")

    def test_unpack_rejects_traversal_and_external_symlinks(self):
        self.write_plan(["dashboard"])
        for name, link in (("../escaped", None), ("link", "../escaped")):
            with self.subTest(name=name, link=link):
                self.write_component("dashboard", self.tar_payload(name, link=link))
                with self.assertRaises(tarfile.FilterError):
                    artifacts.unpack("dashboard", "output")
                self.assertFalse(Path("escaped").exists())
                self.assertFalse(Path("output/link").is_symlink())

    def test_unpack_checks_identity_and_hash_before_extraction(self):
        self.write_plan(["dashboard"])
        data = self.tar_payload("index.html")
        for field in ("identity", "sha256"):
            with self.subTest(field=field):
                receipt = self.receipt("dashboard", data)
                if field == "identity":
                    receipt[field] = "wrong"
                else:
                    receipt["payload"][field] = "0" * 64
                self.write_component("dashboard", data, receipt)
                with mock.patch.object(artifacts.tarfile, "open") as opening:
                    with self.assertRaises(ValueError):
                        artifacts.unpack("dashboard", "output")
                    opening.assert_not_called()

    def run_agent_plan(self, candidates, fetch, **options):
        classification = options.pop("classification", {"agent": True})
        dashboard_changed = options.pop("dashboard_changed", False)
        args = SimpleNamespace(version="2.0.22", release=False, full=False, cold=False, base="c" * 40)
        for key, value in options.items():
            setattr(args, key, value)
        with ExitStack() as stack:
            existing = {name: self.receipt(name) for name in artifacts.BUILD_COMPONENTS if not name.startswith("agent-")}
            existing["dashboard"]["validation"] = "validated-dashboard-inputs"
            if dashboard_changed:
                existing["dashboard"]["identity"] = "previous-dashboard"
            stack.enter_context(mock.patch.object(artifacts, "dashboard_validation", return_value="validated-dashboard-inputs"))
            if os.environ["GITHUB_EVENT_NAME"] != "pull_request" and not args.cold and not args.full:
                candidates = [({"components": existing}, {"kind": "run", "unaffected": True, "artifacts": {"component-reused": {"id": 22}}}), *candidates]
            stack.enter_context(mock.patch.object(artifacts.urllib.request, "urlopen"))
            artifacts.urllib.request.urlopen.return_value.__enter__.return_value.read.return_value = b"MZ bootstrap"
            stack.enter_context(mock.patch.object(artifacts, "classify", return_value=self.classification(
                **classification)))
            stack.enter_context(mock.patch.object(artifacts, "tracked_files", return_value=[]))
            stack.enter_context(mock.patch.object(artifacts, "identities", return_value=self.keys.copy()))
            stack.enter_context(mock.patch.object(artifacts.subprocess, "check_output", return_value="agent/exitflow_agent.py\n"))
            candidates_mock = stack.enter_context(mock.patch.object(artifacts, "candidate_inventories", return_value=iter(candidates)))
            # The bootstrapper contributes its content hash to the Windows installer key.
            existing["installer-windows"]["identity"] = artifacts.sha(
                (self.keys["installer-windows"] + artifacts.sha(b"MZ bootstrap")).encode())
            fetch_mock = mock.Mock(side_effect=fetch)
            stack.enter_context(mock.patch.object(artifacts, "fetch_payload",
                                                  side_effect=lambda c, r, s: b"validated payload"
                                                  if s.get("unaffected") else fetch_mock(c, r, s)))
            emitted = stack.enter_context(mock.patch.object(artifacts, "emit"))
            stack.enter_context(redirect_stdout(io.StringIO()))
            artifacts.plan(args)
        return artifacts.read_json(".ci/plan.json"), emitted.call_args.args[0], candidates_mock, fetch_mock

    def test_tag_prefers_successful_main_run_of_the_same_commit(self):
        commit = "a" * 40
        finished = {"id": 42, "head_branch": "main", "event": "push", "head_sha": commit,
                    "status": "completed", "conclusion": "success"}
        with mock.patch.object(artifacts, "api", return_value={"workflow_runs": [finished]}) as lookup, \
                mock.patch.object(artifacts, "trusted_run", return_value=True):
            self.assertEqual(artifacts.find_main_build(commit), finished)
        lookup.assert_called_once()
        self.assertIn(f"branch=main&event=push&head_sha={commit}&status=success", lookup.call_args.args[0])

    def test_tag_does_not_poll_when_no_main_build_has_finished(self):
        with mock.patch.object(artifacts, "api", return_value={"workflow_runs": []}) as lookup:
            self.assertIsNone(artifacts.find_main_build("a" * 40))
        lookup.assert_called_once()

    def test_plan_corrupt_cache_rebuilds_only_affected_component(self):
        receipts = {name: self.receipt(name) for name in ("agent-amd64", "agent-arm64")}

        def fetch(component, receipt, source):
            if component == "agent-amd64":
                raise ValueError("Corrupt component")
            return b"validated payload"

        plan, outputs, _, _ = self.run_agent_plan([({"components": receipts}, {"kind": "run"})], fetch)
        self.assertEqual(set(plan["components"]), RELEASE_COMPONENTS)
        self.assertTrue(plan["components"]["agent-amd64"]["build"])
        self.assertEqual(plan["components"]["agent-amd64"]["version"], "2.0.22")
        self.assertFalse(plan["components"]["agent-arm64"]["build"])
        self.assertEqual(plan["components"]["agent-arm64"]["version"], "2.0.21")
        self.assertTrue(outputs["agent_amd64"])
        self.assertFalse(outputs["agent_arm64"])
        self.assertFalse(outputs["ping"])
        self.assertEqual(json.loads(outputs["agent_matrix"])["include"], [
            {"component": "agent-amd64", "runner": "ubuntu-22.04", "arch": "amd64"},
        ])
        self.assertEqual(Path("components/agent-arm64/payload.tar.gz").read_bytes(), b"validated payload")
        self.assertFalse(Path("components/agent-amd64").exists())

    def test_dashboard_only_push_recovers_unbuilt_agent_changes(self):
        receipts = {name: self.receipt(name) for name in ("agent-amd64", "agent-arm64")}
        receipts["agent-amd64"]["identity"] = "before-cancelled-agent-change"
        plan, outputs, _, _ = self.run_agent_plan(
            [({"components": receipts}, {"kind": "run"})], lambda *args: b"validated payload",
            classification={"frontend": True, "frontend_tests": True}, base="",
        )
        self.assertEqual(set(plan["components"]), RELEASE_COMPONENTS)
        self.assertEqual({component for component, entry in plan["components"].items() if entry["build"]},
                         {"agent-amd64"})
        self.assertTrue(outputs["agent"])

    def test_quick_plan_builds_only_missing_core_components_without_downloading_unchanged_payloads(self):
        source = {"kind": "run", "artifacts": {"component-agent-arm64": {"id": 23}}}
        receipts = {name: self.receipt(name) for name in ("agent-amd64", "agent-arm64")}
        plan, outputs, _, fetch = self.run_agent_plan(
            [({"components": receipts}, source)], lambda *args: b"validated payload",
            quick=True, classification={"frontend": True}, base="",
        )
        self.assertEqual(set(plan["components"]), {"agent-amd64"})
        self.assertTrue(outputs["agent_amd64"])
        self.assertFalse(outputs["agent_arm64"])
        self.assertFalse(outputs["installer_linux"] or outputs["installer_windows"] or outputs["update"])
        fetch.assert_not_called()

    def test_quick_dashboard_edit_skips_unrelated_builds_and_backend_tests(self):
        receipts = {name: self.receipt(name) for name in ("agent-amd64", "agent-arm64")}
        source = {"kind": "run", "artifacts": {"component-reused": {"id": 24}}}
        plan, outputs, _, fetch = self.run_agent_plan(
            [({"components": receipts}, source)], lambda *args: b"validated payload",
            quick=True, dashboard_changed=True, classification={"frontend": True}, base="",
        )
        self.assertEqual(set(plan["components"]), {"dashboard"})
        self.assertTrue(outputs["dashboard_build"] and outputs["frontend_tests"])
        self.assertFalse(outputs["agent"] or outputs["ping"] or outputs["desktop"] or outputs["python"])
        fetch.assert_not_called()

    def test_plan_incompatible_receipt_never_fetches_payload(self):
        receipts = {name: self.receipt(name) for name in ("agent-amd64", "agent-arm64")}
        receipts["agent-amd64"]["identity"] = "obsolete"
        plan, _, _, fetch = self.run_agent_plan([({"components": receipts}, {"kind": "run"})], lambda *args: b"validated payload")
        self.assertTrue(plan["components"]["agent-amd64"]["build"])
        self.assertFalse(plan["components"]["agent-arm64"]["build"])
        self.assertEqual([call.args[0] for call in fetch.call_args_list], ["agent-arm64"])

    def test_plan_can_try_older_inventory_after_corrupt_payload(self):
        receipts = {name: self.receipt(name) for name in ("agent-amd64", "agent-arm64")}

        def fetch(component, receipt, source):
            if source["run_id"] == "new":
                raise ValueError("Unavailable archive")
            return b"validated payload"

        candidates = [({"components": receipts}, {"kind": "run", "run_id": run}) for run in ("new", "old")]
        plan, outputs, _, fetch_mock = self.run_agent_plan(candidates, fetch)
        self.assertTrue(all(not entry["build"] for entry in plan["components"].values()))
        self.assertFalse(outputs["agent"])
        self.assertEqual(fetch_mock.call_count, 4)

    def test_plan_pull_request_and_cold_build_do_not_consume_cached_artifacts(self):
        for event, cold in (("pull_request", False), ("push", True)):
            with self.subTest(event=event, cold=cold), mock.patch.dict(os.environ, {"GITHUB_EVENT_NAME": event}):
                plan, _, candidates, fetch = self.run_agent_plan([], lambda *args: b"", cold=cold)
                candidates.assert_not_called()
                fetch.assert_not_called()
                self.assertTrue(all(entry["build"] for entry in plan["components"].values()))

    def test_fetch_payload_verifies_downloaded_release_bytes(self):
        receipt = self.receipt()
        source = {"kind": "release", "assets": {"exitflow-component-agent-amd64.tar.gz": {
            "digest": "sha256:" + receipt["payload"]["sha256"], "url": "asset-url",
        }}}
        with mock.patch.object(artifacts.subprocess, "check_output", return_value=b"corrupt"):
            with self.assertRaisesRegex(ValueError, "Corrupt component"):
                artifacts.fetch_payload("agent-amd64", receipt, source)

    def test_release_for_tag_finds_draft_releases(self):
        draft = {"id": 123, "tag_name": "v2.0.21", "draft": True, "assets": []}
        with mock.patch.object(artifacts, "api", return_value=[draft]) as api:
            self.assertEqual(artifacts.release_for_tag("v2.0.21"), draft)
        api.assert_called_once_with("repos/LordDeveloper/exitflow/releases?per_page=100")

    def test_release_for_tag_rejects_missing_release(self):
        with mock.patch.object(artifacts, "api", return_value=[]):
            with self.assertRaisesRegex(ValueError, "Release v2.0.21 was not found"):
                artifacts.release_for_tag("v2.0.21")

    def test_reused_archive_is_downloaded_once_for_multiple_verified_components(self):
        components = ("agent-amd64", "agent-arm64")
        receipts = {name: self.receipt(name) for name in components}
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for name in components:
                archive.writestr(f"{name}/receipt.json", json.dumps(receipts[name]))
                archive.writestr(f"{name}/payload.tar.gz", b"validated payload")
        source = {"kind": "run", "artifacts": {"component-reused": {"id": 456}}}
        with mock.patch.object(artifacts, "api", return_value=stream.getvalue()) as download:
            for name in components:
                self.assertEqual(artifacts.fetch_payload(name, receipts[name], source), b"validated payload")
        download.assert_called_once()

    def test_fetch_payload_rejects_receipt_substitution_in_run_archive(self):
        receipt = self.receipt()
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("agent-amd64/receipt.json", json.dumps({**receipt, "identity": "other"}))
            archive.writestr("agent-amd64/payload.tar.gz", b"validated payload")
        with mock.patch.object(artifacts, "api", return_value=stream.getvalue()):
            with self.assertRaisesRegex(ValueError, "receipt differs"):
                artifacts.fetch_payload("agent-amd64", receipt, {
                    "kind": "run", "artifacts": {"component-agent-amd64": {"id": 456}},
                })

    def test_tag_verification_checks_annotated_tag_commit(self):
        ref = "refs/tags/v2.0.22"
        with mock.patch.object(artifacts.subprocess, "check_output", return_value=(
                f"{'b' * 40}\t{ref}\n{'a' * 40}\t{ref}^{{}}\n")):
            artifacts.verify_release_tag("v2.0.22", "a" * 40)
            with self.assertRaisesRegex(ValueError, "no longer resolves"):
                artifacts.verify_release_tag("v2.0.22", "b" * 40)

    def test_publish_only_verified_assets_and_leave_latest_ordering_to_github(self):
        self.write_plan([])
        Path("release-files").mkdir()
        payload = Path("release-files/SHA256SUMS")
        payload.write_bytes(b"checksums")
        draft = {"id": 47, "assets": [{"name": payload.name, "size": len(b"checksums"),
                                       "digest": "sha256:" + artifacts.sha(b"checksums")}]}
        with mock.patch.object(artifacts, "verify_release_tag"), \
                mock.patch.object(artifacts.subprocess, "run",
                                  return_value=SimpleNamespace(returncode=0, stdout='{"isDraft":true}')), \
                mock.patch.object(artifacts, "release_for_tag", return_value=draft), \
                mock.patch.object(artifacts.subprocess, "check_call") as gh:
            artifacts.publish()
            self.assertEqual(gh.call_args.args[0][-4:], ["-F", "draft=false", "-f", "make_latest=legacy"])
            draft["assets"][0]["digest"] = "sha256:wrong"
            gh.reset_mock()
            with self.assertRaisesRegex(ValueError, "asset verification failed"):
                artifacts.publish()
            gh.assert_called_once()  # Upload only. The release stays a draft.

    def test_publish_refuses_to_overwrite_an_existing_release(self):
        self.write_plan([])
        with mock.patch.object(artifacts, "verify_release_tag"), \
                mock.patch.object(artifacts.subprocess, "run",
                                  return_value=SimpleNamespace(returncode=0, stdout='{"isDraft":false}')), \
                mock.patch.object(artifacts.subprocess, "check_call") as gh:
            with self.assertRaisesRegex(ValueError, "already published"):
                artifacts.publish()
            gh.assert_not_called()

    def test_workflow_inventory_and_release_gates_exclude_failed_required_jobs(self):
        source = (ROOT / ".github/workflows/mullvad-ping.yml").read_text(encoding="utf-8")
        for job in ("inventory", "release"):
            with self.subTest(job=job):
                block = re.search(rf"^  {job}:\n(?P<body>.*?)(?=^  [\w-]+:|\Z)", source, re.M | re.S)
                self.assertIsNotNone(block)
                body = block.group("body")
                needs = re.search(r"^    needs: \[([^\]]+)\]", body, re.M)
                self.assertIsNotNone(needs)
                required = {"changes", "pipeline-tests", "frontend", "python-tests", "ping",
                            "agent", "desktop", "dashboard-update"}
                if job == "release":
                    required.add("inventory")
                self.assertTrue(required <= {name.strip() for name in needs.group(1).split(",")})
                condition = re.search(r"^    if: (.+)$", body, re.M).group(1)
                self.assertIn("!contains(needs.*.result, 'failure')", condition)
                self.assertIn("!contains(needs.*.result, 'cancelled')", condition)
                if job == "release":
                    self.assertIn("needs.inventory.result == 'success'", condition)


if __name__ == "__main__":
    unittest.main()
