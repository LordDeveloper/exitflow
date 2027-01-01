"""WireGuard parent optimization regressions, including real Bash with fake iptables."""

import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from agent import wg_optimization

if sys.platform == "linux":
    from agent import exitflow_agent as agent


class OptimizationSettingsTests(unittest.TestCase):
    def test_new_and_existing_defaults(self):
        self.assertEqual(wg_optimization.settings({}), {"mss_enabled": False, "mss_value": 1240, "block_quic": False})
        self.assertEqual(wg_optimization.settings({}, creating=True),
                         {"mss_enabled": True, "mss_value": 1240, "block_quic": False})

    def test_strict_validation_even_when_disabled(self):
        for field in ("mss_enabled", "block_quic"):
            for value in (None, 0, 1, "true", [], {}):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    wg_optimization.settings({field: value})
        for value in (True, False, "1240", 1240.0, 535, 65496, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                wg_optimization.settings({"mss_enabled": False, "mss_value": value})
        for value in (536, 1240, 65495):
            self.assertEqual(wg_optimization.settings({"mss_value": value})["mss_value"], value)

    def test_non_parent_payloads_are_rejected(self):
        for kind, protocol in (("peer", "wireguard"), ("legacy", "wireguard"), ("interface", "sstp")):
            supported = wg_optimization.supported({"kind": kind, "protocol": protocol})
            self.assertFalse(supported)
            for field, value in wg_optimization.DEFAULTS.items():
                with self.assertRaises(ValueError):
                    wg_optimization.settings({field: value}, allowed=supported)

    def test_script_affects_component_inputs_and_identity(self):
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("optimization_build_inputs", root / "packaging/build_inputs.py")
        build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(build)
        files = ["agent/scripts/wg-optimize.sh", "agent/wg_optimization.py", "packaging/build_agent.py"]
        self.assertIn(files[0], build.inputs("agent", files))
        with tempfile.TemporaryDirectory() as temp:
            sandbox = Path(temp)
            (sandbox / "agent/scripts").mkdir(parents=True)
            script = sandbox / files[0]
            script.write_text("first")
            with patch.object(build, "tracked_files", return_value=[files[0]]), \
                    patch.object(build, "workflow_inputs", return_value=dict.fromkeys(build.BUILD_JOBS, "")):
                first = build.identities(sandbox)
                script.write_text("second")
                second = build.identities(sandbox)
            for component in ("agent-amd64", "agent-arm64"):
                self.assertNotEqual(first[component], second[component])
            self.assertEqual(first["backend-linux"], second["backend-linux"])


@unittest.skipUnless(sys.platform == "linux", "Linux agent lifecycle")
class OptimizationLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(wg_optimization, 'interface_up', return_value=None))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(agent, "ROOT", self.root))
        self.node = {"id": "ef12345678", "kind": "interface", "protocol": "wireguard", "label": "Node",
                     "endpoint": "203.0.113.8", "port": 51820, "keepalive": 25,
                     "address": "203.0.113.8", "private_key": "unchanged", "arbitrary": {"preserve": True}}
        agent.node_dir(self.node).mkdir(parents=True)
        agent.save_node(self.node)
        self.original_public = agent.public
        self.enterContext(patch.object(agent, "public", side_effect=lambda node: dict(node)))

    def test_public_old_parent_defaults_and_capability(self):
        public = self.original_public(self.node, {})
        self.assertTrue(public["wg_optimization"])
        self.assertEqual({key: public[key] for key in wg_optimization.FIELDS}, wg_optimization.DEFAULTS)
        self.assertNotIn("private_key", public)
        self.assertEqual(agent.read_node(self.node["id"]), self.node)
        with patch.object(agent, "nodes", return_value=[]), patch.object(agent, "inventory", return_value=[]), \
                patch.object(agent, "accel_binary", return_value=None):
            self.assertIn("wg_optimization", agent.list_interfaces()["create_options"])

    def test_new_parent_creation_persists_enabled_defaults(self):
        (self.root / "installed").touch()
        with patch.object(agent, "inventory", return_value=[{"address": "203.0.113.8", "interface": "eth0"}]), \
                patch.object(agent, "nodes", return_value=[]), patch.object(agent, "select_port", return_value=51820), \
                patch.object(agent, "select_interface_pool", return_value=ipaddress.IPv4Network("10.245.0.0/24")), \
                patch.object(agent, "check_server_interface_conflict"), patch.object(agent, "configure_wireguard_parent"), \
                patch.object(agent, "activate_node"):
            created = agent.create_server_interface({"protocol": "wireguard", "label": "New"})
        persisted = agent.read_node(created["id"])
        self.assertEqual({key: persisted[key] for key in wg_optimization.FIELDS},
                         {"mss_enabled": True, "mss_value": 1240, "block_quic": False})

    def test_xbox_profile_persists_without_reapplying_matching_rules(self):
        node = {**self.node, "mss_enabled": True, "mss_value": 1240, "block_quic": False}
        agent.save_node(node)
        with patch.object(agent, "optimize_wireguard") as optimize, patch.object(agent, "service"):
            agent.update_node(node, {"optimization_profile": "xbox"})
            optimize.assert_not_called()
        stored = agent.read_node(node["id"])
        self.assertEqual(stored["optimization_profile"], "xbox")
        with self.assertRaises(agent.AgentError):
            agent.update_node(stored, {"optimization_profile": "lowMtu"})

    def test_live_edit_preserves_config_keys_children_and_arbitrary_json(self):
        path = agent.node_dir(self.node) / (self.node["id"] + ".conf")
        path.write_text("private configuration")
        with patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 0)) as service, \
                patch.object(agent, "optimize_wireguard") as apply, \
                patch.object(agent, "configure_wireguard_parent") as configure, patch.object(agent, "child_nodes") as children:
            result = agent.update_node(self.node, {"mss_enabled": True, "mss_value": 1360, "block_quic": True})
        service.assert_called_once_with(self.node, "is-active", check=False)
        apply.assert_called_once_with(result, True)
        configure.assert_not_called()
        children.assert_not_called()
        self.assertEqual(path.read_text(), "private configuration")
        self.assertEqual(agent.read_node(self.node["id"]), result)
        self.assertEqual(result["private_key"], "unchanged")
        self.assertEqual(result["arbitrary"], {"preserve": True})

    def test_persistence_failure_restores_firewall_and_old_metadata(self):
        save = agent.save_node
        attempted = []

        def fail_once(node):
            attempted.append(dict(node))
            if len(attempted) == 1:
                raise agent.AgentError("storage failed")
            save(node)

        with patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 0)), \
                patch.object(agent, "save_node", side_effect=fail_once), patch.object(agent, "optimize_wireguard") as apply:
            with self.assertRaisesRegex(agent.AgentError, "storage failed"):
                agent.update_node(self.node, {"mss_enabled": True})
        self.assertEqual(apply.call_args_list[-1].args, (self.node, True))
        self.assertEqual(agent.read_node(self.node["id"]), self.node)

    def test_firewall_failure_never_persists_new_settings(self):
        with patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 0)), \
                patch.object(agent, "optimize_wireguard", side_effect=[agent.AgentError("firewall failed"), None]), \
                patch.object(agent, "save_node") as save:
            with self.assertRaisesRegex(agent.AgentError, "firewall failed"):
                agent.update_node(self.node, {"block_quic": True})
        save.assert_called_once_with(self.node)

    def test_mixed_edit_failure_restores_peer_inheritance_and_parent_endpoint(self):
        peer = {"id": "ef00000002", "kind": "peer", "protocol": "wireguard", "parent_id": self.node["id"],
                "endpoint": self.node["endpoint"], "endpoint_port": self.node["port"], "keepalive": 25}
        agent.save_node(peer)
        with patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 0)), \
                patch.object(agent, "optimize_wireguard", side_effect=[agent.AgentError("apply failed"), None]):
            with self.assertRaisesRegex(agent.AgentError, "apply failed"):
                agent.update_node(self.node, {"endpoint": "other.example", "mss_enabled": True})
        self.assertEqual(agent.read_node(peer["id"]), peer)
        self.assertEqual(agent.read_node(self.node["id"]), self.node)

    def test_request_cancellation_still_restores_saved_settings(self):
        with patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 0)), \
                patch.object(agent, "optimize_wireguard", side_effect=[agent.execution.OperationCancelled(), None]) as apply:
            with self.assertRaises(agent.execution.OperationCancelled):
                agent.update_node(self.node, {"mss_enabled": True})
        self.assertEqual(apply.call_args_list[-1].args, (self.node, True))
        self.assertEqual(agent.read_node(self.node["id"]), self.node)

    def test_disabled_parent_edit_removes_rules_and_persists_for_next_start(self):
        with patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 3)), \
                patch.object(agent, "optimize_wireguard") as apply:
            result = agent.update_node(self.node, {"block_quic": True})
        apply.assert_called_once_with(result, False)
        self.assertTrue(agent.read_node(self.node["id"])["block_quic"])

    def test_settings_rejected_on_all_other_creation_and_update_paths(self):
        for create in (agent.create_node, agent.create_server_peer, agent.create_sstp_group, agent.create_sstp_member):
            with self.subTest(create=create.__name__), self.assertRaisesRegex(agent.AgentError, "managed server"):
                create({"block_quic": False})
        for kind, protocol in (("peer", "wireguard"), ("legacy", "wireguard"), ("interface", "sstp"), ("peer", "sstp")):
            with self.subTest(kind=kind, protocol=protocol), self.assertRaisesRegex(agent.AgentError, "managed server"):
                agent.update_node({**self.node, "kind": kind, "protocol": protocol}, {"mss_value": 1240})

    def test_status_reports_live_unit_failure_and_redacts_a_wireguard_key(self):
        node = {**self.node, "active": True}
        key = "a" * 43 + "="
        with patch.object(agent.service_manager, "exit_diagnostics", return_value={
                "LoadState": "loaded", "ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "1"}), \
                patch.object(agent.service_manager, "exit_journal", return_value=[
                    f"wg-quick failed (exit 1): Invalid value {key}", "Failed to start ExitFlow VPN exit."]), \
                patch.object(agent, "submenu", return_value="q") as menu:
            agent.show_exit_status(node)
        self.assertIn(("Status", "Failed", "danger"), menu.call_args.kwargs["details"])
        self.assertIn(("Reason", "wg-quick failed (exit 1): Invalid value [redacted key]", "danger"),
                      menu.call_args.kwargs["details"])

    def test_existing_config_gets_lifecycle_hooks_and_preserves_other_settings(self):
        path = agent.node_dir(self.node) / (self.node["id"] + ".conf")
        path.write_text(f"# Existing configuration\n[Interface]\nPrivateKey = unchanged\n"
                        f"PostUp = {self.root}/optimize.sh up %i 1240 true true\n"
                        "PostUp = existing-command\n\n[Peer]\nPublicKey = peer-key\n")
        node = {**self.node, "mss_enabled": True, "mss_value": 1240, "block_quic": True}
        self.assertTrue(agent.refresh_optimization_hooks(node))
        self.assertTrue(agent.refresh_optimization_hooks({**node, "mss_value": 1300, "block_quic": False}))
        config = path.read_text()
        self.assertEqual(config.count("optimize.sh up %i"), 1)
        self.assertIn("optimize.sh up %i 1300 true false --hook", config)
        self.assertIn("optimize.sh down %i 1300 true false --hook", config)
        self.assertIn("PostUp = existing-command", config)
        self.assertIn("PublicKey = peer-key", config)

    def test_up_down_and_reconciliation_apply_saved_settings_without_restart(self):
        node = {**self.node, "mss_enabled": True, "block_quic": True, "mss_value": 1240}
        with patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0, "[]")), \
                patch.object(agent, "firewall"), patch.object(agent, "optimize_wireguard") as apply:
            agent.up(node)
            agent.down(node)
        self.assertEqual([call.args for call in apply.call_args_list], [(node, True), (node, False)])
        with patch.object(agent, "nodes", return_value=[node]), \
                patch.object(agent.service_manager, "exit_statuses", return_value={node["id"]: {"active": True}}), \
                patch.object(agent.wg_optimization, "interface_up", return_value=True), \
                patch.object(agent, "optimize_wireguard") as apply, patch.object(agent, "service") as service:
            agent.reconcile_wireguard_egress([])
        apply.assert_called_once_with(node, True)
        service.assert_not_called()

    def test_live_wireguard_link_survives_inactive_service_reporting(self):
        node = {**self.node, "mss_enabled": True}
        status = {node["id"]: {"active": False, "enabled": True}}
        with patch.object(agent, "nodes", return_value=[node]), \
                patch.object(agent.service_manager, "exit_statuses", return_value=status), \
                patch.object(wg_optimization, "interface_up", return_value=True), \
                patch.object(agent, "optimize_wireguard") as apply:
            details = self.original_public(node, status)
            self.assertTrue(details["active"])
            self.assertFalse(details["service_active"])
            agent.reconcile_wireguard_egress([])
        apply.assert_called_once_with(node, True)

    def test_down_uses_configured_hook_once_and_retries_on_failure(self):
        node = self.node
        directory = agent.node_dir(node)
        (directory / (node["id"] + ".conf")).write_text("[Interface]\n")
        agent.refresh_optimization_hooks(node)
        linked = subprocess.CompletedProcess([], 0, json.dumps([{"ifalias": "ExitFlow Agent " + node["id"]}]))
        with patch.object(agent, "firewall"), patch.object(agent, "optimize_wireguard") as cleanup, \
                patch.object(agent, "command", side_effect=[linked, None, linked, agent.AgentError("hook failed")]):
            agent.down(node)
            cleanup.assert_not_called()
            with self.assertRaisesRegex(agent.AgentError, "hook failed"):
                agent.down(node)
            cleanup.assert_called_once_with(node, False)

    def test_cleanup_failure_keeps_metadata_and_retry_marker_unset(self):
        complete = agent.node_dir(self.node) / "cleanup-complete"
        complete.touch()
        with patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0, "[]")), \
                patch.object(agent, "firewall") as firewall, \
                patch.object(agent, "optimize_wireguard", side_effect=agent.AgentError("cleanup failed")):
            with self.assertRaisesRegex(agent.AgentError, "cleanup failed"):
                agent.down(self.node)
        self.assertFalse(complete.exists())
        firewall.assert_called_once_with(self.node, False)
        with patch.object(agent, "service"), patch.object(agent, "down", side_effect=agent.AgentError("cleanup failed")):
            with self.assertRaises(agent.AgentError):
                agent.remove_exit(self.node)
        self.assertEqual(agent.read_node(self.node["id"]), self.node)

    def test_up_failure_removes_partial_optimization_and_listener(self):
        with patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0)) as command, \
                patch.object(agent, "firewall") as firewall, \
                patch.object(agent, "optimize_wireguard", side_effect=[agent.AgentError("apply failed"), None]) as apply:
            with self.assertRaisesRegex(agent.AgentError, "apply failed"):
                agent.up(self.node)
        self.assertEqual([call.args for call in apply.call_args_list], [(self.node, True), (self.node, False)])
        self.assertEqual(firewall.call_args_list[-1].args, (self.node, False))
        self.assertTrue(any(call.args[:2] == ("wg-quick", "down") for call in command.call_args_list))

    def test_failed_wg_quick_up_does_not_remove_an_existing_unowned_interface(self):
        with patch.object(agent, "command", side_effect=agent.AgentError("interface exists")) as command, \
                patch.object(agent, "firewall"), patch.object(agent, "optimize_wireguard"):
            with self.assertRaisesRegex(agent.AgentError, "interface exists"):
                agent.up(self.node)
        self.assertFalse(any(call.args[:2] == ("wg-quick", "down") for call in command.call_args_list))

    def test_upgrade_stop_bootstraps_script_before_cleanup(self):
        self.assertFalse((self.root / "optimize.sh").exists())
        with patch.object(agent.sys, "argv", ["exitflow", "down", self.node["id"]]), \
                patch.object(agent, "require_root"), patch.object(agent, "down", return_value=None) as down:
            self.assertEqual(agent.main(), 0)
        down.assert_called_once_with(self.node)
        self.assertIn("TCPMSS", (self.root / "optimize.sh").read_text())

    def test_peer_firewall_repositions_parent_reject_after_accepts(self):
        peer = {"id": "ef00000002", "kind": "peer", "protocol": "wireguard", "parent_id": self.node["id"],
                "interface": "eth0", "remote": "10.1.0.2", "address": "203.0.113.8"}
        order = []
        with patch.object(agent, "command", side_effect=lambda *args, **kw: (
                order.append(args), subprocess.CompletedProcess([], 1 if "-C" in args else 0))[1]), \
                patch.object(agent, "optimize_wireguard", side_effect=lambda *args: order.append(args)) as optimize:
            agent.firewall(peer, True)
            optimize.assert_not_called()
            parent = {**self.node, "block_quic": True}
            agent.save_node(parent)
            agent.firewall(peer, True)
        self.assertEqual(order[-1], (parent, True))

    def test_install_and_service_restart_replace_bundled_asset_securely(self):
        units = self.root / "units"
        units.mkdir()
        with patch.object(agent, "SYSTEMD_DIR", units):
            agent.configure_exit_units()
        script = self.root / "optimize.sh"
        self.assertEqual(script.stat().st_mode & 0o777, 0o755)
        with patch.object(agent, "write", wraps=agent.write) as write:
            agent.install_optimization_script()
            write.assert_not_called()
        script.write_text("outdated")
        # A service restart executes serve and refreshes the bundle before HTTP setup.
        with patch.object(agent, "load_config", side_effect=agent.AgentError("stop after asset install")):
            with self.assertRaisesRegex(agent.AgentError, "stop after"):
                agent.serve_http()
        self.assertIn("TCPMSS", script.read_text())
        self.assertEqual(script.stat().st_mode & 0o777, 0o755)
        script.unlink()
        script.symlink_to(self.root / "outside")
        with self.assertRaisesRegex(agent.AgentError, "symlink"):
            agent.install_optimization_script()


FAKE_IPTABLES = r'''#!/usr/bin/env python3
import json, os, shlex, sys
from pathlib import Path

path = Path(os.environ["FAKE_STATE"])
data = json.loads(path.read_text())
if Path(sys.argv[0]).name == "iptables":
    assert sys.argv[1:3] == ["-w", "5"]
    _, table, operation = sys.argv[3:]
    assert operation == "-S"
    for name, rows in data["tables"][table].items():
        if name != "FORWARD":
            print("-N", name)
        for row in rows:
            print(" ".join(["-A", name, *(json.dumps(arg) if " " in arg else arg for arg in row)]))
    sys.exit(0)

assert sys.argv[1:] == ["--wait", "5", "--noflush"]
header, *commands, commit = sys.stdin.read().splitlines()
assert commit == "COMMIT"
table = data["tables"][header.removeprefix("*")]
with open(os.environ["FAKE_LOG"], "a") as log:
    for command in commands:
        log.write(json.dumps(shlex.split(command)) + '\n')
        if (needle := os.environ.get("FAKE_FAIL")) and needle in command:
            sys.exit(2)
        op, name, *rule = shlex.split(command)
        if op == "-D":
            if rule not in table.get(name, []):
                sys.exit(1)
            table[name].remove(rule)
        elif op == "-X":
            if name not in table or table[name] or any(row[-2:] == ["-j", name] for rows in table.values() for row in rows):
                sys.exit(1)
            del table[name]
        elif op == "-N":
            if name in table:
                sys.exit(1)
            table[name] = []
        elif op == "-A":
            table[name].append(rule)
        elif op == "-I":
            assert rule[0] == "1"
            table[name].insert(0, rule[1:])
        else:
            raise AssertionError(command)
path.write_text(json.dumps(data))
'''


@unittest.skipUnless(sys.platform == "linux", "Executable Bash regression in Linux CI")
class OptimizationBashTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.script = self.root / "wg-optimize.sh"
        source = Path(wg_optimization.__file__).with_name("scripts") / self.script.name
        self.script.write_bytes(source.read_bytes())
        fake = self.root / "iptables"
        fake.write_text(FAKE_IPTABLES)
        fake.chmod(0o755)
        (self.root / "iptables-restore").symlink_to(fake)
        self.state = self.root / "state.json"
        self.log = self.root / "commands.jsonl"
        self.base = {"tables": {table: {"FORWARD": [["-j", "ACCEPT"]]} for table in ("mangle", "filter")}}
        self.state.write_text(json.dumps(self.base))
        self.env = {**os.environ, "PATH": str(self.root) + ":" + os.environ["PATH"],
                    "FAKE_STATE": str(self.state), "FAKE_LOG": str(self.log)}

    def run_script(self, action="up", iface="ef12345678", mss="true", value="1240", quic="true", fail="", ok=True):
        result = subprocess.run(["/bin/bash", str(self.script), action, iface, mss, value, quic],
                                env={**self.env, "FAKE_FAIL": fail}, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return json.loads(self.state.read_text())["tables"]

    def active_rules(self, tables, table):
        forward = tables[table]["FORWARD"]
        return [tables[table][rule[-1]] for rule in forward if "--comment" in rule]

    def test_exact_bidirectional_mss_quic_scope_order_and_idempotence(self):
        for iteration in range(3):
            self.log.write_text('')
            tables = self.run_script()
            self.assertEqual(len(tables["mangle"]), 2)
            self.assertEqual(len(tables["filter"]), 2)
            mss = self.active_rules(tables, "mangle")
            self.assertEqual(mss, [[[direction, "ef12345678", "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                                     "-j", "TCPMSS", "--set-mss", "1240"] for direction in ("-i", "-o")]])
            self.assertEqual(self.active_rules(tables, "filter"), [[["-i", "ef12345678", "-p", "udp", "-m", "udp", "--dport", "443",
                             "-j", "REJECT", "--reject-with", "icmp-port-unreachable"]]])
            self.assertIn("--comment", tables["filter"]["FORWARD"][0])
            if iteration:
                calls = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
                self.assertFalse(any(op in args for args in calls for op in ('-I', '-A', '-D', '-N', '-F', '-X')))
        for _ in range(2):
            self.assertEqual(self.run_script("down"), self.base["tables"])

    def test_independent_interfaces_and_disabled_flags(self):
        self.run_script()
        tables = self.run_script(iface="efabcdef01", mss="false", quic="true")
        self.assertEqual(len(self.active_rules(tables, "filter")), 2)
        self.log.write_text("")
        self.assertEqual(self.run_script(), tables)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertFalse(any(op in args for args in calls for op in ("-I", "-A", "-D", "-N", "-F", "-X")))
        tables = self.run_script("down")
        self.assertEqual(len(self.active_rules(tables, "filter")), 1)
        tables = self.run_script(iface="efabcdef01", mss="true", value="1360", quic="false")
        self.assertEqual(self.active_rules(tables, "filter"), [[]])
        self.assertEqual(self.active_rules(tables, "mangle")[0][0][-1], "1360")
        self.assertEqual(self.run_script("down", iface="efabcdef01"), self.base["tables"])

    def test_failed_table_commit_preserves_previous_rules(self):
        for needle in ("-A EFmef12345678b", "-I FORWARD 1", "-D FORWARD", "-X EFmef12345678a"):
            with self.subTest(failure=needle):
                self.state.write_text(json.dumps(self.base))
                before = self.run_script()
                after = self.run_script(value="1360", fail=needle, ok=False)
                self.assertEqual(before, after)
                after = self.run_script(value="1360")
                self.assertEqual(self.active_rules(after, "mangle")[0][0][-1], "1360")

    def test_filter_failure_leaves_filter_intact_and_retry_repairs_both_tables(self):
        before = self.run_script()
        after = self.run_script(value="1360", quic="false", fail="-X EFfef12345678a", ok=False)
        self.assertEqual(before["filter"], after["filter"])
        after = self.run_script(value="1360", quic="false")
        self.assertEqual(self.active_rules(after, "mangle")[0][0][-1], "1360")
        self.assertEqual(self.active_rules(after, "filter"), [[]])

    def test_wg_quick_hook_reports_failure_without_aborting_and_clears_after_recovery(self):
        member = self.root / "exits/ef12345678"
        member.mkdir(parents=True)
        for action, failure in (("up", "-N "), ("down", "-D FORWARD")):
            with self.subTest(action=action):
                args = ["/bin/bash", str(self.script), action, member.name, "1240", "true", "true", "--hook"]
                result = subprocess.run(args, env={**self.env, "FAKE_FAIL": failure},
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0)
                marker = member / f"optimization-{action}.error"
                self.assertIn("failed (exit 2)", marker.read_text())
                result = subprocess.run(args, env=self.env, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(marker.exists())

    def test_deletion_failure_can_be_retried(self):
        self.run_script()
        self.run_script("down", fail="-D FORWARD", ok=False)
        self.assertEqual(self.run_script("down"), self.base["tables"])

    def test_post_commit_cleanup_failure_and_rule_loss_reconcile(self):
        self.run_script()
        self.run_script(value="1360", fail="-X EFmef12345678a", ok=False)
        tables = self.run_script(value="1360")
        self.assertEqual(len(tables["mangle"]), 2)
        self.assertEqual(self.active_rules(tables, "mangle")[0][0][-1], "1360")
        data = json.loads(self.state.read_text())
        data["tables"]["filter"]["FORWARD"] = [["-j", "ACCEPT"]]
        self.state.write_text(json.dumps(data))
        tables = self.run_script(value="1360")
        self.assertIn("--comment", tables["filter"]["FORWARD"][0])

    def test_dual_active_crash_recovery_preserves_head_generation_on_failure_then_retries(self):
        for head in ("a", "b"):
            with self.subTest(head=head):
                self.state.write_text(json.dumps(self.base))
                self.run_script()
                data = json.loads(self.state.read_text())
                for table, chains in data["tables"].items():
                    a = "EF" + table[0] + "ef12345678a"
                    b = a[:-1] + "b"
                    chains[b] = json.loads(json.dumps(chains[a]))
                    old_jump = chains["FORWARD"][0]
                    new_jump = [*old_jump[:-1], b]
                    chains["FORWARD"] = ([old_jump, new_jump] if head == "a" else [new_jump, old_jump]) + [["-j", "ACCEPT"]]
                self.state.write_text(json.dumps(data))
                live = {table: json.loads(json.dumps(chains["EF" + table[0] + "ef12345678" + head]))
                        for table, chains in data["tables"].items()}
                stale = "b" if head == "a" else "a"
                # Fail after stale cleanup, while staging the replacement in filter.
                tables = self.run_script(value="1360", fail="-A EFfef12345678" + stale, ok=False)
                name = "EFfef12345678" + head
                self.assertEqual(tables["filter"][name], live["filter"])
                self.assertEqual(tables["filter"]["FORWARD"][0][-1], name)
                tables = self.run_script(value="1360")
                for table, chains in tables.items():
                    self.assertEqual(len(chains), 2)
                    self.assertEqual(len(self.active_rules(tables, table)), 1)
                self.assertEqual(self.active_rules(tables, "mangle")[0][0][-1], "1360")
                self.assertEqual(self.run_script("down"), self.base["tables"])

    def test_fast_path_rejects_duplicate_jumps_and_cleans_orphan_generation(self):
        for corruption in ("duplicate", "orphan"):
            with self.subTest(corruption=corruption):
                self.state.write_text(json.dumps(self.base))
                self.run_script()
                data = json.loads(self.state.read_text())
                for table, chains in data["tables"].items():
                    if corruption == "duplicate":
                        chains["FORWARD"].insert(1, list(chains["FORWARD"][0]))
                    else:
                        chains["EF" + table[0] + "ef12345678b"] = [["-j", "ACCEPT"]]
                self.state.write_text(json.dumps(data))
                tables = self.run_script()
                for table, chains in tables.items():
                    self.assertEqual(len(chains), 2)
                    self.assertEqual(len(self.active_rules(tables, table)), 1)
                self.log.write_text("")
                self.assertEqual(self.run_script(), tables)
                calls = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
                self.assertFalse(any(op in args for args in calls for op in ("-I", "-A", "-D", "-N", "-F", "-X")))

    def test_invalid_arguments_cannot_reach_iptables(self):
        for settings in ({"iface": "eth0"}, {"iface": "ef12345678;id"}, {"value": "535"},
                         {"value": "65496"}, {"mss": "1"}, {"quic": "yes"}):
            with self.subTest(settings=settings):
                self.run_script(ok=False, **settings)
        self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
