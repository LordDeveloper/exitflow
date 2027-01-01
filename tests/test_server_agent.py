import json
import logging
import asyncio
import base64
import hashlib
import io
import ssl
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

if sys.platform == "linux":
    from agent import exitflow_agent as agent
else:
    with patch.dict(sys.modules, {"fcntl": Mock()}):
        from agent import exitflow_agent as agent
from agent.http_service import AgentHTTP, HTTPAccessLogger
from agent.http_service import application
from aiohttp import ClientSession, web
from src import agent_registry, agent_transport, storage


class ServiceMenuTests(unittest.TestCase):
    def test_plain_service_actions_and_http_logs(self):
        result = subprocess.CompletedProcess([], 0, "HTTP 203.0.113.8 GET /api/interfaces 200 0.001s\n", "")
        with patch.object(agent.terminal, "interactive", return_value=False), \
                patch("builtins.input", side_effect=["1", "2", "3", "q"]), \
                patch.object(agent, "command", return_value=result) as command, \
                patch("builtins.print") as output:
            agent.service_menu(INFO_FOR_MENU)
        self.assertEqual(command.call_count, 3)
        command.assert_any_call("systemctl", "restart", "exitflow-agent.service")
        command.assert_any_call("systemctl", "stop", "exitflow-agent.service")
        command.assert_any_call("journalctl", "--unit=exitflow-agent.service", "--grep=^HTTP ",
                               "--lines=100", "--follow", "--no-pager", "--output=short-iso", live=True, timeout=None)
        output.assert_any_call("\nExitFlow HTTP server logs (live). Press Ctrl+C to return to Status.", flush=True)

    def test_live_http_logs_interrupt_and_read_failure_return_to_menu(self):
        for error in (KeyboardInterrupt(), agent.AgentError("Could not run journalctl.")):
            with self.subTest(error=type(error).__name__), \
                    patch.object(agent.terminal, "interactive", return_value=False), \
                    patch("builtins.input", side_effect=["3", "q"]), \
                    patch.object(agent, "command", side_effect=error) as command, patch("builtins.print") as output:
                agent.service_menu(INFO_FOR_MENU)
            command.assert_called_once()
            if isinstance(error, agent.AgentError):
                output.assert_any_call(error, file=sys.stderr)

    def test_live_log_interrupt_returns_directly_to_interactive_menu(self):
        with patch.dict(agent.os.environ, TERM="xterm"), \
                patch.object(agent.terminal, "interactive", return_value=True), \
                patch.object(agent.terminal, "choose", side_effect=["3", "q"]) as choose, \
                patch.object(agent, "command", side_effect=[subprocess.CompletedProcess([], 0),
                             KeyboardInterrupt(), subprocess.CompletedProcess([], 0)]), \
                patch("builtins.input") as pause, patch("builtins.print"):
            agent.service_menu(INFO_FOR_MENU)
        pause.assert_not_called()
        self.assertEqual(choose.call_args_list[1].args[3], "3")

    def test_service_action_failure_stays_in_submenu(self):
        with patch.object(agent.terminal, "interactive", return_value=False), \
                patch("builtins.input", side_effect=["2", "q"]), \
                patch.object(agent, "command", side_effect=agent.AgentError("Stop failed")), \
                patch("builtins.print") as output:
            agent.service_menu(INFO_FOR_MENU)
        output.assert_any_call(unittest.mock.ANY, file=sys.stderr)
        self.assertFalse(any(call.args == ("ExitFlow agent service stopped.",) for call in output.call_args_list))

    def test_interactive_service_menu_refreshes_status_and_preserves_selection(self):
        with patch.dict(agent.os.environ, TERM="xterm"), \
                patch.object(agent.terminal, "interactive", return_value=True), \
                patch.object(agent.terminal, "choose", side_effect=["2", "q"]) as choose, \
                patch.object(agent, "command", side_effect=[subprocess.CompletedProcess([], 0),
                             subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 3)]), \
                patch("builtins.input", return_value=""), patch("builtins.print"):
            agent.service_menu(INFO_FOR_MENU)
        self.assertEqual(choose.call_args_list[0].args[2:4], ("Running", "1"))
        self.assertEqual(choose.call_args_list[1].args[2:4], ("Stopped", "2"))
        self.assertEqual(choose.call_args.kwargs["menu"], agent.terminal.STATUS_MENU)

    def test_service_menu_falls_back_to_plain_text(self):
        with patch.dict(agent.os.environ, TERM="xterm"), \
                patch.object(agent.terminal, "interactive", return_value=True), \
                patch.object(agent.terminal, "choose", return_value=None), \
                patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0)) as command, \
                patch("builtins.input", side_effect=["q"]), patch("builtins.print"):
            agent.service_menu(INFO_FOR_MENU)
        command.assert_called_once_with("systemctl", "is-active", "exitflow-agent.service", check=False)

    def test_main_menu_opens_status_and_returns(self):
        with patch.object(agent.terminal, "interactive", return_value=False), \
                patch.object(agent, "operate", return_value=INFO_FOR_MENU), \
                patch.object(agent, "service_menu") as menu, \
                patch("builtins.input", side_effect=["s", "q"]), patch("builtins.print"):
            agent.tui()
        menu.assert_called_once_with(INFO_FOR_MENU)

    def test_main_menu_prints_setup_link_and_returns(self):
        with patch.object(agent.terminal, "interactive", return_value=False), \
                patch.object(agent, "operate", return_value=INFO_FOR_MENU), \
                patch.object(agent, "print_link") as print_link, \
                patch("builtins.input", side_effect=["l", "q"]), patch("builtins.print"):
            agent.tui()
        print_link.assert_called_once_with()


INFO_FOR_MENU = {"host": "test", "interfaces": [], "exits": []}


@unittest.skipUnless(sys.platform == "linux", "Linux server agent")
class AgentTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        self.enterContext(patch.object(agent, "ROOT", self.root))
        (self.root / "installed").touch()
        self.addresses = [
            {"address": "203.0.113.8", "interface": "eth0"},
            {"address": "203.0.113.9", "interface": "eth0"},
        ]
        self.enterContext(patch.object(agent, "inventory", return_value=self.addresses))

    def test_install_upgrade_changes_command_in_both_units(self):
        old = self.root / "exitflow-agent"
        old.write_bytes(b"old")
        source = self.root / "download"
        source.write_bytes(b"new")
        new = self.root / "exitflow"
        units = self.root / "units"
        units.mkdir()
        (units / "exitflow-agent.service").write_text(f"[Service]\nExecStart={old} serve\n")
        original_is_dir = Path.is_dir
        original_write = agent.write

        def write(path, content, mode=0o600):
            if path.parent == Path("/etc/sysctl.d"):
                path = self.root / path.name
            original_write(path, content, mode)

        config = {"PUBLIC_HOST": "agent.example", "BIND": "0.0.0.0", "PORT": "8443",
                  "USER": "tester", "PASSWORD": "secure-password", "PSK": "psk-123456"}
        self.enterContext(patch.object(agent, "BINARY", new))
        self.enterContext(patch.object(agent, "LEGACY_BINARY", old))
        self.enterContext(patch.object(agent, "SYSTEMD_DIR", units))
        self.enterContext(patch.object(agent.sys, "frozen", True, create=True))
        self.enterContext(patch.object(agent.sys, "executable", str(source)))
        self.enterContext(patch.object(Path, "is_dir",
                               lambda path: path == Path("/run/systemd/system") or original_is_dir(path)))
        self.enterContext(patch.object(agent, "migrate_configuration"))
        self.enterContext(patch.object(agent, "write", side_effect=write))
        self.enterContext(patch.object(agent, "load_config", return_value=config))
        self.enterContext(patch.object(agent, "public_host", return_value=config["PUBLIC_HOST"]))
        self.enterContext(patch.object(agent, "print_link"))
        result = subprocess.CompletedProcess([], 0, "")

        with patch.object(agent, "command", return_value=result) as mocked:
            agent.wizard(wireguard_only=True)
        self.assertEqual(new.read_bytes(), b"new")
        self.assertTrue(new.stat().st_mode & 0o111)
        self.assertFalse(old.exists())
        self.assertIn(f"ExecStart={new} serve", (units / "exitflow-agent.service").read_text())
        self.assertIn(f"ExecStopPost={new} http-down", (units / "exitflow-agent.service").read_text())
        self.assertIn(f"ExecStart={new} up %i", (units / "exitflow-exit@.service").read_text())
        self.assertIn(f"ExecStopPost={new} down %i", (units / "exitflow-exit@.service").read_text())
        self.assertEqual((self.root / "optimize.sh").stat().st_mode & 0o777, 0o755)
        self.assertIn("TCPMSS", (self.root / "optimize.sh").read_text())
        mocked.assert_any_call("systemctl", "restart", "exitflow-agent.service")

    def test_exit_units_follow_agent_and_keep_only_enabled_exits(self):
        units = self.root / "units"
        old = units / "multi-user.target.wants"
        old.mkdir(parents=True)
        template = units / "exitflow-exit@.service"
        enabled = old / "exitflow-exit@ef00000001.service"
        enabled.symlink_to("../exitflow-exit@.service")
        unrelated = old / "exitflow-exit@ef00000002.service"
        unrelated.symlink_to("../other.service")
        with patch.object(agent, "SYSTEMD_DIR", units):
            agent.configure_exit_units()
            agent.configure_exit_units()
        text = template.read_text()
        self.assertIn("After=network-online.target exitflow-agent.service", text)
        self.assertIn("Requisite=exitflow-agent.service", text)
        self.assertIn("PartOf=exitflow-agent.service", text)
        self.assertIn("WantedBy=exitflow-agent.service", text)
        wanted = units / "exitflow-agent.service.wants"
        self.assertEqual(list(wanted.iterdir()), [wanted / enabled.name])
        self.assertEqual((wanted / enabled.name).resolve(), template)

    def test_invocation_without_subcommand_opens_menu(self):
        with patch.object(agent.sys, "argv", ["exitflow"]), patch.object(agent, "require_root"), \
                patch.object(agent, "tui") as tui, patch.object(agent, "wizard") as wizard:
            self.assertEqual(agent.main(), 0)
        tui.assert_called_once_with()
        wizard.assert_not_called()

    def cleanup_fixture(self):
        root = self.root / "config"
        root.mkdir()
        units = self.root / "units"
        units.mkdir()
        for name, value in (("ROOT", root), ("LEGACY_ROOT", self.root / "legacy-config"),
                            ("BINARY", self.root / "exitflow"), ("LEGACY_BINARY", self.root / "exitflow-agent"),
                            ("SYSTEMD_DIR", units), ("ACCEL", self.root / "accel"),
                            ("SYSCTL", self.root / "forwarding.conf")):
            self.enterContext(patch.object(agent, name, value))
        agent.BINARY.write_bytes(b"agent")
        for name, operation in (("exitflow-agent.service", "serve"), ("exitflow-exit@.service", "up %i")):
            (units / name).write_text(f"[Service]\nExecStart={agent.BINARY} {operation}\n")
        (units / "unrelated.service").write_text("unrelated service")
        for name in ("installed", ".env", "https.pem", "https.key"):
            (root / name).write_text("preserve on reset")
        (root / "https-port").write_text("8443")
        agent.SYSCTL.write_text("net.ipv4.ip_forward = 1\n")
        build = agent.ACCEL / agent.ACCEL_COMMIT[:12]
        build.mkdir(parents=True)
        (build / "daemon").touch()
        (agent.ACCEL / "unrelated-build").mkdir()
        peers = []
        for index, protocol in enumerate(("wireguard", "sstp"), 1):
            node = {"id": f"ef{index:08x}", "protocol": protocol, "address": "203.0.113.8",
                    "interface": "eth0", "remote": f"10.245.0.{index * 4 + 2}",
                    "table": 10000 + index, "gateway": "203.0.113.1", "port": 51820 + index}
            directory = agent.node_dir(node)
            directory.mkdir(parents=True)
            (directory / "policy-owned").touch()
            (directory / "client-secret").write_text("secret")
            agent.save_node(node)
            peers.append(node)

        def host_command(*args, **kwargs):
            if args[:4] == ("ip", "-j", "link", "show"):
                return subprocess.CompletedProcess(args, 0, "[]")
            return subprocess.CompletedProcess(args, 0, "")

        mocked = self.enterContext(patch.object(agent, "command", side_effect=host_command))
        return peers, mocked

    def test_reset_removes_both_protocols_and_only_owned_network_rules(self):
        peers, command = self.cleanup_fixture()
        agent.cleanup_installation()
        self.assertEqual(agent.nodes(), [])
        for node in peers:
            self.assertFalse(agent.node_dir(node).exists())
            command.assert_any_call("systemctl", "disable", "--now", agent.UNIT + node["id"] + ".service")
        deletions = [call.args for call in command.call_args_list if "-D" in call.args]
        self.assertEqual(len(deletions), 12)
        self.assertTrue(all(any("ExitFlow Agent " + node["id"] in args for node in peers) for args in deletions))
        routes = [call.args for call in command.call_args_list if "del" in call.args]
        self.assertEqual(len(routes), 4)
        self.assertTrue(all("242" in args for args in routes))
        self.assertTrue(agent.BINARY.exists())
        self.assertTrue((agent.ROOT / ".env").exists())
        self.assertTrue((agent.ROOT / "https-port").exists())
        self.assertTrue(agent.SYSCTL.exists())
        self.assertTrue((agent.SYSTEMD_DIR / "exitflow-agent.service").exists())

    def test_uninstall_removes_owned_installation_and_preserves_unrelated_files(self):
        _, command = self.cleanup_fixture()
        agent.LEGACY_ROOT.symlink_to(agent.ROOT, target_is_directory=True)
        agent.cleanup_installation(uninstall=True)
        self.assertFalse(agent.ROOT.exists())
        self.assertFalse(agent.LEGACY_ROOT.is_symlink())
        self.assertFalse(agent.BINARY.exists())
        self.assertFalse(agent.SYSCTL.exists())
        self.assertFalse((agent.ACCEL / agent.ACCEL_COMMIT[:12]).exists())
        self.assertTrue((agent.ACCEL / "unrelated-build").is_dir())
        self.assertEqual(list(agent.SYSTEMD_DIR.iterdir()), [agent.SYSTEMD_DIR / "unrelated.service"])
        command.assert_any_call("systemctl", "disable", "--now", "exitflow-agent.service")
        command.assert_any_call("systemctl", "daemon-reload")
        management = [call.args for call in command.call_args_list if "ExitFlow Agent HTTPS" in call.args]
        self.assertEqual(len(management), 2)
        self.assertTrue(all("8443" in args for args in management))
        self.assertFalse(any(call.args[0] in {"apt-get", "sysctl"} for call in command.call_args_list))

    def test_uninstall_handles_legacy_root_binary_and_peer_metadata(self):
        peers, _ = self.cleanup_fixture()
        for node in peers:
            (agent.node_dir(node) / "node.json").write_text(json.dumps(node))
        (agent.ROOT / "agent.sqlite3").unlink()
        agent.BINARY.rename(agent.LEGACY_BINARY)
        for unit in agent.SYSTEMD_DIR.glob("exitflow*.service"):
            unit.write_text(unit.read_text().replace(str(agent.BINARY), str(agent.LEGACY_BINARY)))
        agent.ROOT.rename(agent.LEGACY_ROOT)
        agent.cleanup_installation(uninstall=True)
        self.assertFalse(agent.ROOT.exists())
        self.assertFalse(agent.LEGACY_ROOT.exists())
        self.assertFalse(agent.LEGACY_BINARY.exists())

    def test_cleanup_failure_keeps_peer_metadata_and_installation_for_retry(self):
        peers, _ = self.cleanup_fixture()
        with patch.object(agent, "down", side_effect=agent.AgentError("firewall cleanup failed")):
            with self.assertRaisesRegex(agent.AgentError, "firewall cleanup failed"):
                agent.cleanup_installation(uninstall=True)
        self.assertEqual(agent.nodes(), peers)
        self.assertTrue(agent.node_dir(peers[0]).exists())
        self.assertTrue(agent.BINARY.exists())
        self.assertTrue((agent.SYSTEMD_DIR / "exitflow-exit@.service").exists())

    def test_cleanup_refuses_unrelated_units_and_symlinked_state(self):
        _, command = self.cleanup_fixture()
        unit = agent.SYSTEMD_DIR / "exitflow-agent.service"
        unit.write_text("[Service]\nExecStart=/opt/unrelated serve\n")
        with self.assertRaisesRegex(agent.AgentError, "not owned"):
            agent.cleanup_installation(uninstall=True)
        command.assert_not_called()
        agent.ROOT.rename(self.root / "elsewhere")
        agent.ROOT.symlink_to(self.root / "elsewhere", target_is_directory=True)
        with self.assertRaisesRegex(agent.AgentError, "symlinked"):
            agent.cleanup_installation(uninstall=True)
        command.assert_not_called()

    def test_uninstall_preserves_modified_forwarding_file_and_unreferenced_binary(self):
        self.cleanup_fixture()
        agent.SYSCTL.write_text("net.ipv4.ip_forward = 1\n# administrator settings\n")
        agent.LEGACY_BINARY.write_bytes(b"unrelated")
        agent.cleanup_installation(uninstall=True)
        self.assertTrue(agent.SYSCTL.exists())
        self.assertEqual(agent.LEGACY_BINARY.read_bytes(), b"unrelated")

    def test_reset_is_repeatable_and_missing_template_keeps_peers(self):
        peers, _ = self.cleanup_fixture()
        template = agent.SYSTEMD_DIR / "exitflow-exit@.service"
        content = template.read_text()
        template.unlink()
        with self.assertRaisesRegex(agent.AgentError, "template is missing"):
            agent.cleanup_installation()
        self.assertEqual(agent.nodes(), peers)
        template.write_text(content)
        agent.cleanup_installation()
        agent.cleanup_installation()
        self.assertEqual(agent.nodes(), [])

    def test_cleanup_refuses_orphan_exit_directories_before_removing_peers(self):
        peers, command = self.cleanup_fixture()
        (agent.ROOT / "exits" / "ef00000003").mkdir()
        with self.assertRaisesRegex(agent.AgentError, "no peer metadata"):
            agent.cleanup_installation()
        command.assert_not_called()
        self.assertEqual(agent.nodes(), peers)

    def test_cleanup_refuses_symlinked_exit_storage_before_stopping_services(self):
        self.cleanup_fixture()
        original = Path.is_symlink
        with patch.object(Path, "is_symlink", lambda path: path == agent.ROOT / "exits" or original(path)):
            with self.assertRaisesRegex(agent.AgentError, "symlinked exits"):
                agent.cleanup_installation(uninstall=True)

    def test_cleanup_does_not_remove_unowned_wireguard_link_or_policy(self):
        peers, command = self.cleanup_fixture()
        node = peers[0]
        (agent.node_dir(node) / "policy-owned").unlink()
        command.side_effect = None
        command.return_value = subprocess.CompletedProcess([], 0, '[{"ifalias":"unrelated"}]')
        agent.cleanup_installation()
        self.assertFalse(any(call.args[0] == "wg-quick" for call in command.call_args_list))
        routes = [call.args for call in command.call_args_list if "del" in call.args]
        self.assertTrue(all(str(node["table"]) not in args for args in routes))

    def test_cli_reset_and_uninstall_require_exact_confirmation(self):
        for action in ("reset", "uninstall"):
            for response in ("", "y", "yes", action, action.upper()):
                with self.subTest(action=action, response=response), \
                        patch.object(agent.sys, "argv", ["exitflow", action]), \
                        patch.object(agent, "require_root"), patch("builtins.input", return_value=response), \
                        patch.object(agent, "cleanup_installation") as cleanup:
                    self.assertEqual(agent.main(), 0)
                    if response == action.upper():
                        cleanup.assert_called_once_with(action == "uninstall")
                    else:
                        cleanup.assert_not_called()
        with patch.object(agent.sys, "argv", ["exitflow", "uninstall"]), \
                patch.object(agent, "require_root"), patch("builtins.input", side_effect=EOFError), \
                patch.object(agent, "cleanup_installation") as cleanup:
            self.assertEqual(agent.main(), 1)
            cleanup.assert_not_called()

    def test_menu_reset_returns_to_menu_and_uninstall_exits(self):
        for choices, expected in ((["8", "RESET", "q"], False), (["9", "UNINSTALL"], True),
                                  (["9", "no", "q"], None)):
            with self.subTest(choices=choices), patch("builtins.input", side_effect=choices), \
                    patch.object(agent, "operate", return_value={"host": "test", "exits": []}), \
                    patch.object(agent, "cleanup_installation") as cleanup:
                agent.tui()
                if expected is None:
                    cleanup.assert_not_called()
                else:
                    cleanup.assert_called_once_with(expected)

    def test_manage_nodes_lists_parents_and_routes_peer_actions_to_selected_node(self):
        parent = {"id": "ef00000001", "label": "Node A", "protocol": "wireguard", "kind": "interface", "active": True}
        peer = {"id": "ef00000002", "label": "Peer A", "protocol": "wireguard", "kind": "peer", "active": True,
                "address": "203.0.113.9", "parent_id": parent["id"], "port": 51820}
        slots = [{"parent_id": parent["id"], "address": peer["address"], "available": False},
                 {"parent_id": parent["id"], "address": "203.0.113.10", "available": True}]
        info = {"exits": [peer, parent], "server_interfaces": [parent], "peer_slots": slots}
        def operation(action, **fields):
            if action == "list":
                return info
            return peer if fields.get("id") == peer["id"] else parent

        choices = ["1", "1", "2", "3", "5", "a", "1", "New peer", "1",
                   "1", "Renamed", "", "", "", "3", "y", "q", "4", "y", "q"]
        with patch.object(agent, "menu_operation", side_effect=operation) as call, \
                patch("builtins.input", side_effect=choices):
            agent.manage_nodes()
        mutations = [(item.args, item.kwargs) for item in call.call_args_list if item.args[0] not in {"list", "get"}]
        self.assertEqual(mutations, [
            (("start",), {"id": parent["id"]}),
            (("stop",), {"id": parent["id"]}),
            (("restart",), {"id": parent["id"]}),
            (("create",), {"protocol": "wireguard", "parent_id": parent["id"], "address": "203.0.113.10",
                           "label": "New peer"}),
            (("update",), {"id": peer["id"], "label": "Renamed"}),
            (("remove",), {"id": peer["id"]}),
            (("remove",), {"id": parent["id"], "confirm_dependents": True}),
        ])

    def test_manage_peers_disallows_addition_when_node_has_no_free_ip(self):
        parent = {"id": "ef00000001", "label": "Node A"}
        info = {"exits": [], "server_interfaces": [parent], "peer_slots": [
            {"parent_id": parent["id"], "address": "203.0.113.9", "available": False},
            {"parent_id": "ef00000003", "address": "203.0.113.10", "available": True},
        ]}
        with patch.object(agent, "menu_operation", return_value=info) as call, \
                patch("builtins.input", side_effect=["a", "q"]), patch.object(agent, "menu_error") as error:
            agent.manage_peers(parent)
        self.assertTrue(all(item.args == ("list",) for item in call.call_args_list))
        self.assertIn("No assigned public IPv4", str(error.call_args.args[0]))

    def test_interactive_menu_preserves_selection_and_confirmation(self):
        info = {"host": "test", "interfaces": [], "exits": [], "sstp": False}
        result = subprocess.CompletedProcess([], 0, "active\n")
        with patch.dict(agent.os.environ, TERM="xterm-256color"), \
                patch.object(agent.terminal, "interactive", return_value=True), \
                patch.object(agent.terminal, "choose", side_effect=["8", "q"]) as choose, \
                patch.object(agent, "operate", return_value=info), \
                patch.object(agent, "command", return_value=result), \
                patch("builtins.input", side_effect=["RESET", ""]), \
                patch.object(agent, "cleanup_installation") as cleanup:
            agent.tui()
        cleanup.assert_called_once_with(False)
        self.assertEqual(choose.call_args_list[0].args[-1], "1")
        self.assertEqual(choose.call_args_list[1].args[-1], "8")

    def test_interactive_menu_falls_back_when_terminal_setup_fails(self):
        with patch.dict(agent.os.environ, TERM="unknown"), \
                patch.object(agent.terminal, "interactive", return_value=True), \
                patch.object(agent.terminal, "choose", return_value=None), \
                patch.object(agent, "operate", return_value={"host": "test", "exits": []}), \
                patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0, "")), \
                patch("builtins.input", return_value="q") as prompt:
            agent.tui()
        prompt.assert_called_once_with("> ")

    def test_verified_bootstrap_upgrades_existing_agent_without_invoking_install(self):
        binary = self.root / "exitflow"
        binary.write_bytes(b"old")
        downloaded = self.root / "verified-agent"
        downloaded.write_bytes(b"new")
        units = self.root / "units"
        units.mkdir()
        (units / "exitflow-agent.service").touch()
        with patch.object(agent, "BINARY", binary), patch.object(agent, "SYSTEMD_DIR", units), \
                patch.object(agent.sys, "executable", str(downloaded)), \
                patch.object(agent.sys, "frozen", True, create=True), \
                patch.object(agent, "agent_version", return_value="2.0.129"), \
                patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0, "2.0.105")) as command:
            with agent.agent_update_directory():
                with self.assertRaisesRegex(agent.AgentError, "already running"):
                    agent.upgrade_installed_agent()
            self.assertTrue(agent.upgrade_installed_agent())
        self.assertEqual(binary.read_bytes(), b"new")
        self.assertEqual(command.call_args.args,
                         ("systemctl", "--job-mode=ignore-dependencies", "restart", "exitflow-agent.service"))

    def test_update_verifies_download_and_rolls_back_if_service_fails(self):
        binary = self.root / "exitflow"
        original, candidate = b"previous binary", b"new binary"
        identity = {self.root / "https.pem": b"management certificate",
                    self.root / "https.key": b"management key",
                    self.root / "exits/efbb460788/ca.pem": b"SSTP root",
                    self.root / "exits/efbb460788/server.pem": b"SSTP certificate",
                    self.root / "exits/efbb460788/server.key": b"SSTP key"}
        for path, contents in identity.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        binary.write_bytes(original)
        binary.chmod(0o755)
        self.enterContext(patch.object(agent, "BINARY", binary))
        self.enterContext(patch.object(agent.sys, "executable", str(binary)))
        self.enterContext(patch.object(agent, "agent_version", return_value="1.2.40"))
        self.enterContext(patch.object(agent.platform, "machine", return_value="x86_64"))
        manifest = b'{"tag_name":"v1.2.41"}'
        checksum = (hashlib.sha256(candidate).hexdigest() + "  exitflow-agent-linux-amd64\n").encode()
        with patch.object(agent, "read_url", side_effect=[manifest, checksum]), \
                patch.object(agent, "urlopen", return_value=io.BytesIO(b"tampered")), \
                patch.object(agent, "command") as command:
            with self.assertRaisesRegex(agent.AgentError, "verify"):
                agent.update_binary()
            command.assert_not_called()
        self.assertEqual(binary.read_bytes(), original)

        new_version = subprocess.CompletedProcess([], 0, "1.2.41\n")
        old_version = subprocess.CompletedProcess([], 0, "1.2.40\n")
        service_call = ("systemctl", "--job-mode=ignore-dependencies", "restart", "exitflow-agent.service")
        status_call = ("systemctl", "show", "exitflow-agent.service", "--no-pager",
                       "--property=ActiveState,SubState,Result,Job")
        result = subprocess.CompletedProcess([], 0, "ActiveState=failed")
        with patch.object(agent, "read_url", side_effect=[manifest, checksum]), \
                patch.object(agent, "urlopen", return_value=io.BytesIO(candidate)), \
                patch.object(agent, "command", side_effect=[new_version, old_version, agent.AgentError("restart"),
                                                             result, result]) as command:
            with self.assertRaisesRegex(agent.AgentError, "restored"):
                agent.update_binary()
            self.assertEqual([call.args for call in command.call_args_list[-3:]],
                             [service_call, status_call, service_call])
            self.assertEqual(command.call_args_list[-1].kwargs,
                             {"live": True, "timeout": agent.service_manager.RESTART_TIMEOUT})
        self.assertEqual(binary.read_bytes(), original)

        def replace_before_failure(*args, **kwargs):
            newer = self.root / "newer"
            newer.write_bytes(b"newer binary")
            newer.replace(binary)
            raise agent.AgentError("restart")

        with patch.object(agent, "read_url", side_effect=[manifest, checksum]), \
                patch.object(agent, "urlopen", return_value=io.BytesIO(candidate)), \
                patch.object(agent, "command", side_effect=[new_version, old_version, result]), \
                patch.object(agent.service_manager, "restart", side_effect=replace_before_failure):
            with self.assertRaisesRegex(agent.AgentError, "changed during activation"):
                agent.update_binary()
        self.assertEqual(binary.read_bytes(), b"newer binary")
        binary.write_bytes(original)

        units = self.root / "units"
        units.mkdir()
        (units / "exitflow-exit@.service").touch()
        self.enterContext(patch.object(agent, "SYSTEMD_DIR", units))
        systemd_calls = []

        def update_command(*args, **kwargs):
            if args[0] == "systemctl":
                systemd_calls.append(args)
                return subprocess.CompletedProcess([], 0, "")
            return new_version if args[2] != str(binary) else old_version

        with patch.object(agent, "read_url", side_effect=[manifest, checksum]), \
                patch.object(agent, "urlopen", return_value=io.BytesIO(candidate)), \
                patch.object(agent, "command", side_effect=update_command):
            self.assertTrue(agent.update_binary())
        self.assertEqual(systemd_calls, [("systemctl", "daemon-reload"), service_call])
        self.assertIn("PartOf=exitflow-agent.service", (units / "exitflow-exit@.service").read_text())
        self.assertIn("RemainAfterExit=yes", (units / "exitflow-exit@.service").read_text())
        self.assertIn("TCPMSS", (self.root / "optimize.sh").read_text())
        self.assertEqual((self.root / "optimize.sh").stat().st_mode & 0o777, 0o755)
        self.assertEqual(binary.read_bytes(), candidate)
        self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
        self.assertEqual({path: path.read_bytes() for path in identity}, identity)

    def test_old_peer_metadata_migrates_once_to_sqlite(self):
        node = {"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8", "label": "Old"}
        folder = agent.node_dir(node)
        folder.mkdir(parents=True)
        (folder / "node.json").write_text(json.dumps(node))
        self.assertEqual(agent.nodes(), [node])
        self.assertTrue((self.root / "agent.sqlite3").is_file())
        edited = {**node, "label": "Renamed"}
        agent.save_node(edited)
        self.assertEqual(agent.read_node(node["id"]), edited)
        agent.delete_node(node["id"])
        self.assertEqual(agent.nodes(), [])

    def test_configure_https_does_not_replace_an_incomplete_existing_identity(self):
        for name in ("https.pem", "https.key"):
            with self.subTest(name=name), patch.object(agent, "load_config"), patch.object(agent, "command") as command:
                (self.root / ".env").touch()
                identity_file = self.root / name
                identity_file.write_bytes(b"existing identity")
                with self.assertRaisesRegex(agent.AgentError, "Restore the original TLS identity"):
                    agent.configure_http()
                self.assertEqual(identity_file.read_bytes(), b"existing identity")
                command.assert_not_called()
                identity_file.unlink()

    def test_wizard_port_is_saved_and_restart_loads_an_edited_port(self):
        units = self.root / "units"
        units.mkdir()
        (self.root / "https.pem").touch()
        (self.root / "https.key").touch()
        with patch.object(agent, "SYSTEMD_DIR", units), patch.dict(agent.os.environ, {}, clear=True), \
                patch.object(agent, "public_host", return_value="agent.example"), \
                patch.object(agent, "random_management_port", wraps=agent.random_management_port) as random_port:
            initial = agent.configure_http()
            self.assertTrue(1024 <= int(initial["PORT"]) <= 65535)
            self.assertEqual(agent.configure_http()["PORT"], initial["PORT"])
            random_port.assert_called_once_with()
        env = self.root / ".env"
        env.write_text(env.read_text().replace("EXITFLOW_PORT=" + initial["PORT"], 'EXITFLOW_PORT="9443"'))
        with patch.object(agent, "command") as command, patch.object(agent, "print_link") as print_link:
            agent.restart_http()
        command.assert_called_once_with("systemctl", "restart", "exitflow-agent.service")
        print_link.assert_called_once_with()
        self.assertEqual(agent.load_config()["PORT"], "9443")

    def test_multiple_ipv4s_get_independent_peers_and_source_nat(self):
        def host_command(*args, **kwargs):
            if args[:4] == ("ip", "-j", "-4", "route") and args[4] == "get":
                return subprocess.CompletedProcess(args, 0, '[{"dev":"eth0","gateway":"203.0.113.1"}]')
            if args[:4] == ("ip", "-j", "-4", "route"):
                return subprocess.CompletedProcess(args, 0, '[{"dst":"10.245.0.0/30"}]')
            if args[:2] == ("wg", "genkey"):
                return subprocess.CompletedProcess(args, 0, "private-key-material\n")
            if args[:2] in (("wg", "genpsk"), ("wg", "pubkey")):
                return subprocess.CompletedProcess(args, 0, "key-material\n")
            if args[0] == "iptables" and "-C" in args:
                return subprocess.CompletedProcess(args, 1, "")
            return subprocess.CompletedProcess(args, 0, "")

        with patch.object(agent, "command", side_effect=host_command) as mocked:
            first = agent.operate({"action": "create", "protocol": "wireguard",
                                   "label": "First", "port": 51820, **self.addresses[0]})
            second = agent.operate({"action": "create", "protocol": "wireguard",
                                    "label": "Second", "port": 51821, **self.addresses[1]})
            self.assertNotEqual(first["id"], second["id"])
            self.assertNotEqual(first["pool"], second["pool"])
            self.assertEqual(first["pool"], "10.245.0.4/30")
            self.assertNotIn("private-key-material", json.dumps(agent.operate({"action": "list"})))
            for node in [first, second]:
                agent.firewall(node, True)
                client = agent.operate({"action": "export", "id": node["id"]})
                self.assertIn(f"Endpoint = {node['address']}:{node['port']}", client["config"])
                self.assertEqual((agent.node_dir(node) / "client.conf").stat().st_mode & 0o777, 0o600)
            nat = [call.args for call in mocked.call_args_list if "-I" in call.args and "SNAT" in call.args]
            self.assertEqual([args[-1] for args in nat], ["203.0.113.8", "203.0.113.9"])
            with self.assertRaises(agent.AgentError):
                agent.operate({"action": "create", "protocol": "wireguard",
                               "label": "Duplicate", "port": 51820, **self.addresses[1]})

    def test_inventory_queries_all_exit_states_in_one_systemctl_call(self):
        current = [{"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8"},
                   {"id": "ef00000002", "protocol": "wireguard", "address": "203.0.113.9"}]
        output = ("Id=exitflow-exit@ef00000001.service\nActiveState=active\nUnitFileState=enabled\n\n"
                  "Id=exitflow-exit@ef00000002.service\nActiveState=inactive\nUnitFileState=disabled\n")
        with patch.object(agent, "nodes", return_value=current), \
                patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0, output)) as command:
            exits = agent.list_interfaces()["exits"]
        self.assertEqual([(item["active"], item["enabled"]) for item in exits], [(True, True), (False, False)])
        command.assert_called_once_with("systemctl", "show", "--no-pager", "--property=Id,ActiveState,UnitFileState,Result,ExecMainStatus",
                                       "--", "exitflow-exit@ef00000001.service", "exitflow-exit@ef00000002.service",
                                       check=False)

    def test_list_keeps_sstp_slots_available_when_an_exit_uses_the_address(self):
        existing = [
            {"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8"},
            {"id": "ef00000002", "protocol": "wireguard", "address": "203.0.113.9"},
            {"id": "ef00000003", "protocol": "sstp", "address": "203.0.113.8"},
        ]
        with patch.object(agent, "nodes", return_value=existing), patch.object(agent, "public", side_effect=lambda node, *args: node), \
                patch.object(agent, "accel_binary", return_value=Path("/opt/accel-pppd")):
            slots = agent.operate({"action": "list"})["slots"]
        self.assertEqual(len(slots), 4)
        sstp_slots = [slot for slot in slots if slot["protocol"] == "sstp"]
        self.assertEqual(len(sstp_slots), 2)
        self.assertTrue(all(slot["available"] for slot in sstp_slots))
        self.assertEqual(next(slot for slot in sstp_slots if slot["address"] == "203.0.113.8")["peer_id"],
                         "ef00000003")
        self.assertTrue(all(slot["peer_id"] is not None for slot in slots if slot["protocol"] == "wireguard"))

    def provisioning_host(self, routes=(), listeners=""):
        def host_command(*args, **kwargs):
            if args[:5] == ("ip", "-j", "-4", "route", "get"):
                output = '[{"dev":"eth0","gateway":"203.0.113.1"}]'
            elif args[:5] == ("ip", "-j", "-4", "route", "show"):
                output = json.dumps([{"dst": route} for route in routes])
            elif args[0] == "ss":
                output = listeners
            else:
                output = "key-material\n"
            return subprocess.CompletedProcess(args, 0, output)

        return self.enterContext(patch.object(agent, "command", side_effect=host_command))

    def create_peer(self, **fields):
        return agent.operate({"action": "create", "label": "Optional fields", "protocol": "wireguard",
                              **self.addresses[0], **fields})

    def create_server_interface(self, request_id="a" * 32):
        return agent.operate({"action": "create", "server_interface": True, "protocol": "wireguard",
                              "label": "Router node", **self.addresses[0], "request_id": request_id})

    def test_server_node_creation_is_idempotent_and_has_no_peer_resources(self):
        command = self.provisioning_host()
        first = self.create_server_interface()
        second = self.create_server_interface()
        self.assertEqual(second["id"], first["id"])
        self.assertEqual(agent.nodes(), [{**agent.read_node(first["id"])}])
        self.assertEqual(agent.read_node(first["id"])["kind"], "interface")
        self.assertEqual(agent.child_nodes(first["id"]), [])
        self.assertEqual(sum(call.args[:2] == ("wg", "genkey") for call in command.call_args_list), 1)

    def test_wireguard_defaults_are_one_second_on_agent_and_client_and_allow_zero_override(self):
        command = self.provisioning_host()
        parent = self.create_server_interface()
        peer = agent.operate({"action": "create", "parent_id": parent["id"], "protocol": "wireguard",
                              "label": "Keepalive peer", **self.addresses[0]})
        self.assertEqual(agent.read_node(parent["id"])["keepalive"], 1)
        self.assertEqual(agent.read_node(peer["id"])["keepalive"], 1)
        config = agent.operate({"action": "export", "id": peer["id"]})["config"]
        self.assertIn("PersistentKeepalive = 1\n", config)
        server_config = agent.node_dir(parent) / (parent["id"] + ".conf")
        self.assertIn("PersistentKeepalive = 1\n", server_config.read_text())
        self.assertTrue(any("persistent-keepalive" in call.args and call.args[-1] == "1"
                            for call in command.call_args_list))
        agent.operate({"action": "update", "id": peer["id"], "keepalive": 0})
        self.assertIn("PersistentKeepalive = 0\n", agent.operate({"action": "export", "id": peer["id"]})["config"])
        self.assertIn("PersistentKeepalive = 0\n", server_config.read_text())

    def test_suspending_peer_detaches_membership_and_start_reloads_inherited_defaults(self):
        command = self.provisioning_host()
        parent = self.create_server_interface()
        peer = agent.operate({"action": "create", "parent_id": parent["id"], "protocol": "wireguard",
                              "label": "Peer", **self.addresses[0]})
        parent_config = agent.node_dir(parent) / (parent["id"] + ".conf")
        self.assertIn("[Peer]", parent_config.read_text())
        agent.operate({"action": "update", "id": peer["id"], "enabled": False})
        self.assertTrue(agent.read_node(peer["id"])["peer_suspended"])
        self.assertNotIn("[Peer]", parent_config.read_text())
        self.assertTrue(any(call.args[0:3] == ("wg", "set", parent["id"]) and call.args[-1] == "remove"
                            for call in command.call_args_list))
        agent.operate({"action": "update", "id": parent["id"], "endpoint": "10.12.0.8", "keepalive": 0})
        agent.operate({"action": "update", "id": peer["id"], "enabled": True})
        self.assertIn("[Peer]", parent_config.read_text())
        self.assertFalse(agent.read_node(peer["id"])["peer_suspended"])
        exported = agent.operate({"action": "export", "id": peer["id"]})["config"]
        self.assertIn(f"Endpoint = 10.12.0.8:{parent['port']}", exported)
        self.assertIn("PersistentKeepalive = 0", exported)
        agent.operate({"action": "update", "id": parent["id"], "endpoint_port": 51829})
        exported = agent.operate({"action": "export", "id": peer["id"]})["config"]
        self.assertIn("Endpoint = 10.12.0.8:51829", exported)
        inventory = agent.operate({"action": "list"})
        self.assertEqual(next(row for row in inventory["exits"] if row["id"] == peer["id"])["endpoint_port"], 51829)
        agent.operate({"action": "restart", "id": peer["id"]})
        self.assertIn("Endpoint = 10.12.0.8:51829",
                      agent.operate({"action": "export", "id": peer["id"]})["config"])
        agent.operate({"action": "update", "id": peer["id"], "endpoint": "proxy.example", "endpoint_port": 51999})
        agent.operate({"action": "restart", "id": peer["id"]})
        self.assertIn("Endpoint = proxy.example:51999",
                      agent.operate({"action": "export", "id": peer["id"]})["config"])
        agent.operate({"action": "update", "id": peer["id"], "endpoint": None})
        agent.operate({"action": "restart", "id": peer["id"]})
        self.assertIn("Endpoint = 10.12.0.8:51999",
                      agent.operate({"action": "export", "id": peer["id"]})["config"])
        agent.operate({"action": "update", "id": peer["id"], "inherit_defaults": True})
        agent.operate({"action": "restart", "id": peer["id"]})
        self.assertEqual(agent.read_node(peer["id"])["endpoint"], "10.12.0.8")

    def test_server_peer_inherits_chr_defaults_and_exports_selected_allowed_ips(self):
        self.provisioning_host()
        parent = self.create_server_interface()
        updated = agent.operate({"action": "update", "id": parent["id"], "endpoint": "10.12.0.8",
                                 "endpoint_port": 51829, "keepalive": 0})
        self.assertEqual(updated["port"], parent["port"])
        request = {"action": "create", "parent_id": parent["id"], "protocol": "wireguard", "label": "Peer"}
        scoped = agent.operate({**request, **self.addresses[0], "allowed_mode": "node"})
        internet = agent.operate({**request, **self.addresses[1],
                                  "endpoint": "tunnel.example", "keepalive": 17})
        scoped_config = agent.operate({"action": "export", "id": scoped["id"]})["config"]
        internet_config = agent.operate({"action": "export", "id": internet["id"]})["config"]
        self.assertIn(f"AllowedIPs = {scoped['local']}/32", scoped_config)
        self.assertIn("Endpoint = 10.12.0.8:51829", scoped_config)
        self.assertIn("PersistentKeepalive = 0", scoped_config)
        self.assertIn("AllowedIPs = 0.0.0.0/0", internet_config)
        self.assertEqual(internet["allowed_mode"], "internet")
        self.assertIn("Endpoint = tunnel.example:51829", internet_config)
        self.assertIn("PersistentKeepalive = 17", internet_config)
        updated = agent.operate({"action": "update", "id": scoped["id"], "allowed_mode": "internet"})
        self.assertEqual(updated["allowed_mode"], "internet")
        self.assertIn("AllowedIPs = 0.0.0.0/0", agent.operate({"action": "export", "id": scoped["id"]})["config"])
        with self.assertRaises(agent.AgentError):
            agent.operate({"action": "update", "id": scoped["id"], "allowed_mode": "invalid"})

    def test_wireguard_dashboards_share_a_node_and_egress_with_independent_peers(self):
        self.provisioning_host()
        parent = self.create_server_interface()
        request = {"action": "create", "parent_id": parent["id"], "protocol": "wireguard",
                   "label": "Peer", **self.addresses[0]}
        owner_a, owner_b = "1" * 32, "2" * 32
        first_request = {**request, "dashboard_owner": owner_a, "request_id": "c" * 32,
                         "client_public_key": base64.b64encode(bytes([1]) * 32).decode()}
        first = agent.operate(first_request)
        self.assertEqual(agent.operate(first_request)["id"], first["id"])
        with self.assertRaises(agent.ExitConflict):
            agent.operate({**first_request, "dashboard_owner": owner_b})
        with self.assertRaises(agent.ExitConflict):
            agent.operate({**first_request, "request_id": "d" * 32})
        before = agent.operate({"action": "list", "dashboard_owner": owner_b})
        self.assertTrue(next(slot["available"] for slot in before["peer_slots"] if slot["address"] == first["address"]))
        second = agent.operate({**request, "dashboard_owner": owner_b, "client_public_key": base64.b64encode(bytes([2]) * 32).decode()})
        self.assertEqual(first["address"], second["address"])
        self.assertNotEqual(first["remote"], second["remote"])
        for owner, own, other in [(owner_a, first, second), (owner_b, second, first)]:
            listing = agent.operate({"action": "list", "dashboard_owner": owner})
            self.assertEqual([row["id"] for row in listing["exits"] if row["kind"] == "peer"], [own["id"]])
            self.assertEqual(listing["server_interfaces"][0]["id"], parent["id"])
            self.assertTrue(listing["server_interfaces"][0]["has_other_dashboard_peers"])
            self.assertNotIn(owner, json.dumps(listing))
            self.assertTrue(agent.operate({"action": "get", "id": own["id"], "dashboard_owner": owner})["dashboard_owned"])
            self.assertIn(own["remote"], agent.operate({"action": "export", "id": own["id"], "dashboard_owner": owner})["config"])
            for action in ("get", "export", "update", "start", "stop", "restart", "remove"):
                with self.assertRaises(agent.ExitConflict):
                    agent.operate({"action": action, "id": other["id"], "dashboard_owner": owner})
        with self.assertRaises(agent.ExitConflict):
            agent.operate({"action": "remove", "id": parent["id"], "dashboard_owner": owner_a,
                           "confirm_dependents": True})
        self.assertEqual(len(agent.operate({"action": "list"}, local_admin=True)["exits"]), 3)

    def test_custom_peer_assigns_address_once_and_retries_with_same_identity(self):
        command = self.provisioning_host()
        parent = self.create_server_interface()
        original = command.side_effect
        units = self.root / "units"
        self.enterContext(patch.object(agent, "SYSTEMD_DIR", units))

        def custom_command(*args, **kwargs):
            if args == ("ip", "-j", "-4", "address", "show"):
                rows = [{"ifname": row["interface"], "addr_info": [{"local": row["address"], "prefixlen": 32}]}
                        for row in self.addresses]
                return subprocess.CompletedProcess(args, 0, json.dumps(rows))
            if args == ("ip", "-j", "-4", "route", "show", "table", "main", "default"):
                return subprocess.CompletedProcess(args, 0, '[{"dev":"eth0"}]')
            if args[:4] == ("ip", "-4", "address", "add"):
                self.addresses.append({"address": args[4].split('/')[0], "interface": args[6]})
                return subprocess.CompletedProcess(args, 0, '')
            return original(*args, **kwargs)

        command.side_effect = custom_command
        request = {"action": "create", "protocol": "wireguard", "parent_id": parent["id"],
                   "address": "203.0.113.10", "ensure_address": True, "request_id": "c" * 32,
                   "dashboard_owner": "a" * 32, "label": "Custom IP"}
        first = agent.operate(request)
        retry = agent.operate(request)
        self.assertEqual(first["id"], retry["id"])
        self.assertEqual(first["address"], "203.0.113.10")
        self.assertEqual(agent.read_node(first["id"])["interface"], "eth0")
        self.assertEqual(len([call for call in command.call_args_list if call.args[:4] == ("ip", "-4", "address", "add")]), 1)
        self.assertTrue((units / agent.host_addresses.UNIT).is_file())
        self.assertEqual(agent.host_addresses.records(self.root), [{"address": "203.0.113.10/32", "interface": "eth0"}])
        agent.operate({"action": "remove", "id": first["id"], "dashboard_owner": "a" * 32})
        self.assertTrue((self.root / agent.host_addresses.MANIFEST).is_file(), "Peer removal keeps host address persistence")

    def test_bulk_removal_groups_services_and_preserves_parent_and_foreign_peer_config(self):
        command = self.provisioning_host()
        parent = self.create_server_interface()
        request = {"action": "create", "protocol": "wireguard", "parent_id": parent["id"], "label": "Batch peer"}
        keys = [base64.b64encode(bytes([value]) * 32).decode() for value in (1, 2, 3)]
        own = [agent.operate({**request, **address, "dashboard_owner": "a" * 32,
                              "client_public_key": public_key})
               for address, public_key in zip(self.addresses, keys[:2])]
        other = agent.operate({**request, **self.addresses[0], "dashboard_owner": "b" * 32,
                               "client_public_key": keys[2]})
        command.reset_mock()
        result = agent.operate({"action": "bulk-remove", "ids": [peer["id"] for peer in own], "dashboard_owner": "a" * 32})
        self.assertEqual(result["removed_ids"], [peer["id"] for peer in own])
        self.assertEqual([peer["id"] for peer in agent.child_nodes(parent["id"])], [other["id"]])
        config = (agent.node_dir(parent) / (parent["id"] + ".conf")).read_text()
        self.assertIn(keys[2], config)
        for public_key in keys[:2]:
            self.assertNotIn(public_key, config)
        self.assertTrue(agent.read_node(parent["id"]))
        service_calls = [call.args for call in command.call_args_list if call.args[:3] == ("systemctl", "disable", "--now")]
        self.assertEqual(service_calls, [("systemctl", "disable", "--now", *(agent.UNIT + peer["id"] + ".service" for peer in own))])

    def test_server_peer_retry_keeps_one_stable_public_ip_allocation(self):
        command = self.provisioning_host()
        parent = self.create_server_interface()
        request_id = "b" * 32
        payload = {"action": "create", "parent_id": parent["id"], "protocol": "wireguard",
                   "label": "Peer egress", "address": self.addresses[1]["address"],
                   "interface": self.addresses[1]["interface"], "request_id": request_id}
        first = agent.operate(payload)
        second = agent.operate(payload)
        self.assertEqual(second["id"], first["id"])
        self.assertEqual(len(agent.child_nodes(parent["id"])), 1)
        self.assertEqual(agent.read_node(first["id"])["address"], self.addresses[1]["address"])
        self.assertEqual(sum(call.args[:2] == ("wg", "genkey") for call in command.call_args_list), 2)

    def test_server_node_rename_only_updates_metadata(self):
        node = {"id": "ef00000001", "kind": "interface", "protocol": "wireguard", "label": "Old",
                "address": self.addresses[0]["address"], "interface": "eth0", "endpoint": self.addresses[0]["address"],
                "port": 51820, "pool": "10.245.0.0/24", "local": "10.245.0.1", "private_key": "stable-key"}
        agent.save_node(node)
        with patch.object(agent, "configure_wireguard_parent") as configure, \
                patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0, "")) as command:
            updated = agent.operate({"action": "update", "id": node["id"], "label": "Renamed"})
        configure.assert_not_called()
        self.assertEqual(updated["label"], "Renamed")
        self.assertEqual({key: value for key, value in agent.read_node(node["id"]).items() if key != "label"},
                         {key: value for key, value in node.items() if key != "label"})
        self.assertEqual(command.call_count, 1)
        self.assertEqual(command.call_args.args[:2], ("systemctl", "show"))

    def test_wireguard_optional_values_reach_server_and_export(self):
        self.provisioning_host()
        node = self.create_peer(port=51820, dns=["9.9.9.9", "1.0.0.1"], mtu="1380",
                                client_address="10.77.8.1/30", listen_port="52999")
        self.assertEqual((node["pool"], node["local"], node["remote"]),
                         ("10.77.8.0/30", "10.77.8.2", "10.77.8.1"))
        self.assertEqual(agent.read_node(node["id"])["mtu"], 1380)
        config = agent.operate({"action": "export", "id": node["id"]})["config"]
        for setting in ("DNS = 9.9.9.9, 1.0.0.1", "MTU = 1380", "Address = 10.77.8.1/30",
                        "ListenPort = 52999", "Endpoint = 203.0.113.8:51820"):
            self.assertIn(setting, config)
        server = (agent.node_dir(node) / (node["id"] + ".conf")).read_text()
        for setting in ("Address = 10.77.8.2/30", "AllowedIPs = 10.77.8.1/32", "MTU = 1380"):
            self.assertIn(setting, server)

    def test_blank_wireguard_values_allocate_and_keep_legacy_export_defaults(self):
        self.provisioning_host()
        with patch.object(agent.secrets, "randbelow", return_value=0):
            node = self.create_peer(port=" ", dns="", mtu=None, client_address="", listen_port="")
        self.assertEqual(node["port"], 49152)
        config = agent.operate({"action": "export", "id": node["id"]})["config"]
        for setting in ("DNS = 1.1.1.1", "MTU = 1420", f"Address = {node['remote']}/32"):
            self.assertIn(setting, config)
        self.assertNotIn("ListenPort", config)
        legacy = {key: value for key, value in node.items()
                  if key not in {"dns", "mtu", "client_address", "listen_port"}}
        agent.configure_wireguard(legacy)
        self.assertEqual((agent.node_dir(node) / "client.conf").read_text(), config)

    def test_dns_accepts_single_and_comma_separated_ipv4(self):
        for value, expected in (("9.9.9.9", "9.9.9.9"),
                                ("9.9.9.9, 1.1.1.1", "9.9.9.9, 1.1.1.1")):
            with self.subTest(value=value):
                self.assertEqual(agent.provisioning_fields({"dns": value}, "wireguard")["dns"], expected)

    def test_invalid_optional_values_fail_before_provisioning_side_effects(self):
        invalid = [{"dns": value} for value in ("example.org", "::1", "1.1.1.1\nMTU=1200", ["1.1.1.1", 2])]
        invalid += [{"mtu": value} for value in (True, 0, 575, 9001, "1400\n", 1420.0)]
        invalid += [{"client_address": value} for value in
                    ("10.5.0.0/30", "10.5.0.3/30", "10.5.0.2/24", "10.5.0.2", "::1/32", 32)]
        invalid += [{key: value} for key in ("port", "listen_port") for value in (0, 65536, True, "abc")]
        with patch.object(agent, "command") as command, patch.object(agent, "save_node") as save:
            for fields in invalid:
                with self.subTest(fields=fields), self.assertRaises(agent.AgentError):
                    self.create_peer(**fields)
            command.assert_not_called()
            save.assert_not_called()
        self.assertFalse((self.root / "exits").exists())

    def test_custom_pool_checks_host_routes_and_other_peers(self):
        self.provisioning_host(routes=["10.77.0.0/16"])
        with self.assertRaisesRegex(agent.ExitConflict, "overlaps"):
            self.create_peer(client_address="10.77.8.2/32")
        self.assertFalse((self.root / "exits").exists())
        first = self.create_peer(client_address="10.78.8.2/32")
        with self.assertRaisesRegex(agent.ExitConflict, "overlaps"):
            self.create_peer(**self.addresses[1], client_address="10.78.8.1/30")
        self.assertEqual(len(agent.nodes()), 1)
        self.assertEqual(agent.nodes()[0]["id"], first["id"])

    def test_port_allocator_checks_protocol_address_and_managed_reservations(self):
        listeners = "UNCONN 0 0 0.0.0.0:49152 0.0.0.0:*\nLISTEN 0 128 [::]:443 [::]:*\n"
        self.provisioning_host(listeners=listeners)
        existing = [{"protocol": "wireguard", "port": 49153, **self.addresses[1]}]
        with patch.object(agent.secrets, "randbelow", return_value=0):
            self.assertEqual(agent.select_port(existing, "wireguard", "203.0.113.8", "203.0.113.8", None), 49154)
            self.assertEqual(agent.select_port([], "sstp", "203.0.113.8", "203.0.113.8", ""), 49153)
        for proto, port in (("sstp", 443), ("wireguard", 49152), ("wireguard", 49153)):
            with self.subTest(proto=proto, port=port), self.assertRaises(agent.ExitConflict):
                agent.select_port(existing, proto, "203.0.113.8", "203.0.113.8", port)
        self.assertEqual(agent.select_port([], "sstp", "203.0.113.8", "203.0.113.8", 8443), 8443)

    def test_sstp_prefers_443_and_allows_listener_on_another_ipv4(self):
        self.provisioning_host(listeners="LISTEN 0 128 203.0.113.9:443 0.0.0.0:*\n")
        self.assertEqual(agent.select_port([], "sstp", "203.0.113.8", "203.0.113.8", None), 443)

    def test_restart_starts_an_inactive_sstp_peer_and_returns_refreshed_settings(self):
        peer = {"id": "efcd61cf70", "kind": "peer", "protocol": "sstp", "endpoint_port": 443}
        updated = {**peer, "endpoint_port": 8443}
        stopped = subprocess.CompletedProcess([], 3)
        with patch.object(agent, "read_node", return_value=peer), \
                patch.object(agent, "service", return_value=stopped) as service, \
                patch.object(agent, "refresh_sstp_member", return_value=updated), \
                patch.object(agent, "save_node"), patch.object(agent, "public", side_effect=dict):
            result = agent.operate({"action": "restart", "id": peer["id"]})
        self.assertEqual(result["endpoint_port"], 8443)
        service.assert_any_call(updated, "enable", "--now")
        self.assertEqual(service.call_count, 2)

    def test_sstp_node_creates_isolated_peer_and_restarts_with_inherited_defaults(self):
        command = self.provisioning_host()

        def make_tls(directory, endpoint):
            for filename in ("server.pem", "server.key"):
                (directory / filename).write_text(endpoint)
            (directory / "ca.pem").write_text(ssl.DER_cert_to_PEM_cert(endpoint.encode()))
            return str(directory / "server.pem"), str(directory / "server.key")

        with patch.object(agent, "accel_binary", return_value=Path("/opt/accel-pppd")), \
                patch.object(agent, "generate_tls", side_effect=make_tls), patch.object(agent, "validate_sstp_certificate"):
            group_request = {"action": "create", "server_interface": True, "protocol": "sstp", "label": "Node",
                             "request_id": "8" * 32, "endpoint_port": 8443, "keepalive": 90}
            node = agent.operate(group_request)
            self.assertEqual(node["id"], agent.operate(group_request)["id"])
            self.assertFalse(agent.node_dir(node).exists())
            payload = {"action": "create", "protocol": "sstp", "parent_id": node["id"], "label": "Peer",
                       **self.addresses[0], "request_id": "9" * 32}
            peer = agent.operate(payload)
            self.assertEqual(peer["id"], agent.operate(payload)["id"])
            self.assertEqual(peer["kind"], "peer")
            self.assertEqual(peer["parent_id"], node["id"])
            profile = json.loads(agent.operate({"action": "export", "id": peer["id"]})["config"])
            self.assertEqual((profile["port"], profile["keepalive"]), (8443, 90))
            slots = agent.list_interfaces()["peer_slots"]
            self.assertFalse(next(slot["available"] for slot in slots if slot["address"] == peer["address"]))
            with self.assertRaises(agent.ExitConflict):
                agent.operate({**payload, "request_id": "a" * 32})
            with self.assertRaises(agent.ExitConflict):
                agent.operate({"action": "remove", "id": node["id"]})
            agent.operate({"action": "update", "id": node["id"], "endpoint": "203.0.113.99", "keepalive": 77})
            agent.operate({"action": "restart", "id": peer["id"]})
            fresh = agent.operate({"action": "export", "id": peer["id"]})
            refreshed = json.loads(fresh["config"])
            self.assertEqual((refreshed["endpoint"], refreshed["keepalive"], refreshed["password"]),
                             ("203.0.113.99", 77, profile["password"]))
            self.assertEqual(ssl.PEM_cert_to_DER_cert(fresh["ca"]), b"203.0.113.99")
            self.assertEqual(fresh["ca_sha256"], hashlib.sha256(b"203.0.113.99").hexdigest())
            self.assertEqual(fresh["parent_id"], node["id"])
            agent.firewall(peer, True)
            self.assertTrue(any("-C" in call.args and peer["id"] + "+" in call.args for call in command.call_args_list))
            with patch.object(agent, "down"):
                agent.operate({"action": "remove", "id": peer["id"]})
            self.assertEqual(agent.operate({"action": "remove", "id": node["id"]}), {"removed": node["id"]})

    def test_multiple_sstp_exits_can_share_an_address_on_distinct_ports(self):
        self.provisioning_host()
        with patch.object(agent, "accel_binary", return_value=Path("/opt/accel-pppd")), \
                patch.object(agent, "configure_sstp"), patch.object(agent, "public", side_effect=lambda node, *args: node):
            first = agent.operate({"action": "create", "protocol": "sstp", "label": "First",
                                  **self.addresses[0], "port": 443})
            second = agent.operate({"action": "create", "protocol": "sstp", "label": "Second",
                                   **self.addresses[0], "port": 8443})
            self.assertNotEqual(first["id"], second["id"])
            self.assertEqual({node["port"] for node in agent.nodes()}, {443, 8443})
            with self.assertRaises(agent.ExitConflict):
                agent.operate({"action": "create", "protocol": "sstp", "label": "Collision",
                               **self.addresses[0], "port": 443})

    def test_unavailable_listeners_fail_before_files_or_metadata_are_written(self):
        with patch.object(agent, "command", side_effect=agent.AgentError("ss failed")):
            with self.assertRaisesRegex(agent.AgentError, "inspect host listeners"):
                self.create_peer()
        self.assertEqual(agent.nodes(), [])
        self.assertFalse((self.root / "exits").exists())

    def test_removed_peer_releases_custom_pool_port_and_routing_table(self):
        self.provisioning_host()
        first = self.create_peer(port=51820, client_address="10.77.8.2/32")
        with patch.object(agent, "down") as down:
            self.assertEqual(agent.operate({"action": "remove", "id": first["id"]}), {"removed": first["id"]})
        down.assert_called_once()
        self.assertEqual(agent.nodes(), [])
        self.assertFalse(agent.node_dir(first).exists())
        second = self.create_peer(port=51820, client_address="10.77.8.2/32")
        self.assertEqual((second["pool"], second["table"], second["port"]),
                          (first["pool"], first["table"], first["port"]))

    def test_remove_skips_cleanup_already_completed_by_systemd(self):
        self.provisioning_host()
        peer = self.create_peer()

        def stop(node, *args):
            self.assertEqual(args, ("disable", "--now"))
            (agent.node_dir(node) / "cleanup-complete").touch()

        with patch.object(agent, "service", side_effect=stop), patch.object(agent, "down") as down:
            self.assertEqual(agent.operate({"action": "remove", "id": peer["id"]}), {"removed": peer["id"]})
        down.assert_not_called()
        self.assertFalse(agent.node_dir(peer).exists())

    def test_create_request_id_recovers_a_lost_response_without_reprovisioning(self):
        self.provisioning_host()
        request_id = "1234567890abcdef" * 2
        first = self.create_peer(request_id=request_id)
        with patch.object(agent, "command") as command:
            second = self.create_peer(request_id=request_id)
        self.assertEqual(second["id"], first["id"])
        self.assertEqual(len(agent.nodes()), 1)
        self.assertEqual(command.call_count, 1)
        self.assertEqual(command.call_args.args[:2], ("systemctl", "show"))
        with self.assertRaises(agent.ExitConflict):
            self.create_peer(request_id=request_id, label="Another exit")
        with self.assertRaises(agent.AgentError):
            self.create_peer(request_id="invalid")

    def test_failed_provisioning_releases_allocations_for_retry(self):
        self.provisioning_host()
        with patch.object(agent, "service", side_effect=[agent.AgentError("start failed"),
                                                        subprocess.CompletedProcess([], 0, "")]):
            with self.assertRaisesRegex(agent.AgentError, "start failed"):
                self.create_peer(port=51820, client_address="10.77.8.2/32")
        self.assertEqual(agent.nodes(), [])
        self.assertEqual(list((self.root / "exits").iterdir()), [])
        self.create_peer(port=51820, client_address="10.77.8.2/32")

    def test_sstp_credentials_validate_before_tls_generation(self):
        self.enterContext(patch.object(agent, "accel_binary", return_value=Path("/opt/accel-pppd")))
        with patch.object(agent, "command") as command, patch.object(agent, "generate_tls") as tls:
            for key in ("username", "password"):
                for value in ("line\nbreak", "has spaces", 'quote"', "slash\\", "#comment", "x" * 257, 4):
                    with self.subTest(key=key, value=value), self.assertRaises(agent.AgentError):
                        self.create_peer(protocol="sstp", **{key: value})
            command.assert_not_called()
            tls.assert_not_called()
        self.assertFalse((self.root / "exits").exists())

    def test_sstp_optional_credentials_mtu_and_address_reach_export(self):
        self.provisioning_host()
        self.enterContext(patch.object(agent, "accel_binary", return_value=Path("/opt/accel-pppd")))
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        cert.write_text("certificate")
        key.write_text("private key")
        with patch.object(agent, "validate_sstp_certificate"):
            node = self.create_peer(protocol="sstp", username="router-user", password="router-secret",
                                    mtu=1380, client_address="10.77.8.1/32", cert=str(cert), key=str(key))
        self.assertEqual(node["port"], 443)
        directory = agent.node_dir(node)
        config = json.loads(agent.operate({"action": "export", "id": node["id"]})["config"])
        self.assertEqual((config["user"], config["password"], config["mtu"], config["client_address"]),
                         ("router-user", "router-secret", 1380, "10.77.8.1/32"))
        self.assertEqual((directory / "chap-secrets").read_text(), "router-user * router-secret 10.77.8.1\n")
        self.assertIn("mtu=1380\nmru=1380", (directory / "sstp.conf").read_text())
        self.assertNotIn("password", agent.read_node(node["id"]))
        self.assertNotIn("router-secret", json.dumps(agent.operate({"action": "list"})))
        self.assertIn("client_address", agent.operate({"action": "list"})["create_options"])
        with patch.object(agent, "down"):
            agent.operate({"action": "remove", "id": node["id"]})
        self.assertFalse(directory.exists())

    def test_blank_sstp_credentials_generate_independently(self):
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        cert.write_text("certificate")
        key.write_text("private key")
        node = {"id": "ef00000001", "endpoint": "203.0.113.8", "address": "203.0.113.8",
                "port": 443, "local": "10.245.0.1", "remote": "10.245.0.2"}
        agent.node_dir(node).mkdir(parents=True)
        for user, password, expected_user, expected_password in (("", " ", node["id"], "generated-secret"),
                                                                ("router", None, "router", "generated-secret"),
                                                                (None, "custom-secret", node["id"], "custom-secret")):
            with self.subTest(user=user, password=password), patch.object(agent, "validate_sstp_certificate"), \
                    patch.object(agent.secrets, "token_urlsafe", return_value="generated-secret"):
                agent.configure_sstp(node, {"username": user, "password": password, "cert": str(cert), "key": str(key)})
            profile = json.loads((agent.node_dir(node) / "client.json").read_text())
            self.assertEqual((profile["user"], profile["password"]), (expected_user, expected_password))
            self.assertEqual(profile["mtu"], 1460)
            self.assertEqual(profile["client_address"], "10.245.0.2/32")

    def test_edit_wireguard_endpoint_keeps_keys_and_rolls_back(self):
        self.provisioning_host()
        node = {"id": "ef00000001", "protocol": "wireguard", "address": "203.0.113.8",
                "endpoint": "203.0.113.8", "port": 51820, "label": "Old"}
        directory = agent.node_dir(node)
        directory.mkdir(parents=True)
        client = directory / "client.conf"
        server = directory / (node["id"] + ".conf")
        original = "PrivateKey = example-client-key\nEndpoint = 203.0.113.8:51820\n"
        client.write_text(original)
        server.write_text("PrivateKey = example-server-key\nListenPort = 51820\n")
        (directory / "node.json").write_text(json.dumps(node))
        data = {"action": "update", "id": node["id"], "port": 51900, "endpoint": "203.0.113.9"}
        good = subprocess.CompletedProcess([], 0, "")
        with patch.object(agent, "service", side_effect=[good, good, agent.AgentError("start"), good]):
            with self.assertRaisesRegex(agent.AgentError, "restored"):
                agent.operate(data)
        self.assertEqual(client.read_text(), original)
        self.assertEqual(agent.read_node(node["id"]), node)
        with patch.object(agent, "service", return_value=good):
            updated = agent.operate(data)
        self.assertEqual(updated["port"], 51900)
        self.assertIn("Endpoint = 203.0.113.9:51900", client.read_text())
        self.assertIn("example-client-key", client.read_text())
        self.assertIn("example-server-key", server.read_text())

    def test_address_change_restarts_only_enabled_peers_whose_egress_changed(self):
        def peer(n):
            return {"id": f"ef{n:08x}", "kind": "peer", "protocol": "wireguard",
                    "address": f"203.0.113.{n}", "interface": "eth0", "gateway": "203.0.113.1"}
        changed, unchanged, disabled = map(peer, (8, 9, 10))
        statuses = {row["id"]: {"active": True, "enabled": row is not disabled}
                    for row in (changed, unchanged, disabled)}
        addresses = [{"address": row["address"], "interface": "eth0"} for row in (changed, unchanged, disabled)]
        addresses.append({"address": "203.0.113.11", "interface": "eth0"})
        for row in (changed, unchanged):
            directory = agent.node_dir(row)
            directory.mkdir(parents=True)
            (directory / "policy-owned").write_text(json.dumps({"interface": row["interface"], "gateway": row["gateway"]}))
        with patch.object(agent, "nodes", return_value=[changed, unchanged, disabled]), \
                patch.object(agent.service_manager, "exit_statuses", return_value=statuses), \
                patch.object(agent, "wireguard_peer_egress", side_effect=[
                    {"interface": "eth0", "gateway": "203.0.113.254"},
                    {"interface": "eth0", "gateway": "203.0.113.1"},
                ]), patch.object(agent, "service") as service:
            agent.reconcile_wireguard_egress(addresses)
        service.assert_called_once_with(changed, "restart")

    def test_wireguard_peer_reloads_egress_and_cleans_up_the_installed_route(self):
        peer = {"id": "ef00000034", "kind": "peer", "protocol": "wireguard",
                "address": "203.0.113.8", "interface": "eth0", "gateway": "203.0.113.1"}
        agent.node_dir(peer).mkdir(parents=True)
        route = subprocess.CompletedProcess([], 0, '[{"dev":"eth1","gateway":"203.0.113.254"}]')
        with patch.object(agent, "inventory", return_value=[{"address": peer["address"], "interface": "eth1"}]), \
                patch.object(agent, "command", return_value=route), patch.object(agent, "policy") as policy, \
                patch.object(agent, "firewall") as firewall:
            complete = agent.node_dir(peer) / "cleanup-complete"
            complete.touch()
            agent.up(peer)
            self.assertFalse(complete.exists())
            agent.down(peer)
            self.assertTrue(complete.is_file())
        live = {**peer, "interface": "eth1", "gateway": "203.0.113.254"}
        self.assertEqual([call.args for call in policy.call_args_list], [(live, True), (live, False)])
        self.assertEqual([call.args for call in firewall.call_args_list], [(live, True), (live, False)])
        self.assertFalse((agent.node_dir(peer) / "policy-owned").exists())

    def test_reboot_reinstalls_peer_rules_using_its_persisted_ipv4(self):
        peer = {"id": "ef00000034", "kind": "peer", "protocol": "wireguard",
                "parent_id": "ef00000001", "address": "203.0.113.8", "remote": "10.245.0.2",
                "table": 11000, "interface": "eth0", "gateway": "203.0.113.1"}
        agent.save_node(peer)
        agent.save_node({"id": peer["parent_id"], "kind": "interface", "protocol": "wireguard"})
        agent.node_dir(peer).mkdir(parents=True)
        other = {"address": "203.0.113.9", "interface": "eth0"}
        saved = {"address": peer["address"], "interface": "eth1"}

        def run(*args, **kwargs):
            if args[:5] == ("ip", "-j", "-4", "route", "get"):
                return subprocess.CompletedProcess(args, 0, '[{"dev":"eth1","gateway":"203.0.113.254"}]')
            return subprocess.CompletedProcess(args, 1 if "-C" in args else 0, "")

        # The selected IP is late during startup, while an unrelated IP is present.
        with patch.object(agent, "inventory", side_effect=[[other], [other, saved]]), \
                patch.object(agent.time, "sleep"), patch.object(agent, "command", side_effect=run) as command:
            agent.up(agent.read_node(peer["id"]))
        calls = [call.args for call in command.call_args_list]
        self.assertTrue(any("SNAT" in args and "-I" in args and "--to-source" in args
                            and args[-1] == peer["address"] and "eth1" in args for args in calls))
        self.assertTrue(any(args[:4] == ("ip", "-4", "rule", "add")
                            and peer["remote"] + "/32" in args for args in calls))
        self.assertTrue(any(args[:4] == ("ip", "-4", "route", "add")
                            and "203.0.113.254" in args for args in calls))
        self.assertEqual(agent.read_node(peer["id"]), peer)

    def test_missing_saved_ipv4_never_falls_back_to_another_ip(self):
        with patch.object(agent, "inventory", return_value=[{"address": "203.0.113.9", "interface": "eth0"}]), \
                patch.object(agent.time, "monotonic", side_effect=[0, 10]), \
                patch.object(agent, "wireguard_peer_egress") as egress:
            with self.assertRaisesRegex(agent.AgentError, r"saved WireGuard peer IPv4 203\.0\.113\.8"):
                agent.wait_for_wireguard_egress("203.0.113.8")
        egress.assert_not_called()

    def test_route_events_recover_failed_peers_without_reacting_to_managed_routes(self):
        self.assertTrue(agent.wireguard_network_event(b"default via 203.0.113.1 dev eth0"))
        self.assertFalse(agent.wireguard_network_event(b"default via 203.0.113.1 dev eth0 table 11000 proto 242"))
        self.assertFalse(agent.wireguard_network_event(b"10.245.0.0/24 dev ef00000001 proto kernel"))
        peer = {"id": "ef00000034", "kind": "peer", "protocol": "wireguard",
                "address": "203.0.113.8", "interface": "eth0", "gateway": "203.0.113.1"}
        status = {"enabled": True, "active": False, "transitioning": True}
        with patch.object(agent, "nodes", return_value=[peer]), \
                patch.object(agent.service_manager, "exit_statuses", return_value={peer["id"]: status}), \
                patch.object(agent, "wireguard_peer_egress", return_value={"interface": "eth0", "gateway": peer["gateway"]}), \
                patch.object(agent, "service") as service:
            agent.reconcile_wireguard_egress([peer])
            service.assert_not_called()
            status["transitioning"] = False
            agent.reconcile_wireguard_egress([peer])
            service.assert_called_once_with(peer, "restart")

    def test_policy_does_not_replace_existing_table(self):
        node = {"table": 11000, "remote": "10.245.0.2", "gateway": "203.0.113.1", "interface": "eth0"}
        with patch.object(agent, "command", return_value=subprocess.CompletedProcess([], 0, "existing")) as mocked:
            with self.assertRaisesRegex(agent.AgentError, "already in use"):
                agent.policy(node, True)
            self.assertTrue(all("show" in call.args for call in mocked.call_args_list))

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    def test_generated_sstp_certificate_and_secrets(self):
        node = {"id": "efabcd0123", "address": "203.0.113.8", "endpoint": "203.0.113.8",
                "port": 443, "local": "10.245.0.1", "remote": "10.245.0.2"}
        directory = agent.node_dir(node)
        directory.mkdir(parents=True)
        agent.configure_sstp(node, {})
        settings = (directory / "sstp.conf").read_text()
        self.assertIn("bind=203.0.113.8", settings)
        self.assertIn("ifname=efabcd0123%d", settings)
        self.assertIn("auth_mschap_v2", settings)
        self.assertIn("[client-ip-range]\ndisable", settings)
        self.assertNotIn("Private Key", (directory / "ca.pem").read_text())
        self.assertFalse((directory / "ca.key").exists())
        self.assertEqual((directory / "chap-secrets").stat().st_mode & 0o777, 0o600)
        profile = json.loads((directory / "client.json").read_text())
        self.assertEqual(profile["user"], node["id"])
        self.assertNotIn(profile["password"], settings)


class ExternalWireGuardKeyTests(unittest.TestCase):
    provisioning_host = AgentTests.provisioning_host
    create_peer = AgentTests.create_peer
    test_wireguard_optional_values_reach_server_and_export = AgentTests.test_wireguard_optional_values_reach_server_and_export
    test_blank_wireguard_values_allocate_and_keep_legacy_export_defaults = AgentTests.test_blank_wireguard_values_allocate_and_keep_legacy_export_defaults
    test_create_request_id_recovers_a_lost_response_without_reprovisioning = AgentTests.test_create_request_id_recovers_a_lost_response_without_reprovisioning

    def setUp(self):
        AgentTests.setUp(self)
        if sys.platform != "linux":
            # Windows cannot replace an open temporary file as the Linux writer does.
            def write(path, content, mode=0o600):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")

            self.enterContext(patch.object(agent, "write", side_effect=write))
        self.public_key = base64.b64encode(bytes(range(32))).decode("ascii")

    def test_external_key_configures_server_without_generating_client_key(self):
        command = self.provisioning_host()
        node = self.create_peer(client_public_key=self.public_key, port=51820,
                                client_address="10.77.8.1/30", dns="9.9.9.9", mtu=1380, listen_port=52999)
        self.assertEqual(node["client_public_key"], self.public_key)
        self.assertTrue(node["client_private_key_required"])
        self.assertEqual(agent.read_node(node["id"])["client_public_key"], self.public_key)
        wg_calls = [call.args for call in command.call_args_list if call.args[0] == "wg"]
        self.assertEqual(wg_calls, [("wg", "genkey"), ("wg", "pubkey"), ("wg", "genpsk")])
        server = (agent.node_dir(node) / (node["id"] + ".conf")).read_text()
        self.assertIn("PublicKey = " + self.public_key, server)
        self.assertIn("AllowedIPs = 10.77.8.1/32", server)
        exported = agent.operate({"action": "export", "id": node["id"]})
        self.assertEqual(exported["client_public_key"], self.public_key)
        self.assertTrue(exported["client_private_key_required"])
        self.assertNotIn("PrivateKey", exported["config"])
        for setting in ("Address = 10.77.8.1/30", "DNS = 9.9.9.9", "MTU = 1380", "ListenPort = 52999",
                        "PublicKey = key-material", "PresharedKey = key-material", "Endpoint = 203.0.113.8:51820"):
            self.assertIn(setting, exported["config"])
        router_key = base64.b64encode(b"r" * 32).decode("ascii")
        parse_config = exported["config"].replace("[Interface]\n", f"[Interface]\nPrivateKey = {router_key}\n", 1)
        parsed = storage.parse_wireguard_interface(parse_config)
        self.assertEqual(parsed["private_key"], router_key)
        self.assertIn("client_public_key", agent.list_interfaces()["create_options"])
        self.assertTrue(agent.list_interfaces()["exits"][0]["client_private_key_required"])

    def test_invalid_public_keys_fail_before_side_effects(self):
        invalid = [True, 32, [], {}, "not-base64", "!" * 44, "\u00e9" * 44,
                   base64.b64encode(b"\x00" * 32).decode("ascii"),
                   base64.b64encode(b"x" * 31).decode("ascii"),
                   base64.b64encode(b"x" * 33).decode("ascii"),
                   self.public_key.rstrip("="), self.public_key + "=", " " + self.public_key,
                   self.public_key + "\n", " ", self.public_key[:-2] + "9="]
        with patch.object(agent, "command") as command, patch.object(agent, "save_node") as save:
            for value in invalid:
                with self.subTest(value=value), self.assertRaisesRegex(agent.AgentError, "client_public_key"):
                    self.create_peer(client_public_key=value)
            command.assert_not_called()
            save.assert_not_called()
        self.assertFalse((self.root / "exits").exists())

    def test_sstp_rejects_external_public_key(self):
        with patch.object(agent, "accel_binary", return_value=Path("accel-pppd")), \
                patch.object(agent, "command") as command, patch.object(agent, "generate_tls") as tls:
            with self.assertRaisesRegex(agent.AgentError, "only supported for WireGuard"):
                self.create_peer(protocol="sstp", client_public_key=self.public_key)
            command.assert_not_called()
            tls.assert_not_called()
        self.assertFalse((self.root / "exits").exists())

    def test_absent_public_key_preserves_standalone_export(self):
        command = self.provisioning_host()
        for value in (None, ""):
            with self.subTest(value=value):
                command.reset_mock()
                node = self.create_peer(client_public_key=value)
                exported = agent.operate({"action": "export", "id": node["id"]})
                self.assertIn("PrivateKey = key-material\n", exported["config"])
                self.assertNotIn("client_public_key", node)
                self.assertNotIn("client_private_key_required", node)
                self.assertEqual(set(exported), {"protocol", "config", "id"})
                self.assertEqual(sum(call.args == ("wg", "genkey") for call in command.call_args_list), 2)
                with patch.object(agent, "down"):
                    agent.operate({"action": "remove", "id": node["id"]})

    def test_request_id_requires_same_public_key_including_absence(self):
        self.provisioning_host()
        request_id = "1234567890abcdef" * 2
        for original in (None, self.public_key):
            with self.subTest(original=original):
                node = self.create_peer(request_id=request_id, client_public_key=original)
                with patch.object(agent, "configure_wireguard") as configure:
                    retry = self.create_peer(request_id=request_id, client_public_key=original)
                    self.assertEqual(retry["id"], node["id"])
                    changed = base64.b64encode(b"y" * 32).decode("ascii")
                    for value in (changed, None if original else self.public_key):
                        with self.assertRaises(agent.ExitConflict):
                            self.create_peer(request_id=request_id, client_public_key=value)
                    configure.assert_not_called()
                with patch.object(agent, "down"):
                    agent.operate({"action": "remove", "id": node["id"]})


class WireGuardRecoveryTests(unittest.TestCase):
    setUp = ExternalWireGuardKeyTests.setUp
    provisioning_host = AgentTests.provisioning_host
    create_peer = AgentTests.create_peer

    def test_wireguard_slots_retain_managed_owner_ids(self):
        peers = [{"id": "ef00000001", "protocol": "wireguard", **self.addresses[0]},
                 {"id": "ef00000002", "protocol": "wireguard", **self.addresses[1]}]
        with patch.object(agent, "nodes", return_value=peers), \
                patch.object(agent, "public", side_effect=lambda node, *args: node):
            slots = agent.operate({"action": "list"})["slots"]
        self.assertEqual({slot["address"]: slot["peer_id"] for slot in slots
                          if slot["protocol"] == "wireguard"},
                         {peer["address"]: peer["id"] for peer in peers})

    def test_update_occupied_udp_port_preserves_files_metadata_and_service(self):
        command = self.provisioning_host()
        node = self.create_peer(port=51820)
        directory = agent.node_dir(node)
        originals = {path: path.read_bytes() for path in directory.iterdir()}
        command.side_effect = lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 0, "UNCONN 0 0 [::]:51900 [::]:*\n" if args[0] == "ss" else "")
        with patch.object(agent, "service") as service, patch.object(agent, "save_node") as save:
            with self.assertRaisesRegex(agent.ExitConflict, "already in use"):
                agent.operate({"action": "update", "id": node["id"], "port": 51900})
            service.assert_not_called()
            save.assert_not_called()
        self.assertEqual(agent.read_node(node["id"])["port"], 51820)
        self.assertEqual({path: path.read_bytes() for path in directory.iterdir()}, originals)

    def test_retry_checks_normalized_optional_parameters(self):
        self.provisioning_host()
        fields = {"request_id": "a" * 32, "port": "51820", "mtu": "1380",
                  "dns": ["9.9.9.9", "1.1.1.1"], "client_address": "10.77.8.1/30",
                  "listen_port": "52999"}
        node = self.create_peer(**fields)
        with patch.object(agent, "configure_wireguard") as configure, patch.object(agent, "service") as service:
            retry = self.create_peer(**{**fields, "port": 51820, "mtu": 1380,
                                        "dns": "9.9.9.9,1.1.1.1", "listen_port": 52999})
            self.assertEqual(retry["id"], node["id"])
            for change in ({"port": 51821}, {"port": None}, {"mtu": 1400}, {"dns": "1.0.0.1"},
                           {"client_address": "10.77.8.1/32"}, {"client_address": None},
                           {"listen_port": 53000}, {"listen_port": None}):
                with self.subTest(change=change), self.assertRaises(agent.ExitConflict):
                    self.create_peer(**{**fields, **change})
            configure.assert_not_called()
            self.assertTrue(all(call.args[1] in ("is-active", "is-enabled")
                                for call in service.call_args_list))

    def test_legacy_retry_matches_defaults_and_rejects_changed_optional_values(self):
        self.provisioning_host()
        request_id = "b" * 32
        node = self.create_peer(request_id=request_id)
        legacy = agent.read_node(node["id"])
        for key in ("request_fingerprint", "activation_pending", "mtu", "dns", "client_address"):
            legacy.pop(key)
        agent.save_node(legacy)
        with patch.object(agent, "service") as service:
            self.assertEqual(self.create_peer(request_id=request_id)["id"], node["id"])
            self.assertEqual(self.create_peer(request_id=request_id, port=str(node["port"]), mtu="1420",
                                             dns=["1.1.1.1"], client_address=node["remote"] + "/32")["id"], node["id"])
            for change in ({"port": node["port"] % 65535 + 1}, {"mtu": 1380}, {"dns": "9.9.9.9"},
                           {"client_address": "10.77.8.1/32"}, {"listen_port": 52999}):
                with self.subTest(change=change), self.assertRaises(agent.ExitConflict):
                    self.create_peer(request_id=request_id, **change)
            self.assertTrue(all(call.args[1] in ("is-active", "is-enabled")
                                for call in service.call_args_list))

    def test_activation_crash_retry_preserves_keys_and_completed_stop(self):
        self.provisioning_host()
        request_id = "c" * 32
        with patch.object(agent, "service", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.create_peer(request_id=request_id)
        pending = agent.nodes()[0]
        self.assertTrue(pending["activation_pending"])
        originals = {path: path.read_bytes() for path in agent.node_dir(pending).iterdir()}
        with patch.object(agent, "service", side_effect=agent.AgentError("activation failed")):
            with self.assertRaisesRegex(agent.AgentError, "activation failed"):
                self.create_peer(request_id=request_id)
        self.assertTrue(agent.read_node(pending["id"])["activation_pending"])
        with patch.object(agent, "configure_wireguard") as configure, patch.object(agent, "service") as service:
            recovered = self.create_peer(request_id=request_id)
            self.assertEqual(recovered["id"], pending["id"])
            activations = [call for call in service.call_args_list if call.args[1:] == ("enable", "--now")]
            self.assertEqual(len(activations), 1)
            self.assertEqual(activations[0].args[0]["id"], pending["id"])
            configure.assert_not_called()
        self.assertFalse(agent.read_node(pending["id"])["activation_pending"])
        self.assertEqual({path: path.read_bytes() for path in agent.node_dir(pending).iterdir()}, originals)
        with patch.object(agent, "service") as service:
            agent.operate({"action": "stop", "id": pending["id"]})
            service.reset_mock()
            self.create_peer(request_id=request_id)
            self.assertTrue(all(call.args[1] in ("is-active", "is-enabled")
                                for call in service.call_args_list))

    def test_crash_after_enable_before_completion_is_recoverable(self):
        self.provisioning_host()
        save = agent.save_node
        calls = 0

        def crash_on_completion(node):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise KeyboardInterrupt
            save(node)

        with patch.object(agent, "save_node", side_effect=crash_on_completion):
            with self.assertRaises(KeyboardInterrupt):
                self.create_peer(request_id="d" * 32)
        pending = agent.nodes()[0]
        self.assertTrue(pending["activation_pending"])
        self.create_peer(request_id="d" * 32)
        self.assertFalse(agent.read_node(pending["id"])["activation_pending"])

    def test_explicit_stop_cancels_pending_activation(self):
        self.provisioning_host()
        for stop in ({"action": "stop"}, {"action": "update", "enabled": False}):
            with self.subTest(stop=stop):
                with patch.object(agent, "service", side_effect=KeyboardInterrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        self.create_peer(request_id="e" * 32)
                node = agent.nodes()[0]
                with patch.object(agent, "service") as service:
                    agent.operate({**stop, "id": node["id"]})
                    service.reset_mock()
                    self.create_peer(request_id="e" * 32)
                    self.assertTrue(all(call.args[1] in ("is-active", "is-enabled")
                                        for call in service.call_args_list))
                with patch.object(agent, "down"):
                    agent.operate({"action": "remove", "id": node["id"]})

    def test_managed_wireguard_peers_persist_independent_state(self):
        self.provisioning_host()
        first = self.create_peer(port=51820, request_id="f" * 32, client_public_key=self.public_key)
        second = self.create_peer(**self.addresses[1], port=51821, request_id="0" * 32)
        self.assertNotEqual(first["pool"], second["pool"])
        self.assertNotEqual(first["table"], second["table"])
        self.assertEqual(agent.read_node(first["id"])["client_public_key"], self.public_key)
        self.assertFalse(agent.read_node(second["id"])["activation_pending"])
        agent.operate({"action": "update", "id": first["id"], "label": "Renamed"})
        self.assertEqual(agent.read_node(first["id"])["label"], "Renamed")
        self.assertEqual(agent.read_node(second["id"])["request_id"], "0" * 32)
        with patch.object(agent, "down"):
            agent.operate({"action": "remove", "id": first["id"]})
        self.assertEqual([node["id"] for node in agent.nodes()], [second["id"]])


class HTTPLoggingTests(unittest.IsolatedAsyncioTestCase):
    async def test_access_logs_capture_requests_and_errors_without_secrets(self):
        config = {"USER": "tester", "PASSWORD": "secret-password", "PSK": "secret-psk"}
        handler = AgentHTTP(config, lambda request: {"interfaces": [], "exits": []}, ValueError)
        logger = logging.getLogger("exitflow.http")
        runner = web.AppRunner(application(handler), access_log=logger, access_log_class=HTTPAccessLogger)
        await runner.setup()
        try:
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            base = f"http://127.0.0.1:{runner.addresses[0][1]}"
            with self.assertLogs(logger, level="INFO") as logs:
                async with ClientSession() as client:
                    requests = [("GET", "/api/interfaces", {}, None, 401),
                                ("GET", "/api/interfaces", {"Authorization": handler.authorization.decode()}, None, 200),
                                ("POST", "/v1/exits", {"Authorization": handler.authorization.decode()},
                                 {"password": "body-secret"}, 200),
                                ("POST", "/v1/exits", {"Authorization": handler.authorization.decode()},
                                 ["body-secret"], 400),
                                ("GET", "/secret-path?token=query-secret", {}, None, 401)]
                    for method, path, headers, body, status in requests:
                        async with client.request(method, base + path, headers=headers, json=body) as response:
                            await response.read()
                            self.assertEqual(response.status, status)
            text = "\n".join(logs.output)
            self.assertIn("GET /api/interfaces 401", text)
            self.assertIn("GET /api/interfaces 200", text)
            self.assertIn("POST /v1/exits 200", text)
            self.assertIn("POST /v1/exits 400", text)
            self.assertIn("GET <unknown> 401", text)
            for secret in ("secret-password", "secret-psk", "body-secret", "secret-path", "query-secret",
                           handler.authorization.decode()):
                self.assertNotIn(secret, text)
        finally:
            await runner.cleanup()


class AgentTransportTests(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    async def test_real_https_requires_auth_and_checks_pin(self):
        with tempfile.TemporaryDirectory() as temp:
            cert, key = Path(temp) / "cert.pem", Path(temp) / "key.pem"
            subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=agent-test", "-keyout", str(key), "-out", str(cert)],
                           check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
            config = {"USER": "tester", "PASSWORD": "secure-password", "PSK": "psk-123456"}
            calls = []
            def operation(request):
                calls.append(request)
                if request["action"] == "list":
                    return {"interfaces": [{"address": "203.0.113.8", "interface": "eth0"}], "exits": []}
                return {"id": "ef00000001"}
            updates = []
            handler = AgentHTTP(config, operation, ValueError, version="1.2.3",
                                start_update=lambda: updates.append("started"))
            runner = web.AppRunner(application(handler), access_log=None)
            await runner.setup()
            try:
                site = web.TCPSite(runner, "127.0.0.1", 0, ssl_context=ctx)
                await site.start()
                port = runner.addresses[0][1]
                prefix = f"exitflow://tester:secure-password@127.0.0.1:{port}?psk="
                req = {"action": "list"}

                async def run(psk, fingerprint=pin):
                    return await asyncio.to_thread(agent_transport.dispatch,
                                                   {"link": prefix + psk + "&pin=" + fingerprint, "request": req})
                with self.assertRaisesRegex(agent_transport.AgentTransportError, "certificate differs"):
                    await run(config["PSK"], "0" * 64)
                with self.assertRaisesRegex(agent_transport.AgentTransportError, "authentication failed"):
                    await run("wrong-password")
                self.assertEqual(calls, [])
                self.assertEqual((await run(config["PSK"]))["interfaces"], [{"address": "203.0.113.8", "interface": "eth0"}])
                self.assertEqual(calls, [req])
                for operation in [
                    {"action": "create", "address": "203.0.113.8"},
                    {"action": "get", "id": "ef00000001"},
                    {"action": "update", "id": "ef00000001", "label": "new"},
                    {"action": "restart", "id": "ef00000001"},
                    {"action": "export", "id": "ef00000001"},
                    {"action": "remove", "id": "ef00000001"},
                ]:
                    req = operation
                    self.assertEqual(await run(config["PSK"]), {"id": "ef00000001"})
                    self.assertEqual(calls[-1], operation)

                req = {"action": "export", "id": "ef00000001", "dashboard_owner": "1" * 32}
                self.assertEqual(await run(config["PSK"]), {"id": "ef00000001"})
                self.assertEqual(calls[-1], req)

                req = {"action": "agent-status"}
                self.assertEqual(await run(config["PSK"]), {
                    "connection": "connected", "version": "1.2.3", "can_update": True,
                })
                req = {"action": "agent-update"}
                with self.assertRaisesRegex(agent_transport.AgentTransportError, "authentication failed"):
                    await run("wrong-password")
                self.assertEqual(updates, [])
                self.assertEqual(await run(config["PSK"]), {"started": True})
                self.assertEqual(updates, ["started"])
            finally:
                await runner.cleanup()

    async def test_registry_persists_without_returning_secrets(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(storage, "DB_PATH", Path(temp) / "exitflow.sqlite"):
            storage.initialize_database()
            link = "exitflow://tester:secret-password@agent.example:8443?psk=test-secret"
            with patch.object(agent_transport, "dispatch", return_value={"exits": []}) as agent_call:
                registered = agent_registry.dispatch("POST", {"action": "register", "label": "node", "link": link})
                result = agent_registry.dispatch("GET", {})
                self.assertEqual(result["servers"], [{"id": registered["id"], "label": "node",
                                                     "host": "agent.example", "port": 8443}])
                agent_registry.dispatch("POST", {"action": "request", "id": registered["id"],
                                                 "request": {"action": "list"}})
                self.assertEqual(agent_call.call_args.args[0]["link"], link)
                agent_registry.dispatch("POST", {"action": "forget", "id": registered["id"]})
                self.assertEqual(agent_registry.dispatch("GET", {}), {"servers": []})

    def test_desktop_inventory_persists_node_and_peer_without_credentials(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(storage, "DB_PATH", Path(temp) / "exitflow.sqlite"):
            storage.initialize_database()
            parent = {"id": "ef12345678", "kind": "interface", "protocol": "wireguard",
                      "label": "Node", "private_key": "not-for-desktop", "wg_optimization": True,
                      "mss_enabled": True, "mss_value": 1240, "block_quic": True}
            peer = {"id": "ef12345679", "kind": "peer", "protocol": "wireguard",
                    "parent_id": parent["id"], "label": "Peer", "preshared_key": "not-for-desktop"}
            with patch.object(agent_transport, "dispatch", return_value={"host": "host", "exits": [parent, peer]}) as call:
                server = agent_registry.dispatch("POST", {"action": "register", "label": "host",
                    "link": "exitflow://tester:password@agent.example:8443?psk=test-secret"})["id"]
                cached = {"action": "cached-inventory", "id": server}
                first = agent_registry.dispatch("POST", cached)["inventory"]["exits"]
                self.assertEqual([node["id"] for node in first], [parent["id"], peer["id"]])
                self.assertNotIn("not-for-desktop", json.dumps(first))
                fields = ("wg_optimization", "mss_enabled", "mss_value", "block_quic")
                self.assertEqual({key: first[0][key] for key in fields}, {key: parent[key] for key in fields})
                call.return_value = {**parent, "mss_value": 1360, "block_quic": False}
                agent_registry.dispatch("POST", {"action": "request", "id": server,
                                                "request": {"action": "update", "id": parent["id"],
                                                            "mss_value": 1360, "block_quic": False}})
                updated = next(node for node in agent_registry.dispatch("POST", cached)["inventory"]["exits"]
                               if node["id"] == parent["id"])
                self.assertEqual((updated["mss_value"], updated["block_quic"]), (1360, False))
                self.assertTrue(updated["wg_optimization"])
                call.return_value = {**peer, "label": "Renamed"}
                agent_registry.dispatch("POST", {"action": "request", "id": server,
                                                "request": {"action": "update", "id": peer["id"]}})
                self.assertEqual(agent_registry.dispatch("POST", cached)["inventory"]["exits"][-1]["label"], "Renamed")
                call.return_value = {"removed_ids": [peer["id"]]}
                agent_registry.dispatch("POST", {"action": "request", "id": server,
                                                "request": {"action": "bulk-remove", "ids": [peer["id"]]}})
                self.assertEqual([node["id"] for node in agent_registry.dispatch("POST", cached)["inventory"]["exits"]], [parent["id"]])
                call.return_value = {"removed": parent["id"]}
                agent_registry.dispatch("POST", {"action": "request", "id": server,
                                                "request": {"action": "remove", "id": parent["id"]}})
                self.assertEqual(agent_registry.dispatch("POST", cached)["inventory"]["exits"], [])

    def test_dashboard_can_still_read_an_older_agent(self):
        def response(status, content):
            from unittest.mock import Mock
            return Mock(status=status, read=Mock(return_value=json.dumps(content).encode()))
        link = "exitflow://tester:secret-password@agent.example:8443?psk=test-secret"
        with patch.object(agent_transport.http.client, "HTTPSConnection") as https:
            connection = https.return_value
            connection.getresponse.side_effect = [
                response(400, {"error": "Invalid request."}),
                response(200, {"result": {"interfaces": [], "exits": []}}),
            ]
            self.assertEqual(agent_transport.dispatch({"link": link, "request": {"action": "list"}}),
                             {"interfaces": [], "exits": []})
            self.assertEqual([call.args for call in connection.request.call_args_list],
                             [("GET", "/api/interfaces"), ("POST", "/v1/exits")])

    def test_enrollment_accepts_wrapped_links_and_custom_dotenv_values(self):
        # The link may be copied from a wrapped terminal, and the fingerprint from OpenSSL.
        pin = "%3A".join(["AB"] * 32)
        link = "exitflow://ops%40example:p%23%25@agent.example:8740/?psk=a+%2B\n&pin=SHA256%20Fingerprint%3D" + pin
        self.assertEqual(agent_transport.parse_link(link),
                         ("agent.example", 8740, "ops@example", "p#%", "a++", "ab" * 32))
        for query in ("psk=abc&pin=", "psk=abc&pin=xyz", "psk=abc%0D%0A"):
            with self.assertRaises(ValueError):
                agent_transport.parse_link("exitflow://tester:pass@agent.example:9443?" + query)

    def test_invalid_urls_are_rejected(self):
        for link in [
            "http://tester:some-password@node.example:8443?psk=test-secret",
            "exitflow://tester:some-password@node.example:8443?psk=test-secret&psk=duplicate",
            "exitflow://tester:some-password@node.example:8443/api?psk=test-secret",
        ]:
            with self.subTest(link=link), self.assertRaises(ValueError):
                agent_transport.parse_link(link)


class AgentRegistryUpdateTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(storage, "DB_PATH", Path(temp) / "exitflow.sqlite"))
        storage.initialize_database()
        self.link = ("exitflow://ops%40example:p%23%25@agent.example:8443/?psk=a+%2B&pin=" + "ab" * 32)
        self.info = {"interfaces": [], "exits": []}
        self.agent_call = self.enterContext(patch.object(agent_transport, "dispatch", return_value=self.info))
        self.server_id = agent_registry.dispatch("POST", {"action": "register", "label": "node", "link": self.link})["id"]
        self.agent_call.reset_mock()

    def update(self, **fields):
        return agent_registry.dispatch("POST", {"action": "update", "id": self.server_id, "label": " renamed ", **fields})

    def record(self):
        db = storage.connect_database()
        try:
            return db.execute("SELECT id, label, host, port, link FROM server_agents WHERE id=?",
                              (self.server_id,)).fetchone()
        finally:
            db.close()

    def test_manual_update_preserves_identity_secrets_and_pin_and_checks_before_saving(self):
        original = self.record()

        def verify(payload):
            self.assertEqual(self.record(), original)
            self.assertEqual(payload["request"], {"action": "list"})
            self.assertEqual(agent_transport.parse_link(payload["link"]),
                             ("new.example", 9443, "ops@example", "p#%", "a++", "ab" * 32))
            return self.info

        self.agent_call.side_effect = verify
        result = self.update(host=" NEW.EXAMPLE ", port=9443)
        self.assertEqual(result, {"id": self.server_id, "info": self.info})
        self.agent_call.assert_called_once()
        self.assertEqual(self.record()[:4], (self.server_id, "renamed", "new.example", 9443))
        self.assertEqual(agent_registry.dispatch("GET", {}), {"servers": [
            {"id": self.server_id, "label": "renamed", "host": "new.example", "port": 9443}]})
        for secret in ("exitflow://", "ops@example", "p#%", "a++", "ab" * 32):
            self.assertNotIn(secret, json.dumps(result))
        self.agent_call.side_effect = None
        agent_registry.dispatch("POST", {"action": "request", "id": self.server_id, "request": {"action": "list"}})
        self.assertEqual(self.agent_call.call_args.args[0]["link"], self.record()[4])

    def test_replacement_link_replaces_secrets_and_allows_own_endpoint(self):
        for host, port in (("agent.example", 8443), ("new.example", 9443)):
            with self.subTest(host=host):
                link = f"exitflow://replacement:new-password@{host}:{port}?psk=new-psk"
                self.agent_call.reset_mock()
                result = self.update(link=link)
                self.assertEqual(result, {"id": self.server_id, "info": self.info})
                self.assertEqual(self.record(), (self.server_id, "renamed", host, port, link))
                self.agent_call.assert_called_once_with({"link": link, "request": {"action": "list"}})

    def test_duplicate_endpoint_is_rejected_for_both_modes_without_contacting_agent(self):
        other_link = "exitflow://other:password@other.example:9443?psk=other-psk"
        other_id = agent_registry.dispatch("POST", {"action": "register", "label": "other", "link": other_link})["id"]
        self.agent_call.reset_mock()
        original = self.record()
        for fields in ({"host": "OTHER.EXAMPLE", "port": 9443}, {"link": other_link}):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, "already registered"):
                self.update(**fields)
            self.assertEqual(self.record(), original)
        self.agent_call.assert_not_called()
        self.assertEqual([server["id"] for server in agent_registry.dispatch("GET", {})["servers"]],
                         [self.server_id, other_id])

    def test_invalid_update_fields_do_not_change_or_contact_server(self):
        original = self.record()
        for fields in [
            {"id": True}, {"id": 0}, {"id": "1"}, {"id": 999},
            {"host": "agent.example", "port": 8443, "label": None},
            {"host": "agent.example", "port": 8443, "label": " "},
            {"host": "agent.example", "port": 8443, "label": "a" * 61},
            {"host": "agent.example", "port": 8443, "label": "bad\nlabel"},
            {}, {"host": "agent.example"}, {"port": 8443},
            *({"host": host, "port": 8443} for host in (None, 42, "", "https://agent.example", "a:8443", "a/b", "a@b", "a b")),
            *({"host": "agent.example", "port": port} for port in (None, True, 0, 65536, -1, 1.5, "8443")),
            {"link": None}, {"link": "invalid"}, {"link": self.link, "host": "other.example"},
            {"link": self.link, "port": 9443},
        ]:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.update(**fields)
            self.assertEqual(self.record(), original)
        self.agent_call.assert_not_called()

    def test_failed_verification_preserves_old_record_and_connection(self):
        original = self.record()
        for fields in ({"host": "new.example", "port": 9443},
                       {"link": "exitflow://other:password@new.example:9443?psk=other-psk"}):
            with self.subTest(fields=fields):
                self.agent_call.side_effect = agent_transport.AgentTransportError("Agent authentication failed.")
                with self.assertRaisesRegex(agent_transport.AgentTransportError, "authentication failed"):
                    self.update(**fields)
                self.assertEqual(self.record(), original)
        self.agent_call.side_effect = None
        agent_registry.dispatch("POST", {"action": "request", "id": self.server_id, "request": {"action": "list"}})
        self.assertEqual(self.agent_call.call_args.args[0]["link"], self.link)

    def test_concurrent_forget_or_edit_is_not_overwritten_after_verification(self):
        for remove in (False, True):
            with self.subTest(remove=remove):
                def verify(payload):
                    db = storage.connect_database()
                    try:
                        with db:
                            if remove:
                                db.execute("DELETE FROM server_agents WHERE id=?", (self.server_id,))
                            else:
                                db.execute("UPDATE server_agents SET label='concurrent' WHERE id=?", (self.server_id,))
                    finally:
                        db.close()
                    return self.info

                self.agent_call.side_effect = verify
                with self.assertRaisesRegex(ValueError, "registration changed"):
                    self.update(host="new.example", port=9443)
                if remove:
                    self.assertIsNone(self.record())
                else:
                    self.assertEqual(self.record()[1:], ("concurrent", "agent.example", 8443, self.link))

    def test_duplicate_registered_during_verification_does_not_overwrite_either_server(self):
        original = self.record()
        other_link = "exitflow://other:password@new.example:9443?psk=other-psk"

        def verify(payload):
            db = storage.connect_database()
            try:
                with db:
                    db.execute("INSERT INTO server_agents (label, host, port, link) VALUES (?, ?, ?, ?)",
                               ("other", "new.example", 9443, other_link))
            finally:
                db.close()
            return self.info

        self.agent_call.side_effect = verify
        with self.assertRaisesRegex(ValueError, "already registered"):
            self.update(host="new.example", port=9443)
        self.assertEqual(self.record(), original)
        self.assertEqual(len(agent_registry.dispatch("GET", {})["servers"]), 2)


if __name__ == "__main__":
    unittest.main()
