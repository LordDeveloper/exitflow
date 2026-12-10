"""Targeted installer, state lock, and provisioning regressions for Linux CI."""

from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

if sys.platform == "linux":
    from agent import execution, exitflow_agent as agent


@unittest.skipUnless(sys.platform == "linux", "Linux agent")
class InstallerTests(unittest.TestCase):
    def test_apt_has_bounded_network_and_lock_policy_without_auto_service_restart(self):
        result = subprocess.CompletedProcess([], 0, "", "")
        with patch.object(agent.execution, "run", return_value=result) as run:
            agent.command("apt-get", "update", live=True, timeout=600)
        args, kwargs = run.call_args.args[0], run.call_args.kwargs
        for option in ("Acquire::Retries=1", "Acquire::http::Timeout=30", "Acquire::https::Timeout=30",
                       "DPkg::Lock::Timeout=60", "Dpkg::Use-Pty=0"):
            self.assertIn(option, args)
        self.assertEqual(kwargs["env"]["DEBIAN_FRONTEND"], "noninteractive")
        self.assertEqual(kwargs["env"]["NEEDRESTART_MODE"], "l")
        self.assertEqual(kwargs["timeout"], 600)

    def test_command_deadline_is_not_rewritten_as_generic_os_error(self):
        with patch.object(agent.execution, "run", side_effect=TimeoutError("deadline")):
            with self.assertRaisesRegex(TimeoutError, "deadline"):
                agent.command("wg", "genkey")

    def test_dependency_query_batches_packages_and_distinguishes_removed_packages(self):
        result = subprocess.CompletedProcess([], 1, "openssl:amd64\tinstalled\nppp\tconfig-files\n")
        with patch.object(agent, "command", return_value=result) as command:
            self.assertEqual(agent.missing_packages(["openssl", "ppp", "cmake"]), ["ppp", "cmake"])
        self.assertEqual(command.call_count, 1)
        self.assertEqual(command.call_args.args[-3:], ("openssl", "ppp", "cmake"))

    def test_existing_packages_and_accel_skip_apt_build_and_state_lock_over_commands(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            units = root / "units"
            units.mkdir()
            binary = root / "exitflow"
            binary.write_bytes(b"existing")
            depth = 0

            @contextmanager
            def locked(*args, **kwargs):
                nonlocal depth
                depth += 1
                try:
                    yield
                finally:
                    depth -= 1

            def command(*args, **kwargs):
                self.assertEqual(depth, 0, args)
                return subprocess.CompletedProcess(args, 0, "")

            def configure_http():
                self.assertEqual(depth, 0)

            with patch.object(agent, "ROOT", root), patch.object(agent, "SYSTEMD_DIR", units), \
                    patch.object(agent, "BINARY", binary), patch.object(agent.sys, "executable", str(binary)), \
                    patch.object(agent, "SYSCTL", root / "forwarding.conf"), \
                    patch.object(agent, "migrate_configuration"), patch.object(agent, "locked", side_effect=locked), \
                    patch.object(agent, "missing_packages", return_value=[]) as packages, \
                    patch.object(agent, "accel_binary", return_value=root / "accel-pppd"), \
                    patch.object(agent, "setup_accel") as build, \
                    patch.object(agent, "configure_http", side_effect=configure_http), \
                    patch.object(agent, "command", side_effect=command) as commands, \
                    patch.object(agent, "print_link"), patch.object(Path, "exists", autospec=True,
                        side_effect=lambda path: True if path == Path("/dev/ppp") else original_exists(path)):
                agent.install_agent(False)
            build.assert_not_called()
            self.assertNotIn("cmake", packages.call_args.args[0])
            self.assertIn("ppp", packages.call_args.args[0])
            self.assertFalse(any(call.args[0] == "apt-get" for call in commands.call_args_list))


original_exists = Path.exists


@unittest.skipUnless(sys.platform == "linux", "Linux agent")
class ProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(agent, "ROOT", self.root))
        (self.root / "installed").touch()
        self.enterContext(patch.object(agent, "inventory", return_value=[
            {"address": "203.0.113.8", "interface": "eth0"}]))
        self.enterContext(patch.object(agent, "public", side_effect=lambda node: dict(node)))

        def command(*args, **kwargs):
            if args[0] == "ip":
                output = json.dumps([{"dev": "eth0"}]) if "get" in args else "[]"
            elif args[:2] == ("wg", "pubkey"):
                output = "public-" + kwargs["data"].strip()
            elif args[0] == "wg":
                output = "key-" + args[1]
            else:
                output = ""
            return subprocess.CompletedProcess(args, 0, output)

        self.command = self.enterContext(patch.object(agent, "command", side_effect=command))

    def test_failed_node_only_activation_is_retryable_without_peers_or_key_rotation(self):
        payload = {"protocol": "wireguard", "server_interface": True, "label": "Node only",
                   "address": "203.0.113.8", "request_id": "a" * 32}
        with patch.object(agent, "service", side_effect=agent.AgentError("activation failed")):
            with self.assertRaisesRegex(agent.AgentError, "activation failed"):
                agent.create_server_interface(payload)
        pending = agent.nodes()[0]
        original_config = (agent.node_dir(pending) / (pending["id"] + ".conf")).read_text()
        self.command.reset_mock()
        with patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 0)):
            recovered = agent.create_server_interface(payload)
        self.assertEqual(recovered["id"], pending["id"])
        self.assertEqual(len(agent.nodes()), 1)
        self.assertFalse(recovered["activation_pending"])
        self.assertNotIn("[Peer]", original_config)
        self.assertEqual((agent.node_dir(pending) / (pending["id"] + ".conf")).read_text(), original_config)
        self.assertFalse((agent.node_dir(pending) / "client.conf").exists())
        self.assertFalse(any(call.args[0] == "wg" for call in self.command.call_args_list))

    def test_legacy_request_retry_preserves_credentials_and_allocations(self):
        payload = {"protocol": "wireguard", "label": "Recoverable", "address": "203.0.113.8",
                   "interface": "eth0", "port": 51820, "request_id": "b" * 32}
        with patch.object(agent, "service", side_effect=agent.AgentError("activation failed")):
            with self.assertRaises(agent.AgentError):
                agent.create_node(payload)
        pending = agent.nodes()[0]
        original = (agent.node_dir(pending) / "client.conf").read_text()
        self.command.reset_mock()
        with patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 0)):
            recovered = agent.create_node(payload)
        self.assertEqual(recovered["id"], pending["id"])
        self.assertEqual((agent.node_dir(pending) / "client.conf").read_text(), original)
        self.assertFalse(any(call.args[:2] in {("wg", "genkey"), ("wg", "genpsk")}
                             for call in self.command.call_args_list))

    def test_metadata_access_releases_state_lock_before_systemctl_callback(self):
        node = {"id": "ef12345678", "protocol": "wireguard", "activation_pending": True}
        agent.save_node(node)

        def service(*args):
            with agent.locking.acquire(self.root / "lock", timeout=0):
                pass
            return subprocess.CompletedProcess([], 0)

        with agent.locked(self.root / "operation.lock"):
            self.assertEqual(agent.read_node("ef12345678")["id"], "ef12345678")
            with patch.object(agent, "service", side_effect=service):
                agent.activate_node(node)

    def test_pending_peer_retry_rebuilds_parent_configuration_before_activation(self):
        parent = {"id": "ef00000001", "kind": "interface", "protocol": "wireguard",
                  "public_key": "server-public", "endpoint": "203.0.113.8", "port": 51820}
        peer = {"id": "ef00000002", "kind": "peer", "parent_id": parent["id"],
                "protocol": "wireguard", "activation_pending": True}
        calls = []
        with patch.object(agent, "configure_wireguard_peer", side_effect=lambda _: calls.append("peer")), \
                patch.object(agent, "parent_for", return_value=parent), \
                patch.object(agent, "configure_wireguard_parent", side_effect=lambda _: calls.append("parent")), \
                patch.object(agent, "save_node"), \
                patch.object(agent, "activate_node", side_effect=lambda _: calls.append("activate")):
            agent.resume_node(peer)
        self.assertEqual(calls, ["peer", "parent", "activate"])

    def test_partial_legacy_configuration_repairs_on_explicit_start(self):
        node = {"id": "ef00000003", "protocol": "wireguard", "activation_pending": True}
        agent.save_node(node)
        with patch.object(agent, "configure_wireguard") as configure, \
                patch.object(agent, "service", return_value=subprocess.CompletedProcess([], 0)):
            agent.operate({"action": "start", "id": node["id"]})
        configure.assert_called_once()
        self.assertFalse(agent.read_node(node["id"])["activation_pending"])

    def test_sstp_startup_probe_error_cleans_daemon_group_without_context_manager_wait(self):
        node = {"id": "ef00000004", "protocol": "sstp", "address": "203.0.113.8", "port": 443}
        process = Mock(pid=1234)
        process.poll.return_value = None
        with patch.object(agent, "policy"), patch.object(agent, "firewall"), patch.object(agent, "write"), \
                patch.object(agent, "accel_binary", return_value=Path("/accel-pppd")), \
                patch.object(agent.subprocess, "Popen", return_value=process) as spawn, \
                patch.object(agent, "command", side_effect=agent.AgentError("probe failed")), \
                patch.object(agent.execution, "terminate") as terminate:
            with self.assertRaisesRegex(agent.AgentError, "probe failed"):
                agent.up(node)
        self.assertTrue(spawn.call_args.kwargs["start_new_session"])
        terminate.assert_called_once_with(process)
