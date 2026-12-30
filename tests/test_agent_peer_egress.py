import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent import peer_egress, exitflow_agent as agent


class PeerEgressTests(unittest.TestCase):
    def setUp(self):
        self.peer = dict(id="ef00000002", kind="peer", protocol="wireguard", parent_id="ef00000001",
                         remote="10.245.0.26", address="8.8.4.4", interface="eth1", gateway="8.8.4.1",
                         table=10000, client_public_key="public-key")
        self.path = dict(interface="eth1", gateway="8.8.4.1")
        self.live = dict(rules=[dict(priority=10000, src="10.245.0.26", table=10000, protocol="242")],
                         routes=[dict(dst="default", table=10000, dev="eth1", gateway="8.8.4.1", protocol="242")],
                         nat=[["-A", "POSTROUTING", "-o", "eth1", "-s", "10.245.0.26/32", "-m", "comment",
                               "--comment", "ExitFlow Agent ef00000002", "-j", "SNAT", "--to-source", "8.8.4.4"]])

    def assess(self):
        return peer_egress.assess(self.live, self.peer, self.path)

    def test_healthy_peer_has_no_drift(self):
        self.assertEqual(self.assess(), dict(drift=[], blockers=[]))

    def test_missing_policy_and_snat_detected_with_unchanged_gateway(self):
        self.live = dict(rules=[], routes=[], nat=[])
        result = self.assess()
        self.assertEqual(len(result["drift"]), 3)
        self.assertFalse(result["blockers"])

    def test_earlier_gre_masquerade_is_detected(self):
        self.live["nat"].insert(0, ["-A", "POSTROUTING", "-o", "eth1", "-j", "MASQUERADE"])
        self.assertIn("earlier POSTROUTING", self.assess()["drift"][0])

    def test_sibling_peer_snat_does_not_trigger_repair_loop(self):
        self.live["nat"].insert(0, ["-A", "POSTROUTING", "-o", "eth1", "-s", "10.245.0.99/32", "-j", "SNAT", "--to-source", "9.9.9.9"])
        self.assertFalse(self.assess()["drift"])

    def test_foreign_table_or_rule_blocks_repair(self):
        self.live["routes"][0]["protocol"] = "static"
        self.live["rules"][0]["src"] = "10.245.0.99"
        self.assertEqual(len(self.assess()["blockers"]), 2)

    def test_qualified_or_foreign_protocol_rule_not_removed(self):
        for extra in (dict(fwmark="0x1"), dict(protocol="static"), dict(dst="10.0.0.0/8")):
            with self.subTest(extra=extra):
                original = self.live["rules"][0].copy()
                self.live["rules"][0].update(extra)
                self.assertTrue(self.assess()["blockers"])
                self.live["rules"][0] = original

    def test_reconcile_detects_drift_despite_same_saved_path(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        directory = root / "exits" / self.peer["id"]
        directory.mkdir(parents=True)
        (directory / "policy-owned").write_text(json.dumps(self.path))
        with patch.object(agent, "ROOT", root), patch.object(agent, "nodes", return_value=[self.peer]), \
             patch.object(agent.service_manager, "exit_statuses", return_value={self.peer["id"]: dict(active=True, enabled=True)}), \
             patch.object(agent, "wireguard_peer_egress", return_value=self.path), \
             patch.object(peer_egress, "snapshot", return_value=dict(rules=[], routes=[], nat=[])), \
             patch.object(agent, "service") as service:
            agent.reconcile_wireguard_egress([dict(address=self.peer["address"], interface="eth1")])
            service.assert_called_once_with(self.peer, "restart")

    def test_reconcile_healthy_peer_is_not_restarted(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        directory = root / "exits" / self.peer["id"]
        directory.mkdir(parents=True)
        (directory / "policy-owned").write_text(json.dumps(self.path))
        with patch.object(agent, "ROOT", root), patch.object(agent, "nodes", return_value=[self.peer]), \
             patch.object(agent.service_manager, "exit_statuses", return_value={self.peer["id"]: dict(active=True, enabled=True)}), \
             patch.object(agent, "wireguard_peer_egress", return_value=self.path), \
             patch.object(peer_egress, "snapshot", return_value=self.live), \
             patch.object(agent, "service") as service:
            agent.reconcile_wireguard_egress([dict(address=self.peer["address"], interface="eth1")])
            service.assert_not_called()

    def repair_context(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        report = dict(public_key="public-key", checks=[dict(status="PASS")])
        stack.enter_context(patch.object(agent.peer_diagnostics, "collect", return_value=report))
        stack.enter_context(patch.object(agent, "nodes", return_value=[self.peer]))
        self.status = {self.peer["id"]: dict(active=True, enabled=True)}
        stack.enter_context(patch.object(agent.service_manager, "exit_statuses", return_value=self.status))
        self.addresses = [dict(address="8.8.4.4", interface="eth1")]
        stack.enter_context(patch.object(agent, "inventory", return_value=self.addresses))
        stack.enter_context(patch.object(agent, "wireguard_peer_egress", return_value=self.path))
        self.command = stack.enter_context(patch.object(agent, "command", return_value=SimpleNamespace(stdout='[{"dev":"eth1","table":10000}]')))
        self.snapshot = stack.enter_context(patch.object(peer_egress, "snapshot", return_value=self.live))
        self.service = stack.enter_context(patch.object(agent, "service"))
        self.output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def test_manual_repair_restarts_only_selected_peer_and_verifies(self):
        self.repair_context()
        self.snapshot.side_effect = [dict(rules=[], routes=[], nat=[]), self.live]
        code = agent.repair_peer_egress("ef00000001", "10.245.0.26", True)
        self.assertEqual(code, 0)
        self.service.assert_called_once_with(self.peer, "restart")
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["actual_egress_public_ip"], "Unverified")
        self.assertEqual(result["expected_egress_public_ip"], "8.8.4.4")
        self.assertEqual(len(result["repaired"]), 3)
        self.command.assert_called_once_with("ip", "-j", "-4", "route", "get", "1.1.1.1", "from", "10.245.0.26", "iif", "ef00000001")

    def test_manual_repair_missing_public_ip_never_uses_primary(self):
        self.repair_context()
        self.addresses.clear()
        with self.assertRaisesRegex(agent.AgentError, "no fallback"):
            agent.repair_peer_egress("ef00000001", "10.245.0.26", True)
        self.service.assert_not_called()

    def test_manual_repair_preserves_foreign_rules(self):
        self.repair_context()
        self.live["rules"][0]["protocol"] = "static"
        with self.assertRaisesRegex(agent.AgentError, "foreign"):
            agent.repair_peer_egress("ef00000001", "10.245.0.26", True)
        self.service.assert_not_called()

    def test_manual_repair_refuses_disabled_or_suspended_peers(self):
        self.repair_context()
        self.status[self.peer["id"]]["enabled"] = False
        with self.assertRaisesRegex(agent.AgentError, "disabled"):
            agent.repair_peer_egress("ef00000001", "10.245.0.26", True)
        self.service.assert_not_called()
        self.peer["peer_suspended"] = True
        with self.assertRaisesRegex(agent.AgentError, "Suspended"):
            agent.repair_peer_egress("ef00000001", "10.245.0.26", True)

    def test_still_wrong_fib_is_failure_not_claimed_fixed(self):
        self.repair_context()
        self.command.return_value.stdout = '[{"dev":"eth0","table":"main"}]'
        self.assertEqual(agent.repair_peer_egress("ef00000001", "10.245.0.26", True), 1)
        self.assertIn("Forwarded FIB", json.loads(self.output.getvalue())["remaining_issues"][0])

    def test_exact_owned_policy_survives_missing_marker_without_replacing_tables(self):
        def run(*args, **kwargs):
            if args[:5] == ("ip", "-j", "-4", "route", "show"):
                return SimpleNamespace(stdout=json.dumps(self.live["routes"]))
            if args[:5] == ("ip", "-j", "-4", "rule", "show"):
                return SimpleNamespace(stdout=json.dumps(self.live["rules"]))
            return SimpleNamespace(stdout="occupied")
        with patch.object(agent, "command", side_effect=run) as command:
            agent.policy(self.peer, True)
        self.assertTrue(all("show" in call.args for call in command.call_args_list))

    def test_same_source_foreign_protocol_policy_is_never_reused(self):
        self.live["rules"][0]["protocol"] = "static"
        def run(*args, **kwargs):
            if args[:5] == ("ip", "-j", "-4", "route", "show"):
                return SimpleNamespace(stdout=json.dumps(self.live["routes"]))
            if args[:5] == ("ip", "-j", "-4", "rule", "show"):
                return SimpleNamespace(stdout=json.dumps(self.live["rules"]))
            return SimpleNamespace(stdout="occupied")
        with patch.object(agent, "command", side_effect=run) as command:
            with self.assertRaisesRegex(agent.AgentError, "already in use"):
                agent.policy(self.peer, True)
        self.assertTrue(all("show" in call.args for call in command.call_args_list))

    def test_manual_repair_cli_dispatch(self):
        with patch.object(agent, "require_root"), patch.object(agent, "repair_peer_egress", return_value=0) as repair, \
             patch("sys.argv", ["exitflow", "peer-egress-repair", "--interface", "ef00000001", "--peer-ip", "10.245.0.26", "--json"]):
            self.assertEqual(agent.main(), 0)
        repair.assert_called_once_with("ef00000001", "10.245.0.26", True)


    def test_failed_rule_add_preserves_preexisting_owned_route(self):
        def run(*args, **kwargs):
            if args[:5] == ("ip", "-j", "-4", "route", "show"):
                return SimpleNamespace(stdout=json.dumps(self.live["routes"]))
            if args[:5] == ("ip", "-j", "-4", "rule", "show"):
                return SimpleNamespace(stdout="[]")
            if args[:4] == ("ip", "-4", "route", "show"):
                return SimpleNamespace(stdout="occupied")
            if "add" in args:
                raise agent.AgentError("rule add failed")
            return SimpleNamespace(stdout="")
        with patch.object(agent, "command", side_effect=run) as command:
            with self.assertRaisesRegex(agent.AgentError, "rule add failed"):
                agent.policy(self.peer, True)
        self.assertTrue(all("del" not in call.args for call in command.call_args_list))

    def test_duplicate_owned_entries_are_not_blindly_replaced(self):
        self.live["rules"].append(self.live["rules"][0].copy())
        self.live["routes"].append(self.live["routes"][0].copy())
        self.assertEqual(len(self.assess()["blockers"]), 2)


class BulkPeerEgressTests(unittest.TestCase):
    def setUp(self):
        self.peers = [dict(id=f"ef{i:08x}", kind="peer", protocol="wireguard", parent_id="ef00000001",
                           remote=f"10.245.0.{i}", address=f"8.8.4.{i}") for i in range(2, 6)]
        self.statuses = {p["id"]: dict(enabled=True, active=True) for p in self.peers}
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(agent, "nodes", return_value=self.peers))
        stack.enter_context(patch.object(agent.peer_diagnostics, "interfaces", return_value=["ef00000001", "ef00000009"]))
        stack.enter_context(patch.object(agent.service_manager, "exit_statuses", return_value=self.statuses))
        self.repair = stack.enter_context(patch.object(agent, "repair_peer_egress_result"))
        self.repair.side_effect = lambda interface, ip: dict(status="PASS", remaining_issues=[], actual_egress_public_ip="Unverified")
        self.output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def test_bulk_repairs_all_eligible_peers_without_prompt_and_returns_one_json(self):
        with patch("builtins.input", side_effect=AssertionError("Bulk mode must not prompt")):
            self.assertEqual(agent.repair_all_peer_egress(as_json=True), 0)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["counts"], {"pass": 4, "fail": 0, "skipped": 0})
        self.assertEqual(self.repair.call_count, 4)
        self.assertTrue(all(p["actual_egress_public_ip"] == "Unverified" for p in result["peers"]))

    def test_one_peer_failure_does_not_stop_remaining_repairs(self):
        self.repair.side_effect = [agent.AgentError("foreign rule"), dict(status="PASS", remaining_issues=[]),
                                   dict(status="FAIL", remaining_issues=["FIB differs"]), dict(status="PASS", remaining_issues=[])]
        self.assertEqual(agent.repair_all_peer_egress(as_json=True), 1)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["counts"], {"pass": 2, "fail": 2, "skipped": 0})
        self.assertEqual(result["peers"][0]["reason"], "foreign rule")
        self.assertEqual(self.repair.call_count, 4)

    def test_suspended_disabled_pending_and_transitioning_peers_are_skipped(self):
        self.peers[0]["peer_suspended"] = True
        self.peers[1]["activation_pending"] = True
        self.statuses[self.peers[2]["id"]]["enabled"] = False
        self.statuses[self.peers[3]["id"]]["transitioning"] = True
        self.assertEqual(agent.repair_all_peer_egress(as_json=True), 1)
        self.repair.assert_not_called()
        self.assertEqual(json.loads(self.output.getvalue())["counts"]["skipped"], 4)

    def test_interface_scope_excludes_other_interfaces_and_non_wireguard_nodes(self):
        self.peers[1]["parent_id"] = "ef00000009"
        self.peers[2]["protocol"] = "sstp"
        self.peers[3]["kind"] = "interface"
        self.assertEqual(agent.repair_all_peer_egress("ef00000001", True), 0)
        self.repair.assert_called_once_with("ef00000001", "10.245.0.2")
        self.assertEqual(len(json.loads(self.output.getvalue())["peers"]), 1)

    def test_bulk_cli_dispatch(self):
        with patch.object(agent, "require_root"), patch.object(agent, "repair_all_peer_egress", return_value=0) as bulk, \
             patch("sys.argv", ["exitflow", "peer-egress-repair", "--all", "--json"]):
            self.assertEqual(agent.main(), 0)
        bulk.assert_called_once_with(None, True)

    def test_all_and_peer_ip_are_rejected_before_any_repairs(self):
        with patch.object(agent, "require_root"), patch("sys.argv", ["exitflow", "peer-egress-repair", "--all", "--peer-ip", "10.245.0.2", "--json"]):
            self.assertEqual(agent.main(), 1)
        self.repair.assert_not_called()
        self.assertIn("cannot be combined", json.loads(self.output.getvalue())["error"])

    def test_interrupt_stops_instead_of_continuing_to_other_peers(self):
        self.repair.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            agent.repair_all_peer_egress(as_json=True)
        self.assertEqual(self.repair.call_count, 1)



class PeerEgressWatchTests(unittest.IsolatedAsyncioTestCase):
    async def test_idle_monitor_checks_firewall_drift_and_cleans_up_on_cancel(self):
        import asyncio
        from unittest.mock import AsyncMock, Mock
        monitor = SimpleNamespace(stdout=SimpleNamespace(readline=AsyncMock()), returncode=None,
                                  terminate=Mock(), communicate=AsyncMock(return_value=(b"", b"")))
        async def idle(coro, timeout):
            coro.close()
            self.assertEqual(timeout, 30)
            raise TimeoutError()
        with patch.object(agent.asyncio, "create_subprocess_exec", AsyncMock(return_value=monitor)), \
             patch.object(agent.asyncio, "wait_for", side_effect=idle), \
             patch.object(agent.asyncio, "to_thread", AsyncMock(side_effect=[None, asyncio.CancelledError()])) as reconcile:
            with self.assertRaises(asyncio.CancelledError):
                await agent.watch_wireguard_network()
        self.assertEqual(reconcile.await_count, 2)
        monitor.terminate.assert_called_once()
        monitor.communicate.assert_awaited_once()
