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
        self.assertEqual(self.assess(), dict(drift=[], blockers=[], evidence=[]))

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
        stack.enter_context(patch.object(agent.peer_diagnostics, "interfaces", return_value=["ef00000001"]))
        stack.enter_context(patch.object(agent, "nodes", return_value=[self.peer]))
        self.status = {self.peer["id"]: dict(active=True, enabled=True)}
        stack.enter_context(patch.object(agent.service_manager, "exit_statuses", return_value=self.status))
        self.addresses = [dict(address="8.8.4.4", interface="eth1")]
        stack.enter_context(patch.object(agent, "inventory", return_value=self.addresses))
        stack.enter_context(patch.object(agent, "wireguard_peer_egress", return_value=self.path))
        def run(*args, **kwargs):
            if args[:5] == ("ip", "-j", "-4", "address", "show"):
                return SimpleNamespace(stdout='[{"ifname":"eth1","addr_info":[{"local":"8.8.4.4"}]}]', returncode=0)
            if args[:2] == ("wg", "show"):
                return SimpleNamespace(stdout="public-key\t10.245.0.26/32\n", returncode=0)
            return self.command.return_value
        self.command = stack.enter_context(patch.object(agent, "command", side_effect=run,
            return_value=SimpleNamespace(stdout='[{"dev":"eth1","table":10000}]', returncode=0)))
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
        self.command.assert_any_call("ip", "-j", "-4", "route", "get", "1.1.1.1", "from", "10.245.0.26", "iif", "ef00000001")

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

    def test_healthy_single_peer_is_not_restarted_or_rewritten(self):
        self.repair_context()
        self.assertEqual(agent.repair_peer_egress("ef00000001", "10.245.0.26", True), 0)
        self.service.assert_not_called()
        self.snapshot.assert_called_once()
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["action"], "unchanged")
        self.assertEqual(result["repaired"], [])

    def test_nat_only_missing_rule_does_not_restart_routing_service(self):
        self.repair_context()
        before = {**self.live, "nat": []}
        self.snapshot.side_effect = [before, self.live]
        self.command.return_value.returncode = 1  # exact rule not present
        self.assertEqual(agent.repair_peer_egress("ef00000001", "10.245.0.26", True), 0)
        self.service.assert_not_called()
        self.command.assert_any_call("iptables", "-w", "5", "-t", "nat", "-I", "POSTROUTING", "1",
            "-o", "eth1", "-s", "10.245.0.26/32", "-m", "comment", "--comment", "ExitFlow Agent ef00000002",
            "-j", "SNAT", "--to-source", "8.8.4.4")
        self.assertEqual(json.loads(self.output.getvalue())["action"], "snat_updated")

    def test_shadowed_snat_moves_atomically_and_reports_the_earlier_rule(self):
        self.repair_context()
        earlier = ["-A", "POSTROUTING", "-o", "eth1", "-j", "MASQUERADE"]
        self.snapshot.side_effect = [{**self.live, "nat": [earlier] + self.live["nat"]}, self.live]
        self.assertEqual(agent.repair_peer_egress("ef00000001", "10.245.0.26", True), 0)
        self.service.assert_not_called()
        calls = [call for call in self.command.call_args_list if call.args[0] == "iptables-restore"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].args, ("iptables-restore", "--wait", "5", "--noflush"))
        transaction = calls[0].kwargs["data"]
        self.assertIn('-D POSTROUTING -o eth1 -s 10.245.0.26/32', transaction)
        self.assertIn('--comment "ExitFlow Agent ef00000002"', transaction)
        self.assertIn('-I POSTROUTING 1', transaction)
        self.assertNotIn("MASQUERADE", transaction)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["pre_repair_evidence"][0]["target"], "MASQUERADE")

    def test_public_identity_check_obeys_longest_prefix_ownership(self):
        run = lambda *args, **kwargs: self.fail("Cached identity must not query commands")
        allowed = {"public-key": "10.245.0.0/24", "other": "10.245.0.26/32"}
        with self.assertRaisesRegex(ValueError, "public key"):
            peer_egress.verify_identity(run, "wg0", "10.245.0.26", "public-key", allowed)
        peer_egress.verify_identity(run, "wg0", "10.245.0.26", "other", allowed)


    def test_existing_wrong_nat_mapping_is_failure_without_opt_in_reset(self):
        self.repair_context()
        wrong = {"available": True, "flows": [{"destination": "1.1.1.1", "translated_ip": "8.8.8.8", "protocol": "tcp", "zone": 0, "mark": 0}]}
        with patch.object(agent.peer_conntrack, "read", return_value={"10.245.0.26": wrong}):
            self.assertEqual(agent.repair_peer_egress("ef00000001", "10.245.0.26", True), 1)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["configuration_status"], "PASS")
        self.assertEqual(result["conntrack_after"]["mismatched_flows"], 1)
        self.assertFalse(any(c.args[:2] == ("conntrack", "-D") for c in self.command.call_args_list))
        self.service.assert_not_called()

    def test_opt_in_reset_removes_only_mismatched_peer_flows(self):
        self.repair_context()
        wrong = {"available": True, "flows": [{"destination": "1.1.1.1", "translated_ip": "8.8.8.8", "protocol": "tcp", "zone": 0, "mark": 0}]}
        with patch.object(agent.peer_conntrack, "read", side_effect=[{"10.245.0.26": wrong}, {"10.245.0.26": {"available": True, "flows": []}}]):
            self.assertEqual(agent.repair_peer_egress("ef00000001", "10.245.0.26", True, True), 0)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["reset_connection_groups"], 1)
        self.assertEqual(result["action"], "conntrack_reset")
        self.assertEqual(result["actual_egress_public_ip"], "Unverified")
        self.command.assert_any_call("conntrack", "-D", "-f", "ipv4", "-p", "tcp", "--orig-src", "10.245.0.26", "--orig-dst", "1.1.1.1", "--reply-dst", "8.8.8.8", "--zone", "0", check=False, timeout=10)
        self.service.assert_not_called()

    def test_real_bulk_core_shares_inspection_and_does_not_restart_forty_healthy_peers(self):
        peers, hosts, rules, routes, nat, allowed = [], [], [], [], [], []
        for number in range(2, 42):
            p = {**self.peer, "id": f"ef{number:08x}", "remote": f"10.245.0.{number}", "address": f"8.8.4.{number}",
                 "table": 10000 + number, "client_public_key": f"key{number}"}
            peers.append(p)
            hosts.append(dict(address=p["address"], interface="eth1"))
            rules.append(dict(priority=p["table"], src=p["remote"], table=p["table"], protocol="242"))
            routes.append(dict(dst="default", table=p["table"], dev="eth1", gateway="8.8.4.1", protocol="242"))
            nat.append(["-A", "POSTROUTING", "-o", "eth1", "-s", p["remote"] + "/32", "-m", "comment", "--comment", "ExitFlow Agent " + p["id"], "-j", "SNAT", "--to-source", p["address"]])
            allowed.append(p["client_public_key"] + " " + p["remote"] + "/32")
        def run(*args, **kwargs):
            if args[0] == "wg":
                return SimpleNamespace(stdout="\n".join(allowed), returncode=0)
            if args[:5] == ("ip", "-j", "-4", "route", "get"):
                ip = args[args.index("from") + 1]
                table = next(p["table"] for p in peers if p["remote"] == ip)
                return SimpleNamespace(stdout=json.dumps([dict(dev="eth1", table=table)]), returncode=0)
            self.fail("Unexpected command: " + str(args))
        with patch.object(agent, "nodes", return_value=peers), patch.object(agent, "inventory", return_value=hosts) as inv, \
             patch.object(agent.peer_diagnostics, "interfaces", return_value=["ef00000001"]), \
             patch.object(agent.peer_diagnostics, "collect", side_effect=AssertionError("No full diagnostics in bulk repair")), \
             patch.object(agent.service_manager, "exit_statuses", return_value={p["id"]: dict(enabled=True, active=True) for p in peers}), \
             patch.object(agent, "wireguard_peer_egress", return_value=self.path), patch.object(agent, "command", side_effect=run) as cmd, \
             patch.object(peer_egress, "snapshot", return_value=dict(rules=rules, routes=routes, nat=nat)) as snap, \
             patch.object(agent.peer_conntrack, "read", return_value={p["remote"]: {"available": True, "flows": []} for p in peers}) as ct, \
             patch.object(agent, "service") as service, contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(agent.repair_all_peer_egress(as_json=True), 0)
        self.assertEqual(json.loads(output.getvalue())["counts"]["pass"], 40)
        service.assert_not_called()
        snap.assert_called_once()
        inv.assert_called_once()
        ct.assert_called_once()
        self.assertEqual(sum(call.args[0] == "wg" for call in cmd.call_args_list), 1)
        self.assertEqual(cmd.call_count, 41)  # 40 forwarded lookups and one shared AllowedIPs query.


    def test_reset_requires_unique_source_across_all_managed_peers(self):
        self.repair_context()
        other = {**self.peer, "id": "ef00000009", "parent_id": "ef00000008", "table": 10009}
        wrong = {"available": True, "flows": [{"destination": "1.1.1.1", "translated_ip": "8.8.8.8", "protocol": "tcp", "zone": 0, "mark": 0}]}
        with patch.object(agent, "nodes", return_value=[self.peer, other]), \
             patch.object(agent.peer_conntrack, "read", return_value={"10.245.0.26": wrong}):
            with self.assertRaisesRegex(agent.AgentError, "source IP is shared"):
                agent.repair_peer_egress("ef00000001", "10.245.0.26", True, True)
        self.assertFalse(any(c.args[:2] == ("conntrack", "-D") for c in self.command.call_args_list))

    def test_cli_passes_explicit_reset_flag_only_to_repair(self):
        with patch.object(agent, "require_root"), patch.object(agent, "repair_all_peer_egress", return_value=0) as bulk, \
             patch("sys.argv", ["exitflow", "peer-egress-repair", "--all", "--reset-connections", "--json"]):
            self.assertEqual(agent.main(), 0)
        bulk.assert_called_once_with(None, True, True)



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
        stack.enter_context(patch.object(agent, "inventory", return_value=[]))
        self.snapshot = stack.enter_context(patch.object(peer_egress, "snapshot", return_value={"rules": [], "routes": [], "nat": []}))
        stack.enter_context(patch.object(agent.peer_conntrack, "read", side_effect=lambda run, ips: {ip: {"available": False, "flows": []} for ip in ips}))
        self.repair = stack.enter_context(patch.object(agent, "repair_peer_egress_result"))
        self.repair.side_effect = lambda interface, ip, context, **kwargs: dict(status="PASS", action="routing_unit_restarted", repaired=["Missing source rule"], remaining_issues=[], actual_egress_public_ip="Unverified")
        self.output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def test_bulk_repairs_all_eligible_peers_without_prompt_and_returns_one_json(self):
        with patch("builtins.input", side_effect=AssertionError("Bulk mode must not prompt")):
            self.assertEqual(agent.repair_all_peer_egress(as_json=True), 0)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["counts"], {"pass": 4, "fail": 0, "skipped": 0})
        self.assertEqual(self.repair.call_count, 4)
        self.snapshot.assert_called_once()
        self.assertTrue(all(p["actual_egress_public_ip"] == "Unverified" for p in result["peers"]))

    def test_one_peer_failure_does_not_stop_remaining_repairs(self):
        self.repair.side_effect = [agent.AgentError("foreign rule"), dict(status="PASS", action="unchanged", repaired=[], remaining_issues=[]),
                                   dict(status="FAIL", remaining_issues=["FIB differs"]), dict(status="PASS", action="unchanged", repaired=[], remaining_issues=[])]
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
        self.assertEqual(self.repair.call_count, 1)
        self.assertEqual(self.repair.call_args.args[:2], ("ef00000001", "10.245.0.2"))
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
