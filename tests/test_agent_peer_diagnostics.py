import contextlib
import io
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent import peer_diagnostics as diagnostics
from agent import exitflow_agent as agent


class PeerDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.node = dict(id="ef00000002", kind="peer", protocol="wireguard", parent_id="wg0",
                         remote="10.245.0.26", address="8.8.4.4", interface="eth1", gateway="8.8.4.1",
                         table=10000, client_public_key="public-key", client_private_key="PRIVATE-SECRET",
                         preshared_key="PRESHARED-SECRET")
        path = self.root / "exits" / self.node["id"]
        path.mkdir(parents=True)
        (path / "node.json").write_text(json.dumps(self.node))
        parent = self.root / "exits" / "wg0"
        parent.mkdir()
        (parent / "node.json").write_text(json.dumps(dict(id="wg0", kind="interface", protocol="wireguard")))
        self.calls = []
        self.failed = set()
        self.responses = {
            ("conntrack", "-L", "-f", "ipv4", "-o", "extended", "--orig-src", "10.245.0.26"): "",
            ("wg", "show", "interfaces"): "wg0 wg1\n",
            ("wg", "show", "wg0", "allowed-ips"): "public-key\t10.245.0.26/32\nother-key\t10.245.0.0/24\n",
            ("wg", "show", "wg0", "endpoints"): "public-key\t1.2.3.4:51820\n",
            ("wg", "show", "wg0", "latest-handshakes"): "public-key\t1700000000\n",
            ("wg", "show", "wg0", "transfer"): "public-key\t100\t200\n",
            ("wg", "show", "wg0", "persistent-keepalive"): "public-key\t25\n",
            ("ip", "-j", "-4", "rule", "show"): json.dumps([
                dict(priority=0, src="all", table="local"),
                dict(priority=10000, src="10.245.0.26", table=10000)]),
            ("ip", "-j", "-4", "route", "show", "table", "all"): json.dumps([
                dict(dst="default", table=10000, dev="eth1", gateway="8.8.4.1")]),
            ("ip", "-j", "-4", "route", "get", "1.1.1.1", "from", "10.245.0.26", "iif", "wg0"):
                json.dumps([dict(dev="eth1", gateway="8.8.4.1", table=10000)]),
            ("ip", "-j", "-4", "address", "show"): json.dumps([
                dict(ifname="eth1", addr_info=[dict(local="8.8.4.4")])]),
            ("iptables-save", "-t", "nat"): '*nat\n-A POSTROUTING -o eth1 -s 10.245.0.26/32 -j SNAT --to-source 8.8.4.4\nCOMMIT\n',
            ("iptables-save", "-t", "mangle"): "*mangle\nCOMMIT\n",
            ("iptables-save", "-t", "filter"): "*filter\nCOMMIT\n",
            ("nft", "-j", "list", "ruleset"): '{"nftables": []}',
            ("sysctl", "-n", "net.ipv4.ip_forward"): "1\n",
        }

    def run_command(self, *args, **kwargs):
        self.calls.append(args)
        if args in self.failed:
            return SimpleNamespace(returncode=1, stdout="")
        self.assertIn(args, self.responses, "Unexpected command (diagnostics must only read)")
        return SimpleNamespace(returncode=0, stdout=self.responses[args])

    def collect(self, **kwargs):
        return diagnostics.collect(self.run_command, self.root, kwargs.get("interface", "wg0"),
                                   kwargs.get("peer_ip", "10.245.0.26"))

    def test_identity_saved_egress_and_live_fields_without_secrets_or_probe_claims(self):
        result = self.collect()
        self.assertEqual(result["expected_egress_public_ip"], "8.8.4.4")
        self.assertEqual(result["public_key"], "public-key")
        self.assertEqual(result["received_bytes"], "100")
        self.assertEqual(result["transmitted_bytes"], "200")
        self.assertEqual(result["actual_egress_public_ip"], "Unverified")
        self.assertEqual(result["active_probe"]["classification"], "not_performed")
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertTrue(all(c[-1] not in ("dump", "showconf") for c in self.calls))
        self.assertEqual(next(c for c in result["checks"] if c["name"] == "Policy routing")["status"], "PASS")
        self.assertEqual(next(c for c in result["checks"] if c["name"] == "Egress IP match")["status"], "UNVERIFIED")

    def test_missing_policy_nat_address_and_disabled_forwarding(self):
        self.responses[("ip", "-j", "-4", "rule", "show")] = "[]"
        self.responses[("iptables-save", "-t", "nat")] = "*nat\nCOMMIT\n"
        self.responses[("ip", "-j", "-4", "address", "show")] = "[]"
        self.responses[("sysctl", "-n", "net.ipv4.ip_forward")] = "0"
        statuses = {c["name"]: c["status"] for c in self.collect()["checks"]}
        for name in ("Policy routing", "NAT / SNAT", "Public IP assigned", "IP forwarding"):
            self.assertEqual(statuses[name], "FAIL")

    def test_unavailable_commands_never_pass(self):
        self.failed.update({("ip", "-j", "-4", "rule", "show"), ("iptables-save", "-t", "nat")})
        result = self.collect()
        statuses = {c["name"]: c["status"] for c in result["checks"]}
        self.assertEqual(statuses["Policy routing"], "UNVERIFIED")
        self.assertEqual(statuses["NAT / SNAT"], "UNVERIFIED")
        self.assertEqual(len(result["collection_errors"]), 2)

    def test_invalid_or_absent_peer_and_interface(self):
        for kwargs in (dict(interface="wg99"), dict(peer_ip="10.246.1.2"),
                       dict(peer_ip="127.0.0.1; touch /tmp/bad"), dict(peer_ip="::1")):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.collect(**kwargs)

    def test_json_and_numbered_interactive_selection(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            diagnostics.cli(self.run_command, self.root, "wg0", "10.245.0.26", True)
        self.assertEqual(json.loads(output.getvalue())["peer_ip"], "10.245.0.26")
        with patch("builtins.input", side_effect=["1", "10.245.0.26"]), contextlib.redirect_stdout(io.StringIO()) as output:
            diagnostics.cli(self.run_command, self.root)
        self.assertIn("1. wg0", output.getvalue())
        with self.assertRaises(ValueError):
            diagnostics.cli(self.run_command, self.root, as_json=True)

    def test_sqlite_read_only_no_migration_and_no_files_created(self):
        db_path = self.root / "agent.sqlite3"
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE peers(config TEXT)")
            db.execute("INSERT INTO peers VALUES (?)", (json.dumps(self.node),))
            db.execute("INSERT INTO peers VALUES (?)", (json.dumps(dict(id="wg0", kind="interface", protocol="wireguard")),))
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.collect()
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_cli_dispatch_and_json_errors(self):
        with patch.object(agent, "require_root"), patch.object(agent, "ROOT", self.root), \
             patch.object(agent, "diagnostics_command", self.run_command), \
             patch("sys.argv", ["exitflow", "peer-diagnostics", "--interface", "wg0", "--peer-ip", "10.245.0.26", "--json"]), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(agent.main(), 0)
        self.assertEqual(json.loads(output.getvalue())["public_key"], "public-key")
        with patch.object(agent, "require_root"), patch("sys.argv", ["exitflow", "peer-diagnostics", "--json"]), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(agent.main(), 1)
        self.assertIn("error", json.loads(output.getvalue()))

    def test_key_mismatch_fails_configuration(self):
        self.node["client_public_key"] = "wrong"
        (self.root / "exits" / self.node["id"] / "node.json").write_text(json.dumps(self.node))
        self.assertEqual(self.collect()["checks"][0]["status"], "FAIL")

    def test_primary_interface_fallback_fails_policy_even_with_saved_rules(self):
        lookup = ("ip", "-j", "-4", "route", "get", "1.1.1.1", "from", "10.245.0.26", "iif", "wg0")
        self.responses[lookup] = json.dumps([dict(dev="eth0", gateway="192.0.2.1")])
        result = self.collect()
        self.assertEqual(next(c for c in result["checks"] if c["name"] == "Policy routing")["status"], "FAIL")
        self.assertEqual(result["outbound_interface"], "eth0")
        self.assertEqual(result["actual_egress_public_ip"], "Unverified")

    def test_mark_qualified_source_rule_cannot_pass(self):
        rules = ("ip", "-j", "-4", "rule", "show")
        self.responses[rules] = json.dumps([dict(priority=10000, src="10.245.0.26", table=10000, fwmark="0x1")])
        result = self.collect()
        self.assertEqual(next(c for c in result["checks"] if c["name"] == "Policy routing")["status"], "WARN")

    def test_interruption_leaves_no_resources_or_state_changes(self):
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        def interrupted(*args, **kwargs):
            if args[0] == "ip":
                raise KeyboardInterrupt()
            return self.run_command(*args, **kwargs)
        with self.assertRaises(KeyboardInterrupt):
            diagnostics.collect(interrupted, self.root, "wg0", "10.245.0.26")
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_malformed_optional_json_is_unverified(self):
        self.responses[("ip", "-j", "-4", "rule", "show")] = '{"error": "oops"}'
        result = self.collect()
        self.assertEqual(next(c for c in result["checks"] if c["name"] == "Policy routing")["status"], "UNVERIFIED")

    def test_no_metadata_does_not_infer_expected_egress_from_primary_ip(self):
        (self.root / "exits" / self.node["id"] / "node.json").unlink()
        result = self.collect()
        self.assertEqual(result["expected_egress_public_ip"], "Unverified")
        self.assertEqual(result["checks"][0]["status"], "UNVERIFIED")

    def test_earlier_source_overlapping_rule_is_reported(self):
        rules = ("ip", "-j", "-4", "rule", "show")
        rows = json.loads(self.responses[rules])
        rows.insert(1, dict(priority=100, src="10.245.0.0/24", table="main"))
        self.responses[rules] = json.dumps(rows)
        result = self.collect()
        self.assertEqual(len(result["potential_routing_conflicts"]["items"]), 1)
        self.assertEqual(next(c for c in result["checks"] if c["name"] == "Routing conflicts")["status"], "WARN")

    def test_only_live_exitflow_interfaces_are_listed(self):
        self.responses[("wg", "show", "interfaces")] = "wg0 de uk gre-wg wg1"
        self.assertEqual(diagnostics.interfaces(self.run_command, self.root), ["wg0"])
        with self.assertRaisesRegex(ValueError, "ExitFlow-managed"):
            self.collect(interface="de")

    def test_terminal_is_a_compact_single_peer_table(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            diagnostics.cli(self.run_command, self.root, "wg0", "10.245.0.26")
        text = output.getvalue()
        self.assertIn("| Peer Diagnostics", text)
        self.assertIn("Expected Egress Public IP", text)
        self.assertIn("8.8.4.4", text)
        self.assertNotIn("other-key", text)
        self.assertNotIn("*nat", text)
        self.assertLess(len(text), 12000)
        self.assertNotIn("routing_tables", text)

    def test_json_excludes_other_peers_and_full_server_firewall_dump(self):
        unrelated = "-A POSTROUTING -s 10.245.0.99/32 -o eth1 -j SNAT --to-source 9.9.9.9\n"
        self.responses[("iptables-save", "-t", "nat")] += unrelated * 10000
        self.responses[("iptables-save", "-t", "mangle")] += "-A FORWARD -i de -j MARK --set-mark 999\n" * 10000
        self.responses[("iptables-save", "-t", "filter")] += "-A FORWARD -s 10.245.0.99/32 -j ACCEPT\n" * 10000
        route_key = ("ip", "-j", "-4", "route", "show", "table", "all")
        self.responses[route_key] = json.dumps(json.loads(self.responses[route_key]) + [dict(table=99999, dev="de", dst="default")])
        result = json.dumps(self.collect())
        self.assertNotIn("10.245.0.99", result)
        self.assertNotIn("9.9.9.9", result)
        self.assertNotIn("99999", result)
        self.assertNotIn("--set-mark 999", result)
        self.assertNotIn("nft_ruleset", result)
        self.assertLess(len(result), 12000)

    def test_scoped_custom_chains_exclude_sibling_peer(self):
        rules = "\n".join(["-A FORWARD -i wg0 -j EFMSS", "-A EFMSS -s 10.245.0.26/32 -j TCPMSS --set-mss 1280",
                              "-A EFMSS -s 10.245.0.99/32 -j TCPMSS --set-mss 1400"])
        evidence = diagnostics.scoped_firewall(rules, "wg0", "10.245.0.26", "eth1", self.node["id"])
        self.assertEqual(len(evidence["items"]), 2)
        self.assertNotIn("1400", str(evidence))

    def test_table_fits_an_eighty_column_terminal(self):
        import os
        with patch.object(diagnostics.shutil, "get_terminal_size", return_value=os.terminal_size((80, 24))), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            diagnostics.cli(self.run_command, self.root, "wg0", "10.245.0.26")
        self.assertTrue(all(len(line) <= 80 for line in output.getvalue().splitlines()))

    def test_unavailable_inventory_never_falls_back_to_unmanaged_interfaces(self):
        (self.root / "agent.sqlite3").write_bytes(b"corrupt database")
        with self.assertRaisesRegex(ValueError, "inventory is unavailable"):
            diagnostics.interfaces(self.run_command, self.root)
