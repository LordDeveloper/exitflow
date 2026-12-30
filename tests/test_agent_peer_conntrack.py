import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from agent import peer_conntrack as ct


class ConntrackTests(unittest.TestCase):
    peer = "10.245.0.53"
    expected = "38.17.64.253"

    def line(self, translated="206.1.96.2", source=None, destination="1.1.1.1", zone=0):
        return (f"ipv4 2 tcp 6 300 ESTABLISHED src={source or self.peer} dst={destination} sport=4242 dport=443 "
                f"src={destination} dst={translated} sport=443 dport=4242 [ASSURED] mark=123 zone={zone} use=1\n")

    def read(self, text):
        self.run = Mock(return_value=SimpleNamespace(stdout=text, stderr="", returncode=0))
        return ct.read(self.run, [self.peer])[self.peer]

    def test_primary_ip_mapping_is_observed_but_not_labeled_external_measurement(self):
        observation = self.read(self.line())
        report = ct.summary(observation, self.peer, self.expected)
        self.assertEqual(report["status"], "WARN")
        self.assertEqual(report["translated_addresses"], {"206.1.96.2": 1})
        self.assertEqual(report["connection_marks"], {"123": 1})
        self.assertIn("not external", report["classification"])
        self.run.assert_called_once_with("conntrack", "-L", "-f", "ipv4", "-o", "extended", "--orig-src", self.peer, check=False, timeout=10)

    def test_expected_mapping_passes_only_kernel_check(self):
        report = ct.summary(self.read(self.line(self.expected)), self.peer, self.expected)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["mismatched_flows"], 0)

    def test_other_peers_lan_and_dnat_flows_are_excluded(self):
        text = self.line(source="10.245.0.99") + self.line(destination="192.168.1.1")
        text += self.line().replace("src=1.1.1.1 dst=", "src=9.9.9.9 dst=")
        self.assertEqual(self.read(text)["flows"], [])

    def test_missing_tool_is_unverified_and_does_not_trigger_deletion(self):
        run = Mock(side_effect=RuntimeError("unavailable"))
        report = ct.summary(ct.read(run, [self.peer])[self.peer], self.peer, self.expected)
        self.assertEqual(report["status"], "UNVERIFIED")
        self.assertEqual(ct.reset_mismatched(run, {"flows": []}, self.peer, self.expected), 0)
        self.assertEqual(run.call_count, 1)

    def test_reset_selects_only_wrong_destination_groups_in_default_zone(self):
        observation = self.read(self.line() * 3 + self.line(self.expected) + self.line(zone=5))
        run = Mock(return_value=SimpleNamespace(returncode=0, stdout="", stderr="3 flow entries have been deleted"))
        self.assertEqual(ct.reset_mismatched(run, observation, self.peer, self.expected), 1)
        run.assert_called_once_with("conntrack", "-D", "-f", "ipv4", "-p", "tcp", "--orig-src", self.peer,
            "--orig-dst", "1.1.1.1", "--reply-dst", "206.1.96.2", "--zone", "0", check=False, timeout=10)
        self.assertNotIn("-F", run.call_args.args)
        self.assertNotIn(self.expected, run.call_args.args)

    def test_deletion_failure_is_not_reported_as_success(self):
        observation = self.read(self.line())
        run = Mock(return_value=SimpleNamespace(returncode=1, stdout="", stderr="Operation not permitted"))
        with self.assertRaises(RuntimeError):
            ct.reset_mismatched(run, observation, self.peer, self.expected)

    def test_bulk_read_uses_one_command_and_returns_only_requested_peers(self):
        run = Mock(return_value=SimpleNamespace(returncode=0, stdout=self.line() + self.line(source="10.245.0.99") + self.line(source="10.245.0.54")))
        result = ct.read(run, [self.peer, "10.245.0.54"])
        self.assertEqual(set(result), {self.peer, "10.245.0.54"})
        run.assert_called_once_with("conntrack", "-L", "-f", "ipv4", "-o", "extended", check=False, timeout=10)

    def test_empty_selection_does_not_dump_global_conntrack(self):
        run = Mock()
        self.assertEqual(ct.read(run, []), {})
        run.assert_not_called()

    def test_connections_to_servers_own_public_ip_are_not_treated_as_egress(self):
        observation = self.read(self.line(destination="206.1.96.2", translated=self.peer))
        filtered = ct.exclude_local(observation, ["206.1.96.2", self.expected])
        self.assertEqual(filtered["flows"], [])
        run = Mock()
        self.assertEqual(ct.reset_mismatched(run, filtered, self.peer, self.expected), 0)
        run.assert_not_called()
