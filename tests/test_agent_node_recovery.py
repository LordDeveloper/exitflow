import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from agent import exitflow_agent as agent


class NodeRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(agent, 'ROOT', self.root))
        self.node = {'id': 'ef00000001', 'kind': 'interface', 'protocol': 'wireguard', 'label': 'Node',
                     'endpoint': '203.0.113.1', 'port': 51820}
        agent.node_dir(self.node).mkdir(parents=True)
        self.status = {'active': False, 'enabled': True, 'result': 'exit-code', 'exit_status': '1'}
        self.link_up = False
        self.enterContext(patch.object(agent, 'nodes', side_effect=lambda: [agent.read_node(self.node['id'])]))
        self.enterContext(patch.object(agent.service_manager, 'exit_statuses', side_effect=lambda *_: {self.node['id']: self.status}))
        self.enterContext(patch.object(agent.wg_optimization, 'interface_up', side_effect=lambda *_: self.link_up))
        self.service = self.enterContext(patch.object(agent, 'service', return_value=subprocess.CompletedProcess([], 0)))
        self.enterContext(patch.object(agent, 'optimize_wireguard'))
        agent.save_node(self.node)

    def test_failed_enabled_node_is_recovered_without_changing_keys_or_identity(self):
        agent.reconcile_wireguard_egress([])
        self.service.assert_called_once_with(self.node, 'restart')
        self.assertEqual(agent.read_node(self.node['id']), self.node)
        self.assertIn('last_error', agent.public(self.node))

    def test_missing_link_is_recovered_even_when_service_reports_active(self):
        self.status['active'] = True
        agent.reconcile_wireguard_egress([])
        self.assertEqual(self.service.call_count, 1)

    def test_healthy_live_link_is_not_restarted_for_inaccurate_inactive_service_reporting(self):
        self.link_up = True
        agent.reconcile_wireguard_egress([])
        self.service.assert_not_called()

    def test_recovery_is_rate_limited(self):
        agent.reconcile_wireguard_egress([])
        agent.reconcile_wireguard_egress([])
        self.assertEqual(self.service.call_count, 1)

    def test_successful_recovery_preserves_the_actual_last_failure(self):
        agent.record_node_error(self.node, 'Error: endpoint configuration missing')
        before = agent.last_node_error(self.node)
        agent.reconcile_wireguard_egress([])
        self.assertEqual(agent.last_node_error(self.node), before)

    def test_manual_stop_disabled_pending_and_transitioning_nodes_stay_stopped(self):
        for fields, status in [({'node_suspended': True}, self.status), ({}, {**self.status, 'enabled': False}),
                               ({'activation_pending': True}, self.status), ({}, {**self.status, 'transitioning': True})]:
            agent.save_node({**self.node, **fields})
            self.status = status
            agent.reconcile_wireguard_egress([])
        self.service.assert_not_called()

    def test_failed_recovery_is_retained_and_does_not_break_monitor(self):
        self.service.side_effect = agent.AgentError('restart failed')
        agent.reconcile_wireguard_egress([])
        result = agent.public(self.node)
        self.assertEqual(result['last_error'], 'restart failed')
        self.assertGreater(result['last_error_at'], 0)

    def test_start_and_stop_persist_explicit_intent(self):
        agent.stop_node(self.node)
        self.assertTrue(agent.read_node(self.node['id'])['node_suspended'])
        agent.activate_node(self.node)
        self.assertFalse(agent.read_node(self.node['id'])['node_suspended'])

    def test_latest_error_is_bounded_redacted_and_survives_reload(self):
        agent.record_node_error(self.node, 'Error: ' + 'A' * 43 + '=')
        error = agent.last_node_error(self.node)
        self.assertIn('[redacted key]', error['last_error'])
        self.assertNotIn('A' * 43, json.dumps(error))
        self.assertEqual(agent.public(self.node)['last_error'], error['last_error'])


class LinkStateTests(unittest.TestCase):
    def test_missing_link_and_unreadable_link_are_distinct(self):
        with patch.object(Path, 'read_text', side_effect=FileNotFoundError):
            self.assertIs(agent.wg_optimization.interface_up('ef00000001'), False)
        with patch.object(Path, 'read_text', side_effect=PermissionError):
            self.assertIsNone(agent.wg_optimization.interface_up('ef00000001'))
