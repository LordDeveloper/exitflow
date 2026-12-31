import unittest
from unittest.mock import patch, call

from agent import exitflow_agent as agent
from agent.http_service import interface_operation
from src.agent_transport import interface_request

OWNER = 'a' * 32
IDS = ['ef00000001', 'ef00000002']


class DashboardNodeRemovalTests(unittest.TestCase):
    def run_batch(self, nodes):
        operate = agent.operate
        with patch.object(agent, 'read_node', side_effect=nodes), patch.object(agent, 'operate') as remove:
            result = operate({'action': 'bulk-remove', 'ids': IDS, 'dashboard_owner': OWNER})
        return result, remove

    def test_only_owned_peers_are_removed(self):
        result, remove = self.run_batch([{'kind': 'peer', 'dashboard_owner': OWNER}] * 2)
        self.assertEqual(result['removed_ids'], IDS)
        self.assertEqual(remove.call_args_list, [call({'action': 'remove', 'id': node_id, 'dashboard_owner': OWNER}) for node_id in IDS])

    def test_foreign_peer_or_parent_rejects_entire_batch(self):
        for forbidden in [{'kind': 'peer', 'dashboard_owner': 'b' * 32}, {'kind': 'interface', 'dashboard_owner': OWNER}, {'kind': 'peer'}]:
            operate = agent.operate
            with patch.object(agent, 'read_node', side_effect=[{'kind': 'peer', 'dashboard_owner': OWNER}, forbidden]), patch.object(agent, 'operate') as remove:
                with self.assertRaises(agent.ExitConflict):
                    operate({'action': 'bulk-remove', 'ids': IDS, 'dashboard_owner': OWNER})
                remove.assert_not_called()

    def test_retry_skips_already_removed_peers(self):
        result, remove = self.run_batch([agent.ExitNotFound('gone'), {'kind': 'peer', 'dashboard_owner': OWNER}])
        self.assertEqual(result['removed_ids'], IDS)
        self.assertEqual(remove.call_count, 1)

    def test_transport_and_http_route_preserve_batch(self):
        method, path, body = interface_request({'action': 'bulk-remove', 'ids': IDS})
        self.assertEqual((method, path), ('DELETE', '/api/interfaces'))
        status, operation = interface_operation(method.encode(), path.encode(), body)
        self.assertEqual(status, 200)
        self.assertEqual(operation, {'action': 'bulk-remove', 'ids': IDS})
