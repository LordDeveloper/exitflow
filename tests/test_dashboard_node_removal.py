import unittest
from contextlib import ExitStack
from unittest.mock import patch, call

from agent import exitflow_agent as agent
from agent.http_service import interface_operation
from src.agent_transport import interface_request

OWNER = 'a' * 32
IDS = ['ef00000001', 'ef00000002']
PARENT = 'ef00000003'


def peer(node_id, **fields):
    return {'id': node_id, 'kind': 'peer', 'protocol': 'wireguard', 'parent_id': PARENT,
            'dashboard_owner': OWNER, **fields}


class DashboardNodeRemovalTests(unittest.TestCase):
    def run_batch(self, nodes):
        with ExitStack() as stack:
            stack.enter_context(patch.object(agent, 'read_node', side_effect=nodes))
            stack.enter_context(patch.object(agent, 'parent_for', return_value={'id': PARENT}))
            mocks = {name: stack.enter_context(patch.object(agent, name)) for name in
                     ('command', 'remove_exit', 'configure_wireguard_parent', 'save_node', 'sync_wireguard_peer')}
            result = agent.operate({'action': 'bulk-remove', 'ids': IDS, 'dashboard_owner': OWNER})
        return result, mocks

    def test_only_owned_peers_are_removed_with_one_service_batch_and_one_parent_write(self):
        result, mocks = self.run_batch([peer(node_id) for node_id in IDS])
        self.assertEqual(result['removed_ids'], IDS)
        mocks['command'].assert_called_once_with('systemctl', 'disable', '--now',
            'exitflow-exit@ef00000001.service', 'exitflow-exit@ef00000002.service')
        mocks['configure_wireguard_parent'].assert_called_once_with({'id': PARENT}, excluded_peers=set(IDS))
        self.assertEqual(mocks['remove_exit'].call_args_list,
                         [call(peer(node_id), service_stopped=True) for node_id in IDS])
        self.assertEqual(mocks['sync_wireguard_peer'].call_count, 2)

    def test_foreign_peer_or_parent_rejects_entire_batch(self):
        for forbidden in [peer(IDS[1], dashboard_owner='b' * 32), peer(IDS[1], kind='interface'), peer(IDS[1], dashboard_owner=None)]:
            with patch.object(agent, 'read_node', side_effect=[peer(IDS[0]), forbidden]), \
                    patch.object(agent, 'command') as command, patch.object(agent, 'configure_wireguard_parent') as configure:
                with self.assertRaises(agent.ExitConflict):
                    agent.operate({'action': 'bulk-remove', 'ids': IDS, 'dashboard_owner': OWNER})
                command.assert_not_called()
                configure.assert_not_called()

    def test_retry_skips_already_removed_peers(self):
        result, mocks = self.run_batch([agent.ExitNotFound('gone'), peer(IDS[1])])
        self.assertEqual(result['removed_ids'], IDS)
        self.assertEqual(mocks['remove_exit'].call_count, 1)
        mocks['command'].assert_called_once_with('systemctl', 'disable', '--now', 'exitflow-exit@ef00000002.service')

    def test_fully_removed_retry_needs_no_service_calls_or_parent_writes(self):
        _, mocks = self.run_batch([agent.ExitNotFound('gone')] * 2)
        mocks['command'].assert_not_called()
        mocks['configure_wireguard_parent'].assert_not_called()

    def test_transport_and_http_route_preserve_batch(self):
        method, path, body = interface_request({'action': 'bulk-remove', 'ids': IDS})
        self.assertEqual((method, path), ('DELETE', '/api/interfaces'))
        status, operation = interface_operation(method.encode(), path.encode(), body)
        self.assertEqual(status, 200)
        self.assertEqual(operation, {'action': 'bulk-remove', 'ids': IDS})
