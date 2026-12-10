"""Dashboard transport lifecycle regressions without a live agent."""

import json
import unittest
from unittest.mock import Mock, patch

from src import agent_transport


LINK = "exitflow://tester:secret-password@agent.example:8443?psk=test-secret"
OPERATION = "a" * 32


def response(status, body):
    return Mock(status=status, read=Mock(return_value=json.dumps(body).encode()))


class AgentTransportLifecycleTests(unittest.TestCase):
    def dispatch(self, responses, request=None):
        with patch.object(agent_transport.http.client, "HTTPSConnection") as https, \
                patch.object(agent_transport.time, "sleep"):
            https.return_value.getresponse.side_effect = responses
            result = agent_transport.dispatch({"link": LINK, "request": request or {"action": "create"}})
            return result, https

    def test_pending_create_returns_only_completed_node(self):
        result, https = self.dispatch([
            response(202, {"operation": {"id": OPERATION, "state": "queued"}}),
            response(202, {"operation": {"id": OPERATION, "state": "running"}}),
            response(200, {"operation": {"id": OPERATION, "state": "completed"}, "result": {"id": "ef12345678"}}),
        ])
        self.assertEqual(result, {"id": "ef12345678"})
        paths = [call.args[:2] for call in https.return_value.request.call_args_list]
        self.assertEqual(paths, [("POST", "/api/interfaces"),
                                 ("GET", f"/api/operations/{OPERATION}"),
                                 ("GET", f"/api/operations/{OPERATION}")])

    def test_restart_and_timeout_errors_keep_agent_message(self):
        for status, code, message in [(503, "AGENT_RESTARTED", "Agent restarted during the operation."),
                                      (504, "OPERATION_TIMED_OUT", "Operation deadline exceeded.")]:
            with self.subTest(status=status), self.assertRaisesRegex(agent_transport.AgentTransportError, message):
                self.dispatch([response(status, {"error": message, "code": code,
                                                 "operation": {"id": OPERATION, "state": "failed"}})])

    def test_malformed_pending_identity_never_becomes_a_path(self):
        with self.assertRaisesRegex(agent_transport.AgentTransportError, "Invalid agent operation"):
            self.dispatch([response(202, {"operation": {"id": "../../health", "state": "running"}})])

    def test_pending_identity_cannot_change_or_disappear(self):
        for terminal in [{"result": {"id": "ef12345678"}},
                         {"operation": {"id": "b" * 32, "state": "completed"}, "result": {"id": "ef12345678"}}]:
            with self.subTest(terminal=terminal), self.assertRaisesRegex(agent_transport.AgentTransportError, "did not complete"):
                self.dispatch([response(202, {"operation": {"id": OPERATION, "state": "running"}}), response(200, terminal)])

    def test_shared_deadline_stops_polling_and_closes_connections(self):
        with patch.object(agent_transport.time, "monotonic", side_effect=[0, 0, 0, 0, 76]), \
                patch.object(agent_transport.http.client, "HTTPSConnection") as https:
            https.return_value.getresponse.return_value = response(202, {"operation": {"id": OPERATION, "state": "queued"}})
            with self.assertRaisesRegex(agent_transport.AgentTransportError, "timed out"):
                agent_transport.dispatch({"link": LINK, "request": {"action": "create"}})
            https.return_value.close.assert_called_once()

    def test_inventory_preserves_dashboard_contract(self):
        node = {"id": "ef12345678"}
        address = {"address": "203.0.113.1", "interface": "eth0"}
        result, _ = self.dispatch([response(200, {"result": {"interfaces": [node], "addresses": [address]}})], {"action": "list"})
        self.assertEqual(result["exits"], [node])
        self.assertEqual(result["interfaces"], [address])
        self.assertTrue(result["editable"])

    def test_legacy_agent_status_falls_back_to_authenticated_inventory(self):
        result, https = self.dispatch([
            response(404, {"error": "Route not found."}),
            response(200, {"result": {"exits": []}}),
        ], {"action": "agent-status"})
        self.assertEqual(result, {"connection": "connected", "version": None, "can_update": False})
        self.assertEqual([call.args[:2] for call in https.return_value.request.call_args_list],
                         [("GET", "/api/health"), ("POST", "/v1/exits")])

    def test_slow_response_watchdog_is_started_and_cancelled(self):
        with patch.object(agent_transport.threading, "Timer") as timer:
            self.dispatch([response(200, {"result": {"id": "ef12345678"}})])
            timer.return_value.start.assert_called_once()
            timer.return_value.cancel.assert_called_once()


if __name__ == "__main__":
    unittest.main()
