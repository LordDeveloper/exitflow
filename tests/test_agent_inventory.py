import json
import unittest
from unittest.mock import patch

from agent import exitflow_agent as agent


class InventoryTests(unittest.TestCase):
    @patch.object(agent, "command")
    def test_incomplete_rows_do_not_hide_valid_addresses(self, command):
        address = {"scope": "global", "local": "203.0.113.7"}
        rows = [{"addr_info": [address]}, None, {"ifname": "eth1", "addr_info": None}]
        rows.extend({"ifname": name, "addr_info": [None, address]}
                    for name in (None, "", "lo", "efabcd0123", "eth0"))
        command.return_value.stdout = json.dumps(rows)
        self.assertEqual(agent.inventory(), [{"interface": "eth0", "address": "203.0.113.7"}])
