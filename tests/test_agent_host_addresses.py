"""Secondary IPv4 provisioning and reboot persistence without touching host networking."""

import ipaddress
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from agent import host_addresses
from agent import exitflow_agent as agent


class HostAddressTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.addresses = {'ens3': ['203.0.113.1/24'], 'ens4': []}
        self.routes = [{'dev': 'ens4', 'metric': 200}, {'dev': 'ens3', 'metric': 100}]
        self.calls = []
        self.fail_add = False

    def command(self, *args, **kwargs):
        self.calls.append(args)
        if args == ('ip', '-j', '-4', 'address', 'show'):
            rows = [{'ifname': name, 'addr_info': [{'local': str(ipaddress.IPv4Interface(address).ip),
                     'prefixlen': ipaddress.IPv4Interface(address).network.prefixlen} for address in addresses]}
                    for name, addresses in self.addresses.items()]
            return subprocess.CompletedProcess(args, 0, json.dumps(rows))
        if args == ('ip', '-j', '-4', 'route', 'show', 'table', 'main', 'default'):
            return subprocess.CompletedProcess(args, 0, json.dumps(self.routes))
        if args[:4] == ('ip', '-4', 'address', 'add'):
            if self.fail_add:
                return subprocess.CompletedProcess(args, 2, '', 'Cannot assign address')
            self.addresses.setdefault(args[6], []).append(args[4])
            return subprocess.CompletedProcess(args, 0, '')
        self.fail(f'Unexpected network mutation: {args}')

    def ensure(self, address):
        return host_addresses.ensure(self.root, address, self.command, agent.write)

    def additions(self):
        return [call for call in self.calls if call[:4] == ('ip', '-4', 'address', 'add')]

    def test_new_ip_uses_primary_interface_and_is_idempotent(self):
        self.assertEqual(self.ensure('203.0.113.9'), {'address': '203.0.113.9', 'interface': 'ens3'})
        self.ensure('203.0.113.9')
        self.assertEqual(self.additions(), [('ip', '-4', 'address', 'add', '203.0.113.9/32', 'dev', 'ens3')])
        self.assertEqual(self.addresses['ens3'], ['203.0.113.1/24', '203.0.113.9/32'])
        self.assertEqual(host_addresses.records(self.root), [{'address': '203.0.113.9/32', 'interface': 'ens3'}])
        self.assertEqual((self.root / host_addresses.MANIFEST).stat().st_mode & 0o777, 0o600)

    def test_existing_ip_is_not_readded_and_keeps_its_interface_and_prefix(self):
        self.addresses['ens4'] = ['198.51.100.10/27']
        self.routes = []
        self.assertEqual(self.ensure('198.51.100.10')['interface'], 'ens4')
        self.assertEqual(self.additions(), [])
        self.assertEqual(host_addresses.records(self.root), [{'address': '198.51.100.10/27', 'interface': 'ens4'}])

    def test_reboot_restores_only_missing_addresses_once(self):
        self.ensure('203.0.113.9')
        self.addresses['ens4'] = ['198.51.100.10/27']
        self.ensure('198.51.100.10')
        # Simulate reboot: runtime secondary addresses disappear, files survive.
        self.addresses = {'ens3': ['203.0.113.1/24'], 'ens4': []}
        self.calls = []
        host_addresses.restore(self.root, self.command)
        host_addresses.restore(self.root, self.command)
        self.assertEqual(self.additions(), [
            ('ip', '-4', 'address', 'add', '203.0.113.9/32', 'dev', 'ens3'),
            ('ip', '-4', 'address', 'add', '198.51.100.10/27', 'dev', 'ens4')])
        self.assertEqual(self.addresses['ens3'][0], '203.0.113.1/24')

    def test_ambiguous_or_missing_main_route_does_not_assign_ip(self):
        for routes in ([], [{'dev': 'ens3'}, {'dev': 'ens4'}], [{'dev': 'wg0'}], [{'dev': 'ens3', 'flags': ['linkdown']}]):
            self.routes = routes
            with self.assertRaises(ValueError):
                self.ensure('203.0.113.9')
            self.assertFalse((self.root / host_addresses.MANIFEST).exists())
        self.assertEqual(self.additions(), [])

    def test_invalid_ip_never_reaches_a_command(self):
        for address in ('203.0.113.1;id', '203.0.113.999', '203.0.113.9/24', '::1'):
            with self.assertRaises(ValueError):
                self.ensure(address)
        self.assertEqual(self.calls, [])

    def test_failed_assignment_retains_intent_for_retry(self):
        self.fail_add = True
        with self.assertRaisesRegex(ValueError, 'Could not assign'):
            self.ensure('203.0.113.9')
        self.fail_add = False
        self.ensure('203.0.113.9')
        self.assertEqual(self.addresses['ens3'].count('203.0.113.9/32'), 1)

    def test_service_is_enabled_after_remote_upgrade_and_runs_before_agent(self):
        units = self.root / 'units'
        with patch.object(agent, 'SYSTEMD_DIR', units), patch.object(agent, 'command') as command:
            agent.configure_host_address_service()
            agent.configure_host_address_service()
        text = (units / host_addresses.UNIT).read_text()
        self.assertIn('After=network-online.target', text)
        self.assertIn('Before=exitflow-agent.service', text)
        self.assertIn(f'ExecStart={agent.BINARY} host-addresses-up', text)
        self.assertIn('WantedBy=multi-user.target', text)
        self.assertEqual([call.args for call in command.call_args_list].count(('systemctl', 'daemon-reload')), 1)
        command.assert_any_call('systemctl', 'enable', host_addresses.UNIT)
