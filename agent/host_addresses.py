"""Persist dashboard-requested secondary IPv4 addresses without rewriting host networking."""

from contextlib import contextmanager
import fcntl
import ipaddress
import json
import re
import time

from agent import execution


MANIFEST = 'host-addresses.json'
UNIT = 'exitflow-host-addresses.service'


def interface_name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value):
        raise ValueError('Invalid host interface name.')
    return value


@contextmanager
def locked(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (root / 'host-addresses.lock').open('a') as lock:
        while True:
            execution.check()
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.05)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def records(root):
    path = root / MANIFEST
    if not path.exists():
        return []
    saved = json.loads(path.read_text())
    if not isinstance(saved, list):
        raise ValueError('Invalid saved host IPv4 addresses.')
    result = []
    for row in saved:
        if not isinstance(row, dict):
            raise ValueError('Invalid saved host IPv4 address.')
        result.append({'address': str(ipaddress.IPv4Interface(row.get('address'))),
                       'interface': interface_name(row.get('interface'))})
    return result


def assigned(command):
    # Include down interfaces too: an existing address must never be duplicated.
    rows = json.loads(command('ip', '-j', '-4', 'address', 'show').stdout)
    result = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('addr_info'), list):
            continue
        for info in row['addr_info']:
            if not isinstance(info, dict) or info.get('family', 'inet') != 'inet':
                continue
            try:
                address = ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}")
                name = interface_name(row.get('ifname'))
            except (KeyError, ValueError):
                continue
            result.setdefault(str(address.ip), {'address': str(address), 'interface': name})
    return result


def primary_interface(command):
    rows = json.loads(command('ip', '-j', '-4', 'route', 'show', 'table', 'main', 'default').stdout)
    candidates = [row for row in rows if isinstance(row, dict) and row.get('dev')
                  and row.get('type', 'unicast') == 'unicast' and 'linkdown' not in row.get('flags', [])
                  and not re.match(r'^(?:lo$|ef[0-9a-f]{8}|wg|tun|tap|ppp)', row['dev'])]
    if not candidates:
        raise ValueError('No primary IPv4 default-route interface was found.')
    metric = min(int(row.get('metric', 0)) for row in candidates)
    names = {interface_name(row['dev']) for row in candidates if int(row.get('metric', 0)) == metric}
    if len(names) != 1:
        raise ValueError('The primary IPv4 interface is ambiguous; configure a unique preferred default route first.')
    return names.pop()


def add_missing(row, command):
    address = str(ipaddress.IPv4Interface(row['address']).ip)
    result = command('ip', '-4', 'address', 'add', row['address'], 'dev', row['interface'], check=False)
    if result.returncode:
        # A network manager may have assigned it between our read and add.
        actual = assigned(command).get(address)
        if actual:
            return actual
        raise ValueError(f"Could not assign IPv4 {address} to {row['interface']}.")
    return row


def ensure(root, address, command, write):
    address = str(ipaddress.IPv4Address(address))
    with locked(root):
        saved = records(root)
        current = assigned(command).get(address)
        previous = next((row for row in saved if str(ipaddress.IPv4Interface(row['address']).ip) == address), None)
        row = current or previous or {'address': address + '/32', 'interface': primary_interface(command)}
        updated = [item for item in saved if str(ipaddress.IPv4Interface(item['address']).ip) != address] + [row]
        if updated != saved:
            # Write ahead of the live change so a crash/retry cannot lose persistence.
            write(root / MANIFEST, json.dumps(updated, indent=2) + '\n')
        if not current:
            actual = add_missing(row, command)
            if actual != row:
                updated[-1] = actual
                write(root / MANIFEST, json.dumps(updated, indent=2) + '\n')
            row = actual
        return {'address': address, 'interface': row['interface']}


def restore(root, command):
    with locked(root):
        saved = records(root)
        if not saved:
            return
        current = assigned(command)
        failures = []
        for row in saved:
            execution.check()
            address = str(ipaddress.IPv4Interface(row['address']).ip)
            if address in current:
                continue
            try:
                current[address] = add_missing(row, command)
            except (OSError, ValueError) as error:
                failures.append(str(error))
        if failures:
            raise ValueError('Host IPv4 restore failed: ' + ' | '.join(failures))


def unit(binary):
    return f'''[Unit]
Description=Restore ExitFlow secondary IPv4 addresses
Wants=network-online.target
After=network-online.target
Before=exitflow-agent.service

[Service]
Type=oneshot
ExecStart={binary} host-addresses-up
RemainAfterExit=yes
TimeoutStartSec=120

[Install]
WantedBy=multi-user.target
'''
