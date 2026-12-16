import { assertId, isTrue } from '../../shared/router/utilities.js';
import { parseRosDuration } from '../../shared/router/formatting.js';

export function createInterfaceConfigExporter({ interfaceRequests, readInterfaceAddresses, assertInterfaceSession, parseWireGuardAddress, wireguardDnsSlots }) {
  return async function exportInterfaceConfig(target, session) {
    const { apiList } = interfaceRequests(session);
    const [interfaces, rows, addresses] = await Promise.all([
      apiList('/interface/wireguard/' + assertId(target['.id']) + '?.proplist=.id,name,private-key,listen-port,mtu,comment'),
      apiList('/interface/wireguard/peers?.proplist=interface,public-key,preshared-key,endpoint-address,endpoint-port,allowed-address,persistent-keepalive,disabled&interface=' + encodeURIComponent(target.name)),
      readInterfaceAddresses(target.name, false, session),
    ]);
    assertInterfaceSession(session);
    const iface = interfaces.find(row => row['.id'] === target['.id'] && row.name === target.name);
    if (!iface) throw new Error('The WireGuard interface changed. Refresh the list and try again.');
    const key = (value, label) => {
      if (!/^[A-Za-z0-9+/]{43}=$/.test(value || '')) throw new Error(label + ' is unavailable or invalid. Check RouterOS sensitive data permissions.');
      return value;
    };
    const ipList = (values, prefixRequired) => [...new Set(values.map(value => parseWireGuardAddress(String(value).trim(), prefixRequired).address))];
    const ips = ipList(addresses.filter(row => !isTrue(row.disabled)).map(row => row.address), true);
    if (!ips.length) throw new Error('The WireGuard interface has no active IP addresses to export.');
    const lines = ['[Interface]', 'PrivateKey = ' + key(iface['private-key'], 'WireGuard private key'), 'Address = ' + ips.join(', ')];
    const dns = [...new Set(wireguardDnsSlots(iface).map(slot => slot.upstream))];
    if (dns.length) lines.push('DNS = ' + dns.join(', '));
    for (const [field, property] of [['ListenPort', 'listen-port'], ['MTU', 'mtu']]) {
      if (iface[property]) {
        const value = Number(iface[property]);
        if (!Number.isInteger(value) || value < (field === 'MTU' ? 68 : 0) || value > 65535) throw new Error('Invalid WireGuard ' + field + '.');
        lines.push(field + ' = ' + value);
      }
    }
    const peers = rows.filter(row => row.interface === iface.name && !isTrue(row.disabled));
    if (!peers.length) throw new Error('The WireGuard interface has no enabled peers to export.');
    for (const peer of peers) {
      lines.push('', '[Peer]', 'PublicKey = ' + key(peer['public-key'], 'WireGuard peer public key'));
      if (peer['preshared-key']) lines.push('PresharedKey = ' + key(peer['preshared-key'], 'WireGuard preshared key'));
      const allowed = ipList(String(peer['allowed-address'] || '').split(',').filter(Boolean), false);
      if (!allowed.length) throw new Error('A WireGuard peer has no AllowedIPs to export.');
      lines.push('AllowedIPs = ' + allowed.join(', '));
      const host = String(peer['endpoint-address'] || '').trim();
      if (host) {
        const port = Number(peer['endpoint-port']);
        if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid WireGuard endpoint port.');
        if (host.includes(':')) parseWireGuardAddress(host, false);
        else if (!/^[a-z0-9.-]+$/i.test(host)) throw new Error('Invalid WireGuard endpoint address.');
        lines.push('Endpoint = ' + (host.includes(':') ? '[' + host + ']' : host) + ':' + port);
      }
      const keepalive = parseRosDuration(peer['persistent-keepalive'] || '0');
      if (!Number.isInteger(keepalive) || keepalive < 0 || keepalive > 65535) throw new Error('Invalid WireGuard PersistentKeepalive.');
      lines.push('PersistentKeepalive = ' + keepalive);
    }
    return { filename: iface.name.replace(/[^A-Za-z0-9_.-]/g, '-').slice(0, 63) + '.conf', content: lines.join('\n') + '\n' };
  };
}
