import { assertCurrent, enabled, list, message, prefix, truth } from './api';
import type { DiagnosticPeer, DiagnosticSession, RouterRow } from './types';

const internalId = (value: unknown) => /^\*[0-9a-f]+$/i.test(String(value || ''));
const main = (row: RouterRow) => (row.table || row['routing-table'] || '') === 'main';

// Every mutation is pinned to the opening session and checked between requests.
export async function repair(session: DiagnosticSession, signal: AbortSignal, peer: DiagnosticPeer) {
  const notes: string[] = [];
  async function write(path: string, method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', body?: Record<string, string | number>) {
    assertCurrent(session, signal);
    const result = await session.request(path, body, 12000, method);
    assertCurrent(session, signal);
    return result;
  }
  function id(row: RouterRow) {
    if (!internalId(row['.id'])) throw new Error('Invalid RouterOS item ID.');
    return String(row['.id']);
  }
  async function move(path: string, row: RouterRow) {
    let lastError: unknown;
    const variants: Record<string, string | number>[] = [{ numbers: id(row), destination: '0' }, { numbers: id(row), destination: 0 }, { '.id': id(row), destination: '0' }];
    for (const body of variants) {
      try { await write(`${path}/move`, 'POST', body); return; }
      catch (error) { assertCurrent(session, signal); if (/before itself/i.test(message(error))) return; lastError = error; }
    }
    throw lastError;
  }
  async function policyOrder() {
    const mangles = await list(session, signal, '/ip/firewall/mangle');
    const prerouting = mangles.filter((row) => row.chain === 'prerouting' && enabled(row));
    const clients = prerouting.filter((row) => String(row['src-address-list'] || '').startsWith('mv-wg-'));
    const tunnels = prerouting.filter((row) => (row['new-routing-mark'] || row['routing-mark']) === 'mv2tr' && !clients.some((client) => client['.id'] === row['.id']));
    const order = mangles.map((row) => row['.id']);
    for (const row of tunnels.slice().reverse()) {
      const index = order.indexOf(row['.id']);
      const firstClient = order.findIndex((item) => clients.some((client) => client['.id'] === item));
      if (firstClient !== -1 && index > firstClient) {
        await move('/ip/firewall/mangle', row);
        order.splice(index, 1); order.unshift(row['.id']);
      }
    }
  }
  let rules = await list(session, signal, '/routing/rule');
  for (const row of rules.filter((row) => row['.id'] && (prefix(row['dst-address']) === '10.0.0.0/8' || internalId(row['routing-mark']) || internalId(row.table) || internalId(row['routing-table'])))) {
    await write(`/routing/rule/${id(row)}`, 'DELETE');
  }
  rules = await list(session, signal, '/routing/rule');
  let lan = rules.find((row) => prefix(row['dst-address']) === '192.168.0.0/16' && row.action === 'lookup' && main(row));
  if (!lan) {
    const existing = rules.find((row) => prefix(row['dst-address']) === '192.168.0.0/16');
    if (existing) await write(`/routing/rule/${id(existing)}`, 'PATCH', { action: 'lookup', table: 'main' });
    else await write('/routing/rule', 'PUT', { 'dst-address': '192.168.0.0/16', action: 'lookup', table: 'main', comment: 'LAN lookup main' });
    rules = await list(session, signal, '/routing/rule');
    lan = rules.find((row) => prefix(row['dst-address']) === '192.168.0.0/16' && row.action === 'lookup' && main(row));
  }
  if (!lan) throw new Error('LAN lookup rule could not be verified.');
  const lanIndex = rules.indexOf(lan);
  if (lanIndex > 0 && rules.slice(0, lanIndex).some((row) => enabled(row) && !main(row))) await move('/routing/rule', lan);
  let filters = await list(session, signal, '/ip/firewall/filter');
  const bypass = filters.filter((row) => /bypass fasttrack/i.test(String(row.comment || '')));
  if (!bypass.every((row, index) => filters[index]?.['.id'] === row['.id'])) {
    for (const row of bypass.slice().reverse()) await move('/ip/firewall/filter', row);
  }
  await policyOrder();
  if (!peer.name.startsWith('mv-wg-')) return notes;

  const [mangles = [], currentRules = [], routes = [], nats = [], peers = []] = await Promise.all([
    '/ip/firewall/mangle', '/routing/rule', '/ip/route', '/ip/firewall/nat', '/interface/wireguard/peers',
  ].map((path) => list(session, signal, path)));
  const endpoint = session.handshake(peers.filter((row) => row.interface === peer.name)).endpoint.split(':')[0] || '';
  const endpointViaExit = routes.some((row) => row['routing-table'] === 'main' && row.gateway === peer.defaultUpstream && prefix(row['dst-address']) === `${endpoint}/32` && enabled(row));
  const usesMvips = mangles.some((row) => (row['new-routing-mark'] || row['routing-mark']) === 'mv2tr' && row['dst-address-list'] === 'MVIPs' && enabled(row));
  if (!peer.isExit && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(endpoint) && usesMvips && !endpointViaExit) {
    const existing = await list(session, signal, `/ip/firewall/address-list?list=MVIPs&address=${encodeURIComponent(endpoint)}`);
    if (!existing.some((row) => [endpoint, `${endpoint}/32`].includes(prefix(row.address)) && enabled(row))) {
      try { await write('/ip/firewall/address-list', 'PUT', { list: 'MVIPs', address: endpoint, comment: `endpoint ${peer.name}` }); }
      catch (error) { assertCurrent(session, signal); if (!/already/i.test(message(error))) throw error; }
    }
  }
  async function fib() {
    const tables = await list(session, signal, '/routing/table?.proplist=.id,name,fib');
    const table = tables.find((row) => row.name === peer.name);
    if (!table) await write('/routing/table', 'PUT', { name: peer.name, fib: 'yes' });
    else if (!truth(table.fib)) await write(`/routing/table/${id(table)}`, 'PATCH', { fib: 'yes' });
  }
  if (!mangles.some((row) => row['src-address-list'] === peer.name && (row['new-routing-mark'] || row['routing-mark']) === peer.name && enabled(row))) {
    await fib();
    await write('/ip/firewall/mangle', 'PUT', { chain: 'prerouting', action: 'mark-routing', 'src-address-list': peer.name, 'dst-address-type': '!local', 'new-routing-mark': peer.name, passthrough: 'no', comment: `client via ${peer.name}` });
  } else {
    for (const row of mangles.filter((row) => row['src-address-list'] === peer.name && truth(row.passthrough) && row['.id'])) await write(`/ip/firewall/mangle/${id(row)}`, 'PATCH', { passthrough: 'no' });
  }
  if (!currentRules.some((row) => row['routing-mark'] === peer.name && (row.table || row['routing-table']) === peer.name && enabled(row))) {
    await fib();
    await write('/routing/rule', 'PUT', { action: 'lookup-only-in-table', table: peer.name, 'routing-mark': peer.name, comment: `lookup ${peer.name}` });
  }
  if (!routes.some((row) => row['routing-table'] === peer.name && prefix(row['dst-address']) === '0.0.0.0/0' && enabled(row))) await write('/ip/route', 'PUT', { 'dst-address': '0.0.0.0/0', gateway: peer.name, 'routing-table': peer.name, comment: `default via ${peer.name}` });
  if (!nats.some((row) => row.chain === 'srcnat' && row.action === 'masquerade' && row['out-interface'] === peer.name && enabled(row))) await write('/ip/firewall/nat', 'PUT', { chain: 'srcnat', action: 'masquerade', 'out-interface': peer.name, comment: `nat ${peer.name}` });
  const nat = (await list(session, signal, '/ip/firewall/nat')).find((row) => row.chain === 'srcnat' && row.action === 'masquerade' && row['out-interface'] === peer.name && enabled(row));
  if (nat) {
    try { await move('/ip/firewall/nat', nat); }
    catch (error) { assertCurrent(session, signal); notes.push(`NAT order: ${message(error)}`); }
  }
  filters = await list(session, signal, '/ip/firewall/filter');
  if (!filters.some((row) => row.chain === 'forward' && row.action === 'accept' && row['src-address-list'] === peer.name && enabled(row))) await write('/ip/firewall/filter', 'PUT', { chain: 'forward', action: 'accept', 'src-address-list': peer.name, comment: `Bypass FastTrack ${peer.name}` });
  await policyOrder();
  assertCurrent(session, signal);
  return notes;
}
