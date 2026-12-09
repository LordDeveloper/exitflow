import { assertCurrent, availablePort, id, ip, list, message, move, remove, setDisabled, truth, write } from './api';
import type { Relay, RelayNode, RelaySession, RouterRow } from './types';

const endpointTag = 'Exitflow Mullvad endpoint: ';
const enabled = (row: RouterRow) => !truth(row.disabled);

async function fib(session: RelaySession, name: string) {
  const row = (await list(session, '/routing/table')).find((item) => item.name === name);
  if (!row) await write(session, '/routing/table', 'PUT', { name, fib: 'yes' });
  else if (!truth(row.fib)) await write(session, '/routing/table/' + id(row['.id']), 'PATCH', { fib: 'yes' });
}

async function dataPath(session: RelaySession, name: string) {
  const [mangles = [], rules = [], routes = [], nats = [], filters = []] = await Promise.all([
    '/ip/firewall/mangle', '/routing/rule', '/ip/route', '/ip/firewall/nat', '/ip/firewall/filter',
  ].map((path) => list(session, path)));
  const mark = (row: RouterRow) => row['new-routing-mark'] || row['routing-mark'];
  await fib(session, name);
  if (!mangles.some((row) => row['src-address-list'] === name && mark(row) === name && enabled(row))) {
    await write(session, '/ip/firewall/mangle', 'PUT', { chain: 'prerouting', action: 'mark-routing', 'src-address-list': name, 'dst-address-type': '!local', 'new-routing-mark': name, passthrough: 'no', comment: 'client via ' + name });
  } else for (const row of mangles.filter((item) => item['src-address-list'] === name && truth(item.passthrough))) await write(session, '/ip/firewall/mangle/' + id(row['.id']), 'PATCH', { passthrough: 'no' });
  if (!rules.some((row) => row['routing-mark'] === name && (row.table || row['routing-table']) === name && enabled(row))) await write(session, '/routing/rule', 'PUT', { action: 'lookup-only-in-table', table: name, 'routing-mark': name, comment: 'lookup ' + name });
  if (!routes.some((row) => row['routing-table'] === name && row['dst-address'] === '0.0.0.0/0' && enabled(row))) await write(session, '/ip/route', 'PUT', { 'dst-address': '0.0.0.0/0', gateway: name, 'routing-table': name, comment: 'default via ' + name });
  if (!nats.some((row) => row.chain === 'srcnat' && row.action === 'masquerade' && row['out-interface'] === name && enabled(row))) await write(session, '/ip/firewall/nat', 'PUT', { chain: 'srcnat', action: 'masquerade', 'out-interface': name, comment: 'nat ' + name });
  const nat = (await list(session, '/ip/firewall/nat')).find((row) => row.chain === 'srcnat' && row.action === 'masquerade' && row['out-interface'] === name && enabled(row));
  if (nat) { try { await move(session, '/ip/firewall/nat', nat); } catch { assertCurrent(session); } }
  if (!filters.some((row) => row.chain === 'forward' && row.action === 'accept' && row['src-address-list'] === name && enabled(row))) await write(session, '/ip/firewall/filter', 'PUT', { chain: 'forward', action: 'accept', 'src-address-list': name, comment: 'Bypass FastTrack ' + name });
  const ordered = await list(session, '/ip/firewall/mangle');
  const clients = ordered.filter((row) => row.chain === 'prerouting' && row['src-address-list']?.startsWith('mv-wg-') && enabled(row));
  const tunnels = ordered.filter((row) => row.chain === 'prerouting' && mark(row) === 'mv2tr' && enabled(row) && !clients.includes(row));
  const firstClient = ordered.findIndex((row) => clients.includes(row));
  if (firstClient >= 0) for (const row of tunnels.filter((item) => ordered.indexOf(item) > firstClient).reverse()) await move(session, '/ip/firewall/mangle', row);
}

async function endpointRoute(session: RelaySession, relay: Relay, name: string, interfaces: RouterRow[], peers: RouterRow[], routes: RouterRow[]) {
  if (!session.upstream) return;
  if (peers.some((row) => row.interface === session.upstream && [row['endpoint-address'], row['current-endpoint-address']].includes(relay.ip || ''))) throw new Error(`آدرس این رله با endpoint خود ${session.upstream} یکی است`);
  const existing = routes.filter((row) => row['routing-table'] === 'main' && row['dst-address'] === relay.ip + '/32' && enabled(row));
  if (existing.some((row) => row.gateway !== session.upstream)) throw new Error('برای ' + relay.ip + '/32 در جدول main مسیر متعارض با gateway دیگری وجود دارد.');
  if (!interfaces.some((row) => row.name === session.upstream && enabled(row))) throw new Error(`برای مسیریابی endpoint رله، اینترفیس ${session.upstream} باید فعال باشد.`);
  if (!existing.length) await write(session, '/ip/route', 'PUT', { 'dst-address': relay.ip + '/32', gateway: session.upstream, 'routing-table': 'main', comment: endpointTag + name });
}

async function cleanup(session: RelaySession, name: string, oldPeers: RouterRow[], keepIp?: string) {
  const [peers = [], routes = [], mvips = []] = await Promise.all([
    list(session, '/interface/wireguard/peers'), list(session, '/ip/route'), list(session, '/ip/firewall/address-list?list=MVIPs'),
  ]);
  const previous = new Set(oldPeers.flatMap((row) => [ip(row['endpoint-address']), ip(row['current-endpoint-address'])]));
  const used = new Set(peers.filter((row) => row.interface !== name).flatMap((row) => [ip(row['endpoint-address']), ip(row['current-endpoint-address'])]));
  for (const row of routes) {
    if (row['routing-table'] !== 'main' || truth(row.dynamic) || !row['dst-address']?.endsWith('/32')) continue;
    const address = ip(row['dst-address']);
    if (address === keepIp || used.has(address)) continue;
    const tag = row.comment || '';
    if (tag === endpointTag + name || ((tag.startsWith(endpointTag) || tag === 'Mullvad endpoint via exit') && previous.has(address))) await remove(session, '/ip/route', row);
  }
  if (!keepIp) for (const row of mvips) if (previous.has(ip(row.address)) && !used.has(ip(row.address))) await remove(session, '/ip/firewall/address-list', row);
}

export async function install(session: RelaySession, relayName: string) {
  const saved = await session.provision(relayName);
  try {
    const { relay, address, credentialId, credentialName, network } = saved;
    const name = 'mv-wg-' + relay.name;
    const [interfaces = [], peers = [], routes = [], addresses = []] = await Promise.all([
      '/interface/wireguard', '/interface/wireguard/peers', '/ip/route', '/ip/address',
    ].map((path) => list(session, path)));
    if (peers.some((row) => row.interface !== name && row['endpoint-address'] === relay.ip && row['public-key'] === relay.publicKey)) throw new Error('این رله از قبل روی اینترفیس دیگری نصب شده است');
    const existingPeers = peers.filter((row) => row.interface === name);
    if (existingPeers.length && (existingPeers.length !== 1 || existingPeers[0]?.['endpoint-address'] !== relay.ip || existingPeers[0]?.['public-key'] !== relay.publicKey)) throw new Error('این اینترفیس از قبل Peer دیگری دارد. از گزینهٔ تغییر رله استفاده کنید.');
    await endpointRoute(session, relay, name, interfaces, peers, routes);
    const current = interfaces.find((row) => row.name === name);
    const comment = 'cred:' + credentialId + (credentialName ? ' ' + credentialName : '');
    if (!current) {
      try { await write(session, '/interface/wireguard', 'PUT', { name, 'private-key': saved.key, 'listen-port': availablePort(interfaces), mtu: 1320, disabled: 'yes', comment }); }
      catch { assertCurrent(session); throw new Error('ساخت اینترفیس WireGuard روی روتر ناموفق بود'); }
    } else if (Number(/^cred:(\d+)\b/.exec(current.comment || '')?.[1]) !== credentialId) await write(session, '/interface/wireguard/' + id(current['.id']), 'PATCH', { comment });
    if (!addresses.some((row) => row.interface === name && row.address === address)) await write(session, '/ip/address', 'PUT', { address, interface: name, ...(network ? { network } : {}) });
    if (!existingPeers.length) await write(session, '/interface/wireguard/peers', 'PUT', { interface: name, 'public-key': relay.publicKey, 'endpoint-address': relay.ip, 'endpoint-port': '51820', 'allowed-address': '0.0.0.0/0', 'persistent-keepalive': '1s' });
    await dataPath(session, name);
    await setDisabled(session, name, false);
    try { await session.test(name, false, relay.ip); } catch { assertCurrent(session); }
  } catch (error) {
    throw new Error(message(error).split(saved.key).join('[redacted]'));
  } finally { saved.key = ''; }
}

export async function change(session: RelaySession, node: RelayNode, relay: Relay) {
  const [interfaces = [], peers = [], routes = []] = await Promise.all(['/interface/wireguard', '/interface/wireguard/peers', '/ip/route'].map((path) => list(session, path)));
  if (!interfaces.some((row) => row.name === node.name && row['.id'] === node.id)) throw new Error('اینترفیس تغییر کرده است. دوباره انتخاب کنید.');
  const old = peers.filter((row) => row.interface === node.name);
  if (old.length !== 1) throw new Error('برای تغییر رله باید اینترفیس دقیقاً یک peer داشته باشد');
  if (peers.some((row) => row.interface !== node.name && row['endpoint-address'] === relay.ip && row['public-key'] === relay.publicKey)) throw new Error('این رله از قبل روی اینترفیس دیگری نصب شده است');
  await endpointRoute(session, relay, node.name, interfaces, peers, routes);
  await write(session, '/interface/wireguard/peers/' + id(old[0]?.['.id']), 'PATCH', { 'public-key': relay.publicKey, 'endpoint-address': relay.ip, 'endpoint-port': '51820' });
  await cleanup(session, node.name, old, relay.ip);
}

export async function deleteNode(session: RelaySession, node: { name: string; id: string }) {
  if (!(await list(session, '/interface/wireguard?.proplist=.id,name')).some((row) => row.name === node.name && row['.id'] === node.id)) throw new Error('اینترفیس تغییر کرده است. دوباره انتخاب کنید.');
  const targets: [string, (row: RouterRow) => boolean][] = [
    ['/ip/firewall/mangle', (row) => row['new-routing-mark'] === node.name],
    ['/ip/firewall/filter', (row) => row['src-address-list'] === node.name],
    ['/ip/firewall/nat', (row) => row['out-interface'] === node.name],
    ['/routing/rule', (row) => row.table === node.name || row['routing-mark'] === node.name],
    ['/ip/route', (row) => row['routing-table'] === node.name && !truth(row.dynamic)],
    ['/routing/table', (row) => row.name === node.name],
    ['/ip/firewall/address-list', (row) => row.list === node.name && !truth(row.dynamic)],
    ['/interface/wireguard/peers', (row) => row.interface === node.name],
    ['/ip/address', (row) => row.interface === node.name && !truth(row.dynamic)],
  ];
  const rows = await Promise.all(targets.map(([path]) => list(session, path)));
  const oldPeers = rows[7]?.filter((row) => row.interface === node.name) ?? [];
  for (const [index, [path, matches]] of targets.entries()) for (const row of rows[index]?.filter(matches) ?? []) await remove(session, path, row);
  await cleanup(session, node.name, oldPeers);
  await write(session, '/interface/wireguard/' + id(node.id), 'DELETE');
}

export async function bulk(session: RelaySession, operation: 'enable' | 'disable' | 'delete', selected: { name: string; id: string }[] | null, progress: (text: string) => void) {
  const interfaces = await list(session, '/interface/wireguard');
  const nodes = interfaces.filter((row) => row.name?.startsWith('mv-wg-') && (!selected || selected.some((item) => item.name === row.name && item.id === row['.id'])));
  if (selected && nodes.length !== selected.length) throw new Error('فهرست پیرهای انتخاب‌شده تغییر کرده است. دوباره انتخاب کنید.');
  const failed: string[] = [];
  let done = 0;
  const size = operation === 'enable' ? 1 : 4;
  for (let start = 0; start < nodes.length; start += size) {
    const batch = nodes.slice(start, start + size);
    const results = await Promise.allSettled(batch.map((row) => operation === 'delete' ? deleteNode(session, { name: row.name!, id: row['.id']! }) : setDisabled(session, row.name!, operation === 'disable', interfaces)));
    assertCurrent(session);
    results.forEach((result, index) => { if (result.status === 'fulfilled') done++; else failed.push(batch[index]?.name + ': ' + message(result.reason)); });
    progress(`پردازش‌شده: ${done + failed.length} از ${nodes.length}`);
  }
  return { done, failed };
}

export async function restart(session: RelaySession, name: string) {
  await setDisabled(session, name, true);
  try { await new Promise((resolve) => setTimeout(resolve, 900)); }
  finally { await setDisabled(session, name, false); }
  await dataPath(session, name);
  const peers = await list(session, '/interface/wireguard/peers');
  const ips = new Set(peers.filter((row) => row.interface === name).map((row) => ip(row['current-endpoint-address'] || row['endpoint-address'])));
  try { for (const row of await list(session, '/ip/firewall/connection')) if (ips.has(ip(row['dst-address']))) await remove(session, '/ip/firewall/connection', row); }
  catch { assertCurrent(session); }
}
