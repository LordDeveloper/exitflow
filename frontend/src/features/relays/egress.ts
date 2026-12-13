import { exitChoice, resolveExit, smartExit } from './state.js';
import { parseRosDuration } from '../../shared/router/formatting.js';
import { assertCurrent, availablePort, id, ip, list, message, move, remove, truth, write } from './api';
import type { RelaySession, RouterRow } from './types';

const policyList = 'ef-mv-exits';
const policyTag = 'Exitflow mullvad exit ';
const ruleTag = 'Exitflow mullvad exit: ';
const tableTag = 'Exitflow mullvad exit table: ';
const viaTag = 'Exitflow mullvad exit via ';

function parse(row: RouterRow) {
  if (!row.comment?.startsWith(policyTag)) return null;
  const text = row.comment.slice(policyTag.length).trim();
  const split = text.lastIndexOf(' ');
  return split > 0 ? { name: text.slice(0, split), uplink: text.slice(split + 1) } : null;
}

async function persist(session: RelaySession, name: string, uplink: string) {
  const policies = await list(session, '/ip/firewall/address-list?list=' + policyList);
  const row = policies.find((item) => parse(item)?.name === name);
  if (!uplink) { if (row) await remove(session, '/ip/firewall/address-list', row); return; }
  const body = { list: policyList, address: session.policyAddress(name), comment: policyTag + name + ' ' + uplink, disabled: 'yes' };
  await write(session, row ? '/ip/firewall/address-list/' + id(row['.id']) : '/ip/firewall/address-list', row ? 'PATCH' : 'PUT', body);
}

async function reconcile(session: RelaySession, uplinks: string[]) {
  const [interfaces = [], policies = []] = await Promise.all([list(session, '/interface/wireguard'), list(session, '/ip/firewall/address-list?list=' + policyList)]);
  const choices = new Map(policies.map(parse).filter((item) => item !== null).map((item) => [item.name, item.uplink]));
  const selected = (name: string) => resolveExit(choices.get(name), session.upstream, uplinks);
  const wanted = interfaces.filter((row) => row.name?.startsWith('mv-wg-') && uplinks.includes(selected(row.name)));
  for (const row of wanted) {
    if (!Number(row['listen-port']) || interfaces.some((other) => other !== row && other['listen-port'] === row['listen-port'])) {
      const port = availablePort(interfaces);
      await write(session, '/interface/wireguard/' + id(row['.id']), 'PATCH', { 'listen-port': port });
      row['listen-port'] = port;
    }
  }
  const [tables = [], routes = [], rules = [], nats = [], mangles = []] = await Promise.all(['/routing/table', '/ip/route', '/routing/rule', '/ip/firewall/nat', '/ip/firewall/mangle'].map((path) => list(session, path)));
  const prepared = new Set<string>();
  for (const node of wanted) {
    const uplink = selected(node.name!);
    const table = session.exitTable(uplink);
    if (!prepared.has(table)) {
      prepared.add(table);
      const existing = tables.find((row) => row.name === table);
      if (!existing) await write(session, '/routing/table', 'PUT', { name: table, fib: 'yes' });
      else if (!truth(existing.fib)) await write(session, '/routing/table/' + id(existing['.id']), 'PATCH', { fib: 'yes' });
      const route = routes.find((row) => row['routing-table'] === table && row['dst-address'] === '0.0.0.0/0' && !truth(row.dynamic));
      await write(session, route ? '/ip/route/' + id(route['.id']) : '/ip/route', route ? 'PATCH' : 'PUT', { 'dst-address': '0.0.0.0/0', gateway: uplink, 'routing-table': table, comment: viaTag + uplink, disabled: 'no' });
      const rule = rules.find((row) => !row['dst-address'] && row['routing-mark'] === table && (row.table || row['routing-table']) === table);
      await write(session, rule ? '/routing/rule/' + id(rule['.id']) : '/routing/rule', rule ? 'PATCH' : 'PUT', { action: 'lookup-only-in-table', table, 'routing-mark': table, comment: tableTag + table, disabled: 'no' });
      if (!nats.some((row) => row.chain === 'srcnat' && row.action === 'masquerade' && row['out-interface'] === uplink && !truth(row.disabled) && !['src-address', 'dst-address', 'src-address-list', 'dst-address-list'].some((key) => row[key]))) await write(session, '/ip/firewall/nat', 'PUT', { chain: 'srcnat', action: 'masquerade', 'out-interface': uplink, comment: 'Exitflow Mullvad uplink' });
    }
    const matches = mangles.filter((row) => row.comment === ruleTag + node.name);
    const keeper = matches[0];
    for (const extra of matches.slice(1)) await remove(session, '/ip/firewall/mangle', extra);
    await write(session, keeper ? '/ip/firewall/mangle/' + id(keeper['.id']) : '/ip/firewall/mangle', keeper ? 'PATCH' : 'PUT', { chain: 'output', action: 'mark-routing', protocol: 'udp', 'src-port': node['listen-port'], 'new-routing-mark': table, passthrough: 'no', comment: ruleTag + node.name, disabled: 'no' });
  }
  for (const row of mangles) if (row.comment?.startsWith(ruleTag) && !wanted.some(node => node.name === row.comment?.slice(ruleTag.length))) await remove(session, '/ip/firewall/mangle', row);
  const placed = await list(session, '/ip/firewall/mangle');
  const block = placed.findIndex((row) => row.chain === 'output' && row['dst-address-list'] === 'MVIPs');
  if (block >= 0) for (const row of placed.filter((item, index) => index > block && item.comment?.startsWith(ruleTag)).reverse()) await move(session, '/ip/firewall/mangle', row);
  for (let pass = 0; pass < 8; pass++) {
    const current = await list(session, '/routing/rule');
    const blockAt = current.findIndex((row) => (row.table || row['routing-table']) === 'mv2tr' && row['dst-address'] && !row['routing-mark'] && !truth(row.disabled));
    const late = current.filter((row, index) => blockAt >= 0 && index > blockAt && row.comment?.startsWith(tableTag)).pop();
    if (!late) break;
    await move(session, '/routing/rule', late);
  }
  const keep = new Set([...[...choices.values()].map(exitChoice), ...wanted.map(node => selected(node.name!))].map(session.exitTable));
  const drop = new Set<string>();
  for (const row of routes) if (!truth(row.dynamic) && row.comment?.startsWith(viaTag) && !keep.has(row['routing-table']!)) { await remove(session, '/ip/route', row); drop.add(row['routing-table']!); }
  for (const row of rules) {
    const table = row.table || row['routing-table'] || '';
    if (row.comment?.startsWith(tableTag) && !keep.has(table)) { await remove(session, '/routing/rule', row); drop.add(table); }
  }
  for (const row of tables) if (drop.has(row.name!) && !keep.has(row.name!)) await remove(session, '/routing/table', row);
}

export async function setEgress(session: RelaySession, name: string, key: string, previous: string, uplinks: string[]) {
  if (key === smartExit) {
    const [interfaces, peers] = await Promise.all([list(session, '/interface/wireguard'), list(session, '/interface/wireguard/peers')]);
    const available = uplinks.filter(uplink => interfaces.some(row => row.name === uplink && !truth(row.disabled) && (row.running == null || truth(row.running))));
    const ranked = peers.filter(row => available.includes(row.interface || '') && !truth(row.disabled))
      .map(row => ({ uplink: row.interface!, age: parseRosDuration(row['last-handshake']) }))
      .filter(row => row.age !== null && row.age >= 0 && row.age <= 180)
      .sort((a, b) => a.age! - b.age!);
    const chosen = ranked[0]?.uplink || (available.includes(session.upstream) ? session.upstream : available[0]);
    if (!chosen) throw new Error('اینترفیس فعالی برای انتخاب هوشمند پیدا نشد.');
    key = smartExit + chosen;
  }
  if (key && !uplinks.includes(exitChoice(key))) throw new Error('این خروجی الان در دسترس نیست.');
  let saved = false;
  try {
    await persist(session, name, key);
    saved = true;
    await reconcile(session, uplinks);
    try {
      const peers = await list(session, '/interface/wireguard/peers');
      const ips = new Set(peers.filter((row) => row.interface === name).flatMap((row) => [ip(row['endpoint-address']), ip(row['current-endpoint-address'])]));
      for (const row of await list(session, '/ip/firewall/connection')) if (ips.has(ip(row['dst-address']))) await remove(session, '/ip/firewall/connection', row);
    } catch { assertCurrent(session); }
  } catch (error) {
    assertCurrent(session);
    if (saved) {
      try { await persist(session, name, previous); await reconcile(session, uplinks); }
      catch (rollback) { throw new Error(message(error) + ' · بازگردانی خروجی قبلی کامل نشد: ' + message(rollback)); }
    }
    throw error;
  }
}
