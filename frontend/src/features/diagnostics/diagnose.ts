import { assertCurrent, enabled, list, message, milliseconds, prefix, request, time, truth } from './api';
import type { DiagnosticPeer, DiagnosticSession, RouterRow } from './types';

export interface Check { level: 'ok' | 'warn' | 'bad'; title: string; detail: string }
export interface Hop { hop: number; addr: string; loss: number; sent: number; last: string; avg: string; best: string; worst: string }
export type TraceMode = 'tunnel-icmp' | 'endpoint-icmp' | 'endpoint-udp';
const mark = (row: RouterRow) => row['new-routing-mark'] || row['routing-mark'];
const main = (row: RouterRow) => (row.table || row['routing-table'] || '') === 'main';

export async function diagnose(session: DiagnosticSession, signal: AbortSignal, peer: DiagnosticPeer) {
  const [ifaces = [], peers = [], mangles = [], rules = [], routes = [], nats = [], filters = []] = await Promise.all([
    '/interface?.proplist=name,running,disabled',
    '/interface/wireguard/peers?.proplist=interface,endpoint-address,current-endpoint-address,last-handshake,rx,disabled',
    '/ip/firewall/mangle?.proplist=.id,chain,action,src-address-list,dst-address-list,new-routing-mark,routing-mark,passthrough,disabled',
    '/routing/rule?.proplist=.id,action,table,routing-table,routing-mark,dst-address,disabled',
    '/ip/route?.proplist=.id,dst-address,gateway,routing-table,active,disabled,comment',
    '/ip/firewall/nat?.proplist=.id,chain,action,out-interface,disabled',
    '/ip/firewall/filter?.proplist=.id,chain,action,src-address-list,comment,disabled',
  ].map((path) => list(session, signal, path)));
  const checks: Check[] = [];
  const iface = ifaces.find((row) => row.name === peer.name);
  checks.push({ level: iface && enabled(iface) && truth(iface.running) ? 'ok' : 'bad', title: 'وضعیت اینترفیس WireGuard', detail: !iface ? 'اینترفیس یافت نشد' : !enabled(iface) ? 'اینترفیس غیرفعال است' : truth(iface.running) ? 'فعال و Running' : 'اینترفیس Running نیست' });
  const handshake = session.handshake(peers.filter((row) => row.interface === peer.name && enabled(row)));
  checks.push({ level: handshake.ok ? 'ok' : 'bad', title: 'وضعیت Handshake و دریافت داده', detail: `${handshake.text}${handshake.endpoint ? ` · Endpoint: ${handshake.endpoint}` : ''}` });
  const upstream = ifaces.find((row) => row.name === peer.upstream);
  const upstreamUp = upstream && enabled(upstream) && truth(upstream.running);
  const endpoint = handshake.endpoint.split(':')[0] || '';
  const endpointRoute = endpoint && routes.some((row) => row.gateway === peer.upstream && [`${endpoint}/32`, '0.0.0.0/0'].includes(prefix(row['dst-address'])) && enabled(row) && truth(row.active));
  checks.push({ level: !peer.upstream ? 'ok' : upstreamUp ? endpointRoute ? 'ok' : 'warn' : 'bad', title: 'مسیر Endpoint مولواد', detail: !peer.upstream ? 'خروجی اختصاصی انتخاب نشده است؛ مسیرهای فعلی روتر استفاده می‌شوند.' : !upstreamUp ? `خروجی ذخیره‌شدهٔ ${peer.upstream} فعال نیست` : endpointRoute ? `مسیر ${peer.upstream} فعال است` : `مسیر فعال از ${peer.upstream} برای ${endpoint || 'Endpoint'} پیدا نشد` });
  const lanIndex = rules.findIndex((row) => prefix(row['dst-address']) === '192.168.0.0/16' && row.action === 'lookup' && main(row) && enabled(row));
  const conflict = lanIndex > 0 && rules.slice(0, lanIndex).some((row) => enabled(row) && !main(row));
  const peerRule = rules.some((row) => row['routing-mark'] === peer.name && (row.table || row['routing-table']) === peer.name && enabled(row));
  const rulesOk = lanIndex !== -1 && !conflict && peerRule;
  checks.push({ level: rulesOk ? 'ok' : 'warn', title: 'اولویت Routing Rules', detail: lanIndex === -1 ? 'قانون 192.168.0.0/16 یافت نشد' : conflict ? 'قانونی قبل از 192.168.0.0/16 وجود دارد!' : peerRule ? `اولویت صحیح · جدول ${peer.name} متصل است` : `قانون lookup برای ${peer.name} تعریف نشده` });
  const prerouting = mangles.filter((row) => row.chain === 'prerouting' && enabled(row));
  const firstClient = prerouting.findIndex((row) => String(row['src-address-list'] || '').startsWith('mv-wg-'));
  const lastTunnel = prerouting.reduce((last, row, index) => mark(row) === 'mv2tr' && !String(row['src-address-list'] || '').startsWith('mv-wg-') ? index : last, -1);
  const peerMangle = prerouting.some((row) => row['src-address-list'] === peer.name && mark(row) === peer.name);
  const orderOk = firstClient === -1 || lastTunnel === -1 || lastTunnel < firstClient;
  checks.push({ level: peerMangle && orderOk ? 'ok' : 'warn', title: 'ترتیب Mangle و Mark Routing', detail: !peerMangle ? `قانون Mangle برای ${peer.name} یافت نشد` : !orderOk ? 'قانون mv2tr پایین‌تر از قوانین کلاینت‌های mv-wg قرار دارد!' : 'ترتیب قوانین Mangle صحیح است' });
  const defRoute = routes.some((row) => row['routing-table'] === peer.name && prefix(row['dst-address']) === '0.0.0.0/0' && enabled(row) && truth(row.active));
  const nat = nats.some((row) => row.chain === 'srcnat' && row.action === 'masquerade' && row['out-interface'] === peer.name && enabled(row));
  const bypass = filters.some((row) => row.chain === 'forward' && row.action === 'accept' && row['src-address-list'] === peer.name && enabled(row));
  checks.push({ level: defRoute && nat && bypass ? 'ok' : 'warn', title: 'Route پیش‌فرض، NAT و Bypass FastTrack', detail: `Route: ${defRoute ? 'فعال' : 'ناقص'} · NAT: ${nat ? 'فعال' : 'ناقص'} · FastTrack Bypass: ${bypass ? 'فعال' : 'ناقص'}` });
  return { checks, fixable: !rulesOk || !peerMangle || !orderOk || !defRoute || !nat || !bypass };
}

function hop(number: number, address: string, sent: number, lost: number, times: number[]): Hop {
  return { hop: number, addr: address, sent, loss: sent ? Math.round(lost / sent * 100) : 100,
    last: times.length ? time(times[times.length - 1]) : '*', avg: times.length ? time(times.reduce((a, b) => a + b, 0) / times.length) : '*',
    best: times.length ? time(Math.min(...times)) : '*', worst: times.length ? time(Math.max(...times)) : '*' };
}
function traceRows(rows: RouterRow[]): Hop[] {
  const map = new Map<number, { address: string; sent: number; lost: number; times: number[]; explicit: Partial<Hop> }>();
  rows.filter((row) => row.address !== undefined || row.host !== undefined || row.last !== undefined || row.status !== undefined).forEach((row, index) => {
    const number = Number(row.hop ?? row['#'] ?? index + 1);
    if (!Number.isFinite(number) || number < 1) return;
    const entry = map.get(number) ?? { address: '*', sent: 0, lost: 0, times: [], explicit: {} };
    map.set(number, entry);
    entry.sent = Math.max(entry.sent, Number(row.sent ?? 1) || 1);
    const address = String(row.address || row.host || '').trim();
    if (address && address !== '0.0.0.0' && address !== '*') entry.address = address;
    if (row.status === 'timeout' || row.last === 'timeout' || entry.address === '*') entry.lost += 1;
    else {
      const number = milliseconds(row.last || row.avg || row.time);
      if (number !== null) entry.times.push(number);
    }
    if (row.loss != null) {
      const loss = Number(String(row.loss).replace('%', ''));
      if (Number.isFinite(loss)) entry.explicit.loss = loss;
    }
    for (const field of ['last', 'avg', 'best', 'worst'] as const) {
      if (row[field] && row[field] !== 'timeout' && row[field] !== '0' && row[field] !== '0ms') entry.explicit[field] = time(row[field]);
    }
  });
  const result = [...map.entries()].sort(([a], [b]) => a - b).map(([number, entry]) => ({ ...hop(number, entry.address, entry.sent, entry.lost, entry.times), ...entry.explicit }));
  while (result.length > 1 && result.at(-1)?.addr === '*' && result.at(-2)?.addr === '*') result.pop();
  return result;
}

export async function trace(session: DiagnosticSession, signal: AbortSignal, options: { peer: string; target: string; mode: TraceMode; count: number; port: number }, update: (hops: Hop[], status: string) => void) {
  const udp = options.mode === 'endpoint-udp';
  const maxHops = options.mode === 'tunnel-icmp' ? 10 : 15;
  const count = Math.min(5, options.count);
  const payload: Record<string, string> = { address: options.target, count: String(count), 'max-hops': String(maxHops), timeout: '600ms', protocol: udp ? 'udp' : 'icmp', 'use-dns': 'no' };
  if (udp) payload.port = String(options.port);
  if (options.mode === 'tunnel-icmp') payload.interface = options.peer;
  let result: RouterRow[] = [];
  try { result = await request(session, signal, '/tool/traceroute', payload, 18000); }
  catch (error) {
    assertCurrent(session, signal);
    if (/400|unknown/i.test(message(error))) {
      const minimal: Record<string, string> = { ...payload, count: '1' };
      delete minimal['use-dns'];
      try { result = await request(session, signal, '/tool/traceroute', minimal, 18000); }
      catch { assertCurrent(session, signal); }
    }
  }
  let hops = traceRows(result);
  if (!hops.length && !udp) {
    let timeouts = 0;
    for (let ttl = 1; ttl <= maxHops; ttl += 1) {
      update(hops, 'در حال اسکن گام‌به‌گام (TTL Ping)...');
      const ping: Record<string, string> = { address: options.target, count: String(count), ttl: String(ttl), interval: '250ms' };
      if (payload.interface) ping.interface = payload.interface;
      const samples = await request(session, signal, '/ping', ping, 8000);
      let address = '*';
      let lost = 0;
      const times: number[] = [];
      samples.forEach((row) => {
        if (row.seq == null && row.time == null && row.status == null && row.host == null) return;
        const host = String(row.host || row.address || '').trim();
        if (host && host !== '0.0.0.0') address = host;
        const ms = milliseconds(row.time);
        if (row.status === 'timeout' || (ms === null && !host)) lost += 1;
        else if (ms !== null) times.push(ms);
      });
      if (!times.length && !lost) lost = count;
      hops = [...hops, hop(ttl, address, count, lost, times)];
      update(hops, 'در حال اسکن مسیر...');
      if (address === options.target && times.length) break;
      timeouts = address === '*' && !times.length ? timeouts + 1 : 0;
      if (timeouts >= 3) break;
    }
  }
  const reached = hops.some((entry) => entry.addr === options.target && entry.loss < 100);
  update(hops, reached ? `تکمیل شد (${hops.length} Hop · مقصد در دسترس)` : hops.length ? `مسیر در Hop ${hops.at(-1)?.hop} (${hops.at(-1)?.addr}) متوقف شد` : udp ? 'UDP بدون پاسخ؛ پاسخ ندادن به تنهایی مسدود بودن پورت را ثابت نمی‌کند.' : 'بدون پاسخ');
  return reached;
}
