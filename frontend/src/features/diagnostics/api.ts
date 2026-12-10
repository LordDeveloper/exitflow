import type { DiagnosticSession, RouterRow } from './types';

export function rows(value: unknown): RouterRow[] {
  const list = Array.isArray(value) ? value : value && typeof value === 'object' ? [value] : [];
  return list.filter((item): item is RouterRow => item !== null && typeof item === 'object');
}
export const enabled = (row: RouterRow) => !truth(row.disabled);
export const truth = (value: unknown) => value === true || value === 'true' || value === 'yes';
export const message = (error: unknown) => error instanceof Error ? error.message : String(error);
export function prefix(value: unknown): string {
  const text = String(value ?? '').trim();
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2}|\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (!match) return text;
  if (!match[2]!.includes('.')) return `${match[1]}/${Number(match[2])}`;
  const parts = match[2]!.split('.').map(Number);
  if (parts.some((part) => part < 0 || part > 255)) return text;
  const bits = parts.map((part) => part.toString(2).padStart(8, '0')).join('');
  return /^1*0*$/.test(bits) ? `${match[1]}/${bits.includes('0') ? bits.indexOf('0') : 32}` : text;
}
export function target(value: string): string {
  const text = value.trim() || '1.1.1.1';
  if (text.length > 253 || !/^[a-zA-Z0-9.-]+$/.test(text) || text.split('.').some((part) => !part || part.length > 63 || !/^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(part))
      || (/^[\d.]+$/.test(text) && (text.split('.').length !== 4 || text.split('.').some((part) => Number(part) > 255)))) {
    throw new Error('Enter a valid IPv4 address or hostname.');
  }
  return text;
}
export function integer(value: string, min: number, max: number): number {
  const number = Number(value);
  if (!Number.isInteger(number) || number < min || number > max) throw new Error(`Enter an integer from ${min} to ${max}.`);
  return number;
}
export function milliseconds(value: unknown): number | null {
  if (value == null || value === '') return null;
  const text = String(value).trim().toLowerCase();
  if (/^\d+(?:\.\d+)?$/.test(text)) return Number(text);
  if (/^(?:\d+:)?\d+:\d+(?:\.\d+)?$/.test(text)) return text.split(':').reduce((sum, part) => sum * 60 + Number(part), 0) * 1000;
  const units: Record<string, number> = { h: 3600000, m: 60000, s: 1000, ms: 1, us: .001, 'µs': .001, 'μs': .001, ns: .000001 };
  if (!/^(?:\d+(?:\.\d+)?\s*(?:ms|us|µs|μs|ns|h|m|s)\s*)+$/.test(text)) return null;
  const parts = [...text.matchAll(/(\d+(?:\.\d+)?)\s*(ms|us|µs|μs|ns|h|m|s)/g)];
  return parts.length ? parts.reduce((sum, part) => sum + Number(part[1]) * (units[part[2] ?? ''] ?? 0), 0) : null;
}
export const time = (value: unknown) => {
  const number = milliseconds(value);
  return number === null ? String(value || '*') : `${Number(number.toFixed(3))} ms`;
};
export function pingSummary(list: RouterRow[]) {
  const summary = list.slice().reverse().find((row) => row.sent != null && row.received != null);
  const samples = list.filter((row) => !/timeout|unreachable/i.test(String(row.status || ''))).map((row) => milliseconds(row.time ?? row.rtt)).filter((value): value is number => value !== null);
  const received = Number(summary?.received ?? samples.length) || 0;
  const sent = Number(summary?.sent ?? list.filter((row) => row.seq != null).length) || received;
  const avg = milliseconds(summary?.['avg-rtt'] ?? summary?.['average-rtt']) ?? (samples.length ? samples.reduce((a, b) => a + b, 0) / samples.length : milliseconds(summary?.['min-rtt']));
  return { received, sent, avg: avg === null ? '-' : time(avg) };
}
export function assertCurrent(session: DiagnosticSession, signal: AbortSignal) {
  if (signal.aborted || !session.isCurrent()) throw new Error('Router session changed or request cancelled.');
}
export async function request(session: DiagnosticSession, signal: AbortSignal, path: string, body?: Record<string, string>, timeout?: number) {
  assertCurrent(session, signal);
  const result = await session.request(path, body, timeout);
  assertCurrent(session, signal);
  return rows(result);
}
export async function list(session: DiagnosticSession, signal: AbortSignal, path: string) {
  try { return await request(session, signal, path); }
  catch (error) {
    assertCurrent(session, signal);
    if (!/400|404|unknown/i.test(message(error)) || !path.includes('?')) throw error;
    return request(session, signal, path.split('?')[0]!);
  }
}
export async function clientPing(session: DiagnosticSession, signal: AbortSignal, ip: string, mode: string, destination: string, count: number) {
  const payload: Record<string, string> = { address: mode === 'to-client' ? ip : destination, count: String(count), interval: mode === 'to-client' ? '1s' : '300ms' };
  let description = `پینگ مستقیم از روتر به ${ip}`;
  if (mode === 'to-client') {
    try {
      const addresses = await list(session, signal, '/ip/address?.proplist=address,interface,disabled');
      const iface = session.localInterface(addresses, ip);
      if (iface) payload.interface = iface;
    } catch { assertCurrent(session, signal); }
  } else {
    const route = session.clientRoute(ip);
    if (route.sstp) throw new Error('برای سنجش مسیر SSTP از پینگ مقصد در Node Management > SSTP استفاده کنید.');
    payload['src-address'] = ip;
    if (route.peer) payload.interface = route.peer;
    description = `پینگ از طرف ${ip} به ${destination} (${route.peer || 'اینترنت عادی'})`;
  }
  let result: RouterRow[];
  try { result = await request(session, signal, '/ping', payload, 25000); }
  catch (error) {
    assertCurrent(session, signal);
    if (!/400|unknown/i.test(message(error))) throw error;
    const retry: Record<string, string> = { address: payload.address!, count: payload.count! };
    if (payload['src-address']) retry['src-address'] = payload['src-address'];
    result = await request(session, signal, '/ping', retry, 25000);
  }
  return { rows: result, description, destination: payload.address!, summary: pingSummary(result) };
}
