import { DASHBOARD_PORTS } from './constants.js';

export function isTrue(value) {
  return value === true || value === 'true' || value === 'yes';
}

export function isIpv4(ip) {
  const parts = String(ip || '').split('.');
  if (parts.length !== 4) return false;
  return parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

export function isPrivateLan(ip) {
  if (!isIpv4(ip)) return false;
  const parts = ip.split('.').map(Number);
  if (parts[0] === 10) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  return parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31;
}

export function endpointParts(addr) {
  const match = String(addr || '').trim().match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/);
  if (!match) return { ip: ipOnly(addr), port: '' };
  return { ip: match[1], port: match[2] };
}

export function dashboardPorts(origin) {
  const ports = new Set(DASHBOARD_PORTS);
  try {
    const url = new URL(origin);
    ports.add(url.port || (url.protocol === 'https:' ? '443' : '80'));
  } catch { /* The address is validated on connect. */ }
  return ports;
}

export function cleanHost(value) {
  return String(value || '').replace(/^UI:\s*/, '').trim();
}

export function ipOnly(addr) {
  if (addr == null) return '';
  let value = String(addr).trim();
  const slash = value.indexOf('/');
  if (slash !== -1) value = value.slice(0, slash).trim();
  const match = value.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/);
  return match ? match[1] : value;
}

export function sameIp(listAddr, ip) {
  return ipOnly(listAddr) === ip;
}

export function maskToCidr(mask) {
  const parts = String(mask).split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  const bits = parts.map(n => n.toString(2).padStart(8, '0')).join('');
  if (!/^1*0*$/.test(bits)) return null;
  const zero = bits.indexOf('0');
  return zero === -1 ? 32 : zero;
}

export function normPrefix(prefix) {
  if (prefix == null) return '';
  const value = String(prefix).trim();
  const match = value.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2}|\d{1,3}(?:\.\d{1,3}){3})$/);
  if (!match) return value;
  if (match[2].includes('.')) {
    const cidr = maskToCidr(match[2]);
    return cidr == null ? value : `${match[1]}/${cidr}`;
  }
  return `${match[1]}/${Number(match[2])}`;
}

export function isPrefix(all, selected) {
  if (!selected.length) return true;
  return selected.every((item, index) => all[index] && all[index]['.id'] === item['.id']);
}

export function markOf(rule) {
  return rule['new-routing-mark'] || rule['routing-mark'] || '';
}

export function isInternalId(value) {
  return /^\*[0-9A-Fa-f]+$/.test(String(value || ''));
}

export function assertId(id) {
  const value = String(id || '');
  if (!isInternalId(value)) throw new Error('شناسه میکروتیک نامعتبر است');
  return value;
}

export function asList(data) {
  if (Array.isArray(data)) return data;
  if (data == null || data === true || data === '') return [];
  return [data];
}

export function asId(data) {
  if (!data) return null;
  if (Array.isArray(data)) return asId(data[0]);
  if (typeof data === 'string') return data;
  return data['.id'] || data.ret || null;
}

export function safeComment(host) {
  const clean = String(host || 'client').replace(/[\r\n\t]/g, ' ').slice(0, 180);
  return `UI: ${clean}`;
}

export async function mapPool(items, limit, fn) {
  const results = new Array(items.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      results[index] = await fn(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

export function stableKeys(previous, incoming) {
  const incomingSet = new Set(incoming);
  const kept = previous.filter(key => incomingSet.has(key));
  const keptSet = new Set(kept);
  return kept.concat(incoming.filter(key => !keptSet.has(key)));
}
