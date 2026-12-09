import type { RelaySession, RouterRow } from './types';

export const truth = (value: unknown) => value === true || value === 'true' || value === 'yes';
export const ip = (value: unknown) => String(value || '').split(/[/:]/)[0] || '';
export const message = (error: unknown) => error instanceof Error ? error.message : String(error);
export function id(value: unknown) {
  if (!/^\*[0-9a-f]+$/i.test(String(value))) throw new Error('Invalid RouterOS item ID.');
  return String(value);
}
export function assertCurrent(session: RelaySession) {
  if (!session.isCurrent()) throw new Error('اتصال روتر تغییر کرد. وضعیت را دوباره بررسی کنید.');
}
export async function list(session: RelaySession, path: string): Promise<RouterRow[]> {
  assertCurrent(session);
  try {
    const data = await session.request(path);
    return Array.isArray(data) ? data as RouterRow[] : typeof data === 'object' && data ? [data as RouterRow] : [];
  } catch (error) {
    assertCurrent(session);
    if (path.includes('?.proplist=') && /400|404|unknown/i.test(message(error))) return list(session, path.split('?')[0]!);
    throw error;
  }
}
export async function write(session: RelaySession, path: string, method: string, body?: Record<string, unknown>) {
  assertCurrent(session);
  return session.request(path, method, body);
}
export const remove = (session: RelaySession, path: string, row: RouterRow) => write(session, `${path}/${id(row['.id'])}`, 'DELETE');
export async function move(session: RelaySession, path: string, row: RouterRow) {
  let failure: unknown;
  for (const body of [{ numbers: id(row['.id']), destination: '0' }, { numbers: id(row['.id']), destination: 0 }, { '.id': id(row['.id']), destination: '0' }]) {
    try { await write(session, path + '/move', 'POST', body); return; }
    catch (error) { assertCurrent(session); if (/before itself/i.test(message(error))) return; failure = error; }
  }
  throw failure;
}
export function availablePort(rows: RouterRow[]) {
  const used = new Set(rows.map((row) => Number(row['listen-port'])));
  for (let port = 49152; port <= 65535; port++) if (!used.has(port)) return String(port);
  throw new Error('پورت محلی آزاد برای WireGuard پیدا نشد');
}
export async function setDisabled(session: RelaySession, name: string, disabled: boolean, rows?: RouterRow[]) {
  const interfaces = rows ?? await list(session, '/interface/wireguard?.proplist=.id,name,listen-port');
  const target = interfaces.find((row) => row.name === name);
  if (!target) throw new Error(`اینترفیس ${name} در روتر پیدا نشد`);
  const body: Record<string, string> = { disabled: disabled ? 'true' : 'false' };
  if (!disabled && name.startsWith('mv-wg-') && (!Number(target['listen-port']) || interfaces.some((row) => row.name !== name && row['listen-port'] === target['listen-port']))) body['listen-port'] = availablePort(interfaces);
  await write(session, '/interface/wireguard/' + id(target['.id']), 'PATCH', body);
  Object.assign(target, body);
}
