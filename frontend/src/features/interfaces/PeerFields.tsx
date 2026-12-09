import type { RouterRow } from './types';

export function PeerFields({ peer, prefix = '', managed = false }: { peer?: RouterRow; prefix?: string; managed?: boolean }) {
  const key = (name: string) => prefix + name;
  return <div className="interface-fields tunnel-fields">
    <label className="interface-wide tunnel-wide" dir="ltr">Public key<input name={key('public-key')} defaultValue={peer?.['public-key'] || ''} readOnly={managed} required dir="ltr" autoComplete="off" /></label>
    <label className="interface-wide tunnel-wide" dir="ltr">Preshared key<input name={key('preshared-key')} type="password" dir="ltr" autoComplete="new-password" /><small>برای حفظ کلید فعلی، خالی بگذارید.</small></label>
    <label className="interface-checkbox"><input name={key('clear-preshared-key')} type="checkbox" /> حذف کلید مشترک</label>
    <label dir="ltr">Endpoint address<input name={key('endpoint-address')} defaultValue={peer?.['endpoint-address'] || ''} dir="ltr" /></label>
    <label dir="ltr">Endpoint port<input name={key('endpoint-port')} defaultValue={peer?.['endpoint-port'] || '0'} type="number" min="0" max="65535" /></label>
    <label className="interface-wide tunnel-wide" dir="ltr">Allowed IPs<textarea name={key('allowed-address')} defaultValue={peer?.['allowed-address'] || ''} readOnly={Boolean(peer?.comment?.match(/^ExitFlow peer ef[0-9a-f]{8} SNAT /))} dir="ltr" rows={2} required /></label>
    <label dir="ltr">Persistent Keepalive (seconds)<input name={key('persistent-keepalive')} defaultValue={peer?.keepaliveSeconds || '0'} type="number" min="0" max="65535" required /></label>
    <label className="interface-checkbox"><input name={key('disabled')} type="checkbox" defaultChecked={['yes', 'true'].includes(peer?.disabled || '')} /> غیرفعال</label>
  </div>;
}

export function readValues(form: HTMLFormElement, prefix = ''): Record<string, string | boolean> {
  const data = new FormData(form);
  const values: Record<string, string | boolean> = {};
  for (const [key, value] of data) {
    if (key.startsWith(prefix) && typeof value === 'string') values[key.slice(prefix.length)] = value;
  }
  for (const name of ['disabled', 'interface-disabled', 'clear-preshared-key']) values[name] = data.has(prefix + name);
  return values;
}
