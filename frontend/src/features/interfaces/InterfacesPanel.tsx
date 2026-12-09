import { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { InterfaceDialogs } from './InterfaceDialogs';
import { InterfaceTools } from './InterfaceTools';
import { InterfaceIcon } from './InterfaceIcon';
import type { InterfaceDraft, InterfacesBridge, PeerDraft, ToolDraft } from './types';

const queryKey = ['wireguard-interfaces'];
const fileName = (file: File) => file.name.replace(/\.[^.]+$/, '').replace(/[^A-Za-z0-9_.-]/g, '-').slice(0, 63);
const actions = [
  ['route', 'مسیر پیش‌فرض مولواد', 'Route'], ['power', 'فعال / غیرفعال', 'Power'], ['restart', 'راه‌اندازی مجدد', 'Restart'],
  ['ping', 'پینگ 1.1.1.1 از اینترفیس', 'Ping'], ['continuous', 'پینگ پیوسته', 'Live'], ['publicIp', 'بررسی IP خروجی', 'IP'],
  ['traffic', 'تست ترافیک', 'Traffic'], ['mtu', 'تنظیم MTU', 'MTU'], ['game', 'بهینه‌سازی برای بازی', 'Game'],
  ['edit', 'ویرایش', 'Edit'], ['remove', 'حذف', 'Delete'],
] as const;

export function InterfacesPanel() {
  const client = useQueryClient();
  const query = useQuery({ queryKey, queryFn: () => window.exitflowInterfaces.snapshot(), retry: false });
  const [group, setGroup] = useState<'new' | 'legacy'>('new');
  const [draft, setDraft] = useState<InterfaceDraft | null>(null);
  const [peers, setPeers] = useState<PeerDraft | null>(null);
  const [tool, setTool] = useState<ToolDraft | null>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [name, setName] = useState('');
  const [keepalive, setKeepalive] = useState('1');
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [drag, setDrag] = useState(false);
  const lock = useRef(false);
  const alive = useRef(true);
  const newTab = useRef<HTMLButtonElement>(null);
  const oldTab = useRef<HTMLButtonElement>(null);
  const copy = useRef<HTMLTextAreaElement>(null);
  const snapshot = query.data;
  useEffect(() => {
    alive.current = true;
    const update = (event: WindowEventMap['exitflow:interfaces']) => client.setQueryData(queryKey, event.detail);
    const tab = (event: WindowEventMap['exitflow:interfaces-group']) => { setGroup(event.detail.group); if (event.detail.focus) (event.detail.group === 'new' ? newTab : oldTab).current?.focus(); };
    window.addEventListener('exitflow:interfaces', update);
    window.addEventListener('exitflow:interfaces-group', tab);
    return () => { alive.current = false; window.removeEventListener('exitflow:interfaces', update); window.removeEventListener('exitflow:interfaces-group', tab); };
  }, [client]);
  useEffect(() => { setDraft(null); setPeers(null); setTool(null); setFiles([]); setName(''); setStatus(''); }, [snapshot?.session]);
  async function run(action: () => Promise<void>) {
    if (lock.current) return;
    lock.current = true; setBusy(true); setStatus('');
    try { await action(); } catch (error) { if (alive.current) setStatus(error instanceof Error ? error.message : String(error)); }
    finally { lock.current = false; if (alive.current) { setBusy(false); void query.refetch(); } }
  }
  function choose(next: File[]) { setFiles(next); setName(next.length === 1 && next[0] ? fileName(next[0]) : ''); }
  async function copyDns(ip: string) {
    try {
      if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(ip);
      else if (copy.current) { copy.current.value = ip; copy.current.hidden = false; copy.current.select(); const copied = document.execCommand('copy'); copy.current.hidden = true; if (!copied) throw new Error('Copy failed'); }
      if (alive.current) setStatus(`DNS کنسول کپی شد: ${ip}`);
    } catch { if (copy.current) copy.current.hidden = true; if (alive.current) setStatus(`آدرس DNS: ${ip}`); }
  }
  const locked = busy || Boolean(snapshot?.busy);
  const act = (action: Parameters<InterfacesBridge['action']>[0], name?: string, value?: string) => run(async () => {
    if (name && (action === 'continuous' || action === 'mtu' || action === 'game')) {
      const result = await window.exitflowInterfaces.tool(snapshot!.session, name, action); if (alive.current) setTool(result);
    } else await window.exitflowInterfaces.action(action, snapshot!.session, name, value);
  });
  const openEditor = (name?: string) => run(async () => { const value = await window.exitflowInterfaces.editor(snapshot!.session, name); if (alive.current) setDraft(value); });
  return <section className="card" aria-busy={locked}>
    <textarea ref={copy} hidden readOnly aria-hidden="true" tabIndex={-1} />
    <section className="relay-settings-panel" aria-label="تنظیمات خروجی"><div className="relay-board-head"><h2>WireGuard Interfaces</h2><div className="wireguard-tab-actions"><button type="button" className="success compact" disabled={locked || !snapshot?.connected} onClick={() => { void openEditor(); }}>ایجاد اینترفیس جدید</button><button type="button" className="success compact" disabled={locked || !snapshot?.connected} onClick={() => { void act('createTunnel'); }}>ساخت تونل از سرور</button><button type="button" className="info compact" disabled={locked || !snapshot?.connected || snapshot.pingAllBusy || !snapshot.cards.some((card) => !card.disabled)} onClick={() => { void act('pingAll'); }}>پینگ همگانی</button></div></div></section>
    <p role="status">{status || snapshot?.status || query.error?.message}</p>
    <div className="wireguard-subtabs" role="tablist" aria-label="گروه اینترفیس‌های وایرگارد">{(['new', 'legacy'] as const).map((value) => <button ref={value === 'new' ? newTab : oldTab} key={value} id={`wireguard-${value}-tab`} role="tab" aria-selected={group === value} aria-controls={`wireguard-${value}-panel`} tabIndex={group === value ? 0 : -1} onClick={() => setGroup(value)} onKeyDown={(event) => { if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return; event.preventDefault(); const next = event.key === 'Home' ? 'new' : event.key === 'End' ? 'legacy' : group === 'new' ? 'legacy' : 'new'; setGroup(next); (next === 'new' ? newTab : oldTab).current?.focus(); }}>{value === 'new' ? 'اینترفیس‌های جدید' : 'اینترفیس‌های قدیمی'}</button>)}</div>
    {(['new', 'legacy'] as const).map((value) => <section key={value} id={`wireguard-${value}-panel`} className="wireguard-group" role="tabpanel" aria-labelledby={`wireguard-${value}-tab`} tabIndex={0} hidden={group !== value}>
      <h3>{value === 'new' ? 'اینترفیس‌های جدید WireGuard' : 'اینترفیس‌های قدیمی WireGuard'}</h3>
      {value === 'legacy' && <>
        <p className="muted">هر اینترفیس دو آدرس DNS دارد. هر دو را در تنظیمات کنسول وارد کنید و مسیر کنسول را روی اینترنت عادی بگذارید. پرس‌وجوی DNS و ترافیک سرورهای بازی همان کنسول از این خروجی می‌رود؛ مثل GearUP بقیهٔ تونل کامل روشن نمی‌شود. نقطهٔ سبز وقتی چشمک می‌زند که کلاینتی در حال استفاده از این DNS است.</p>
        <form className={`exit-config${files.length > 1 ? ' is-batch' : ''}`} onSubmit={(event) => { event.preventDefault(); void run(async () => { const remaining = await window.exitflowInterfaces.import(snapshot!.session, files, name, keepalive, (text) => { if (alive.current) setStatus(text); }); if (alive.current) choose(remaining); }); }}>
          <label className={`exit-drop${files.length ? ' is-filled' : ''}${drag ? ' is-drag' : ''}`} onDragOver={(event) => { event.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={(event) => { event.preventDefault(); setDrag(false); if (!locked) choose(Array.from(event.dataTransfer.files)); }}><span className="exit-drop-title">فایل کانفیگ WireGuard</span><span className="exit-drop-hint">{files.length > 1 ? `${files.length} فایل · نام اینترفیس‌ها از نام فایل‌ها` : files[0]?.name || 'فایل‌های کانفیگ را اینجا رها کنید یا برای انتخاب کلیک کنید'}</span><input type="file" accept=".conf,.ini,text/plain" multiple disabled={locked} onChange={(event) => choose(Array.from(event.target.files || []))} /></label>
          <label className="exit-config-name">نام اینترفیس<input dir="ltr" required={files.length <= 1} maxLength={63} disabled={locked || files.length > 1} value={name} onChange={(event) => setName(event.target.value)} /></label>
          <button type="submit" disabled={locked || !snapshot?.connected || !files.length}>اعمال کانفیگ</button><label className="exit-keepalive">Persistent Keepalive (ثانیه)<input type="number" min="0" max="65535" step="1" dir="ltr" value={keepalive} disabled={locked} onChange={(event) => setKeepalive(event.target.value)} /></label>
        </form><button type="button" disabled={locked || !snapshot?.connected} onClick={() => { void act('dns'); }}>اعمال تنظیمات DNS کنسول</button>
      </>}
      <div className="client-cards">{snapshot?.cards.filter((card) => card.isNew === (value === 'new')).map((card) => <article key={card.id} className={`client-card${card.offline ? ' is-offline' : ''}`}>
        <header className="client-card-header"><div><strong dir="ltr">{card.name}</strong></div><span className="badge">{card.state}</span></header><div className="relay-meta" dir="ltr">MTU {card.mtu} · UDP {card.port}</div>
        <div className="relay-metrics"><div><strong title={card.pingTitle}>{card.ping}</strong><span>آخرین پینگ</span></div><div><strong dir="ltr">{card.publicIp}</strong><span>آخرین IP خروجی</span></div><div className="relay-metric-wide"><strong>{card.handshake}</strong><span>آخرین هندشیک</span></div><div className="relay-metric-wide"><strong dir="ltr">{card.endpoint}</strong><span>Endpoint</span></div></div>
        <div className="relay-traffic"><div className="relay-rx"><span>↓ دریافت</span><strong>{card.rxSpeed}</strong><small>{card.rx}</small></div><div className="relay-tx"><span>↑ ارسال</span><strong>{card.txSpeed}</strong><small>{card.tx}</small></div></div>{card.test && <div className="relay-meta">{card.test}</div>}
        <label className="uplink-modem">مودم خروجی<select aria-label={`مودم خروجی ${card.name}`} value={card.modem} disabled={locked || snapshot.pingAllBusy || !snapshot.connected} onChange={(event) => { void act('modem', card.name, event.target.value); }}><option value="">مودم پیش‌فرض</option><option value="smart">انتخاب هوشمند</option>{snapshot.modems.map((modem) => <option key={modem.value} value={modem.value}>{modem.label}</option>)}{card.modem && card.modem !== 'smart' && !snapshot.modems.some((modem) => modem.value === card.modem) && <option value={card.modem}>{card.modem.replace('%', ' · ')} (در دسترس نیست)</option>}</select><small>{card.modemNote}</small></label>
        <div className={`uplink-dns${card.dnsLive ? ' is-live' : ''}`}><div className="uplink-dns-head"><span>DNS کنسول</span><span className="uplink-dns-live" title="کلاینت در حال استفاده از این DNS" /></div><div className="uplink-dns-addresses">{(card.dns.ips?.length ? card.dns.ips : card.dns.ip ? [card.dns.ip] : []).map((ip, index) => <button key={ip} type="button" className="ghost compact" dir="ltr" aria-label={`کپی DNS ${index + 1} ${ip}`} onClick={() => { void copyDns(ip); }}>{ip}</button>)}{!card.dns.ips?.length && !card.dns.ip && <button type="button" disabled>{card.dns.state === 'pending' ? 'در حال ساخت…' : card.dns.state === 'error' ? 'ناموفق' : 'ساخته نشده'}</button>}</div><small>{card.dns.detail || (card.dns.ips?.length ? 'اینترنت عادی می‌ماند · سرورهای بازی از همین خروجی می‌روند' : 'فقط برای کلاینت با اینترنت عادی')}</small></div>
        <footer className="relay-actions">{card.isNew && <button type="button" className="relay-icon" data-icon="peers" title={`مدیریت peerهای ${card.name}`} aria-label={`مدیریت peerهای ${card.name}`} disabled={locked || !snapshot.connected} onClick={() => { void run(async () => { const result = await window.exitflowInterfaces.peers(snapshot.session, card.name); if (alive.current) setPeers(result); }); }}><InterfaceIcon name="peers" /></button>}{actions.map(([action, label]) => <button type="button" key={action} className="relay-icon" data-icon={action === 'remove' ? 'remove' : action} title={label} aria-label={`${label} ${card.name}`} aria-pressed={action === 'route' ? card.selected : action === 'power' ? !card.disabled : undefined} disabled={locked || !snapshot.connected || (card.disabled && !['power', 'mtu', 'edit', 'remove'].includes(action)) || (['ping', 'traffic'].includes(action) && (card.pingRunning || card.trafficRunning || snapshot.pingAllBusy))} onClick={() => { void (action === 'edit' ? openEditor(card.name) : act(action, card.name)); }}><InterfaceIcon name={action} /></button>)}</footer>
      </article>)}{!snapshot?.cards.some((card) => card.isNew === (value === 'new')) && <p className="empty">اینترفیس WireGuard وجود ندارد.</p>}</div>
    </section>)}
    {(draft || peers) && <InterfaceDialogs key={(draft || peers)!.token} draft={draft} peers={peers} close={() => { setDraft(null); setPeers(null); }} />}
    {tool && <InterfaceTools key={tool.token} draft={tool} close={() => setTool(null)} />}
  </section>;
}
