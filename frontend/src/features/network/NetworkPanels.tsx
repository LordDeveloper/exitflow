import { Icon } from '../../shared/Icon';
import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { DnsPicker, dnsPresets, resolveDns } from './DnsPicker';
import { ModemDiagnosticModal } from './ModemDiagnosticModal';
import type { LanInput, ModemCardData, ModemDiagnosticMode, NetworkAction, NetworkSnapshot } from './types';

const empty: NetworkSnapshot = { session: -1, connected: false, busy: false, status: '', modemStatus: '', addStatus: '', empty: 'بعد از اتصال به CHR، مودم‌ها اینجا دیده می‌شوند.', lan: { iface: '', address: '10.48.0.1/16', count: 200, egress: '', dns: [dnsPresets[0][1]], exists: false }, modems: [] };
function useNetwork() {
  const [snapshot, setSnapshot] = useState(() => window.exitflowNetwork?.getSnapshot() ?? empty);
  useEffect(() => {
    const update = (event: WindowEventMap['exitflow:network']) => setSnapshot(event.detail);
    window.addEventListener('exitflow:network', update);
    setSnapshot(window.exitflowNetwork?.getSnapshot() ?? empty);
    return () => window.removeEventListener('exitflow:network', update);
  }, []);
  return snapshot;
}

export function ChrDhcpPanel() {
  const snapshot = useNetwork();
  const [form, setForm] = useState<LanInput>(snapshot.lan);
  const [dnsQuery, setDnsQuery] = useState('Cloudflare');
  const [dnsError, setDnsError] = useState('');
  const editing = useRef(false);
  const lastSession = useRef(snapshot.session);
  const egressOptions = snapshot.modems.map(modem => modem.key).join('\n');
  useEffect(() => {
    const changed = lastSession.current !== snapshot.session;
    lastSession.current = snapshot.session;
    if (!editing.current || changed) {
      setForm(snapshot.lan);
      const dns = snapshot.lan.dns.join(',');
      setDnsQuery(dnsPresets.find(([, ip]) => ip === dns)?.[0] ?? dns);
      setDnsError('');
      if (changed) editing.current = false;
    } else {
      setForm(previous => ({ ...previous, iface: snapshot.lan.iface, egress: egressOptions.split('\n').includes(previous.egress) ? previous.egress : snapshot.lan.egress }));
    }
  }, [snapshot.session, snapshot.lan, egressOptions]);
  const disabled = snapshot.busy;
  const preview = window.exitflowNetwork?.preview(form.address, Number(form.count), form.egress);
  const action = (name: NetworkAction) => void window.exitflowNetwork?.action(name, snapshot.session);
  return <section className="card dhcp-board">
    <div className="dhcp-head"><div><h2>تنظیمات DHCP</h2><p>یک DHCP برای همهٔ مودم‌ها ساخته می‌شود، روی رنجی جدا مثل <bdi dir="ltr">10.48.0.1/16</bdi>. کلاینت به هر مودمی که وصل شود از همین سرور آدرس می‌گیرد. خود مودم‌ها فقط اینترنت را بیرون می‌دهند.</p></div><div className="dhcp-tools"><button type="button" disabled={disabled} onClick={() => action('refresh')}>بروزرسانی</button><button type="button" className="warning" disabled={disabled} onClick={() => action('reset')}>ریست DHCP</button></div></div>
    <p className="dhcp-reset-note">ریست فقط DHCP همین بخش را پاک می‌کند: سرور، پول و شبکهٔ exitflow. اینترفیس exit و بقیهٔ روتر دست نمی‌خورند.</p>
    <p role="status">{snapshot.status}</p>
    <form id="chrLanDhcpForm" className="dhcp-form" onFocus={() => { editing.current = true; }} onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) editing.current = false; }} onSubmit={event => {
      event.preventDefault(); if (disabled) return;
      const dns = resolveDns(dnsQuery, form.dns.join(','));
      if (!dns) { setDnsError('نام سرویس را از فهرست انتخاب کنید یا یک IPv4 معتبر وارد کنید.'); return; }
      setDnsError(''); editing.current = false;
      void window.exitflowNetwork?.action('save', snapshot.session, { ...form, address: form.address.trim(), count: Number(form.count), dns: dns.split(',') });
    }}>
      <label>پورت کلاینت‌ها<input readOnly dir="ltr" value={form.iface} /></label>
      <label>آدرس CHR و رنج<input required dir="ltr" placeholder="10.48.0.1/16" autoComplete="off" disabled={disabled} value={form.address} onChange={event => setForm({ ...form, address: event.target.value })} /></label>
      <label>تعداد IP<input type="number" min="1" step="1" required dir="ltr" disabled={disabled} value={form.count || ''} onChange={event => setForm({ ...form, count: Number(event.target.value) })} /></label>
      <label>اینترنت کلاینت‌ها از مودم<select disabled={disabled} value={form.egress} onChange={event => setForm({ ...form, egress: event.target.value })}>{snapshot.modems.length ? snapshot.modems.map(modem => <option key={modem.key} value={modem.key}>{modem.name}</option>) : <option value="">{snapshot.connected ? 'اول یک مودم اضافه کنید' : 'بعد از اتصال به CHR'}</option>}</select></label>
      <DnsPicker value={form.dns.join(',')} query={dnsQuery} onQuery={setDnsQuery} onCommit={dns => setForm(previous => ({ ...previous, dns: dns.split(',') }))} error={dnsError} setError={setDnsError} disabled={disabled} />
      <p className="dhcp-range">{preview?.range}</p><p className="dhcp-hint" role="status">{preview?.hint}</p>
      <div className="dhcp-actions"><button type="submit" disabled={disabled}>{snapshot.lan.exists ? 'به‌روزرسانی DHCP' : 'ذخیره DHCP'}</button></div>
    </form>
  </section>;
}

const modemStatusLabels = {
  online: 'در دسترس و آنلاین',
  'upload-only': 'اتمام ترافیک',
  unreachable: 'عدم دسترسی',
  idle: 'بدون ترافیک',
  sampling: 'در انتظار نمونه',
};

export function ModemsPanel() {
  const snapshot = useNetwork();
  const [open, setOpen] = useState(false);
  const [gateway, setGateway] = useState('');
  const [diagnostic, setDiagnostic] = useState<{ modem: ModemCardData; mode: ModemDiagnosticMode; opener: HTMLButtonElement } | null>(null);
  const [pending, setPending] = useState(false);
  const [attempted, setAttempted] = useState(false);
  const alive = useRef(true);
  const submitted = useRef(false);
  const session = useRef(snapshot.session);
  session.current = snapshot.session;
  const input = useRef<HTMLInputElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const dialog = useRef<HTMLDivElement>(null);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  useEffect(() => { setOpen(false); setGateway(''); setPending(false); setDiagnostic(null); }, [snapshot.session]);
  const disabled = snapshot.busy || pending;
  const close = () => { if (!disabled) { setOpen(false); opener.current?.focus(); } };
  useEffect(() => {
    if (!open) return;
    input.current?.focus();
    const keydown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !disabled) { setOpen(false); opener.current?.focus(); }
      if (event.key === 'Tab') {
        const controls = Array.from(dialog.current?.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled)') ?? []);
        if (!controls.length) return;
        const first = controls[0]; const last = controls[controls.length - 1];
        if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
      }
    };
    document.addEventListener('keydown', keydown);
    return () => document.removeEventListener('keydown', keydown);
  }, [open, disabled]);
  const action = (name: NetworkAction, value?: string) => void window.exitflowNetwork?.action(name, snapshot.session, value);
  return <><section className="card dhcp-board"><div className="dhcp-head"><h2>مودم‌ها</h2><div className="dhcp-tools"><button type="button" disabled={disabled} onClick={() => action('gateway-access')}>دسترسی به گیت‌وی همهٔ مودم‌ها</button><button type="button" ref={opener} disabled={disabled} onClick={() => { if (snapshot.connected) { setAttempted(false); setOpen(true); } else action('modem-refresh'); }}>افزودن مودم</button><button type="button" disabled={disabled} onClick={() => action('modem-refresh')}>بروزرسانی</button></div></div>
    <p id="modemTabStatus" role="status">{snapshot.modemStatus}</p><div id="chrDhcpServers" className="client-cards">{snapshot.modems.length ? snapshot.modems.map(modem => <article key={modem.key} className={'client-card' + (modem.down ? ' is-offline' : '')}>
      <header className="client-card-header"><div><button type="button" className="client-name" dir="auto" disabled={disabled} title="برای تغییر نام دو بار کلیک کنید" onDoubleClick={() => {
        const name = window.prompt('نام مودم. برای بازگشت به نام پیش‌فرض، خالی بگذارید.', modem.name);
        if (name !== null) void window.exitflowNetwork?.action('rename', snapshot.session, { key: modem.key, name });
      }}>{modem.name}</button></div><div className="card-header-badges">
        <span className="badge" data-traffic-status={modem.trafficStatus}
          title={modem.trafficStatus === 'upload-only' ? 'در نمونهٔ فعلی فقط آپلود ثبت شده است.' : undefined}>
          {modem.enabled ? modemStatusLabels[modem.trafficStatus] : 'غیرفعال'}</span>
        {modem.selected && <span className="badge">مودم پیش‌فرض</span>}
      </div></header>
      <div className="relay-meta" dir="ltr">{modem.subnet}</div><div className="relay-metrics">{[[modem.port, 'پورت مودم'], [modem.gateway, 'گیت‌وی'], [modem.address, 'آدرس CHR'], [modem.dhcpEgress ? 'فعال' : '—', 'خروجی DHCP']].map(([value, label]) => <div key={label}><strong dir="ltr">{value}</strong><span>{label}</span></div>)}</div>
      <div className="relay-traffic"><div className="relay-rx"><span><Icon name="down" size={13} className="inline-icon" /> دانلود</span><strong>{modem.download}</strong></div><div className="relay-tx"><span><Icon name="up" size={13} className="inline-icon" /> آپلود</span><strong>{modem.upload}</strong></div><small className="modem-rate-note" hidden={!modem.rateNote}>{modem.rateNote}</small></div>
      <div className="relay-metrics modem-attachments">
        <div><strong>{modem.clients.length}</strong><span>کلاینت‌های متصل</span></div>
        <div><strong>{modem.interfaces.length}</strong><span>اینترفیس‌های متصل</span></div>
      </div>
      <footer className="relay-actions"><button type="button" className="relay-icon" title={modem.enabled ? 'غیرفعال کردن مودم' : 'فعال کردن مودم'}
        aria-label={modem.enabled ? 'غیرفعال کردن مودم' : 'فعال کردن مودم'} aria-pressed={modem.enabled} disabled={disabled}
        onClick={() => action('toggle', modem.key)}><Icon name="power" /></button>{([
        ['ping', 'continuous', 'پینگ با تعداد'],
        ['trace', 'trace', 'MTR'],
        ['diagnose', 'alert', 'عیب‌یابی مودم'],
      ] as const).map(([mode, icon, label]) => <button key={mode} type="button" className="relay-icon" title={label} aria-label={label} disabled={disabled}
        onClick={event => setDiagnostic({ modem, mode, opener: event.currentTarget })}><Icon name={icon} /></button>)}{([
        ['ping', 'پینگ اینترنت این مودم (8.8.8.8)'],
        ['route', 'خروجی اینترنت از این مودم'],
        ['repair', 'تعمیر مودم'],
        ['remove', 'حذف مودم'],
      ] as const).map(([name, label]) => <button key={name} type="button" className="relay-icon" data-icon={name} title={label} aria-label={label} aria-pressed={name === 'route' ? modem.selected : undefined} disabled={disabled} onClick={() => action(name, modem.key)}><Icon name={name} /></button>)}</footer>
    </article>) : <p className="dhcp-empty">{snapshot.empty}</p>}</div></section>
    {diagnostic && <ModemDiagnosticModal modem={diagnostic.modem} mode={diagnostic.mode} generation={snapshot.session} close={() => {
      diagnostic.opener.focus();
      setDiagnostic(null);
    }} />}
    {open && createPortal(<div className="modal-backdrop" id="modemAddModal" role="dialog" aria-modal="true" aria-labelledby="modemAddTitle" onClick={event => { if (event.target === event.currentTarget) close(); }}><div className="modal-card" ref={dialog}><div className="modal-head"><h3 id="modemAddTitle">افزودن مودم</h3><button type="button" className="ghost compact" disabled={disabled} onClick={close}>بستن <Icon name="close" size={14} className="inline-icon" /></button></div>
      <form onSubmit={event => { event.preventDefault(); if (disabled || submitted.current || !window.exitflowNetwork) return; submitted.current = true; setPending(true); setAttempted(true); const captured = snapshot.session; void window.exitflowNetwork.action('add', captured, gateway.trim()).then(ok => { if (alive.current && captured === session.current && ok) { setOpen(false); setGateway(''); opener.current?.focus(); } }).finally(() => { submitted.current = false; if (alive.current) setPending(false); }); }}><div className="modal-body"><p className="muted">آدرس دسترسی مودم را وارد کنید. چون DHCP مودم خاموش است، یک آدرس موقت در همان شبکه ساخته می‌شود (برای ۱۹۲.۱۶۸.۲.۱ می‌شود ۱۹۲.۱۶۸.۲.۲۵۴). هر اینترفیسی که پینگ بدهد، همان پورت مودم ثبت می‌شود.</p><label className="field">آدرس دسترسی مودم<input ref={input} dir="ltr" placeholder="192.168.70.1" autoComplete="off" required disabled={disabled} value={gateway} onChange={event => setGateway(event.target.value)} /></label><p id="chrModemAddStatus" role="status">{attempted ? snapshot.addStatus : ''}</p></div><div className="relay-change-actions"><button type="submit" disabled={disabled}>افزودن مودم</button><button type="button" className="ghost" disabled={disabled} onClick={close}>انصراف</button></div></form>
    </div></div>, document.body)}
  </>;
}
