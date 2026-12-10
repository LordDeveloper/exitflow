import { useEffect, useRef, useState, type FormEvent, type InputHTMLAttributes } from 'react';
import { preferredPath } from '../sstp/SstpEditor';
import type { PathChoice } from '../sstp/types';
import type { TunnelAddress, TunnelController } from './tunnel-types';

function ExitAddressPicker({ addresses, value, disabled, onChange }: {
  addresses: TunnelAddress[]; value: string; disabled: boolean; onChange(value: string): void;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const button = useRef<HTMLButtonElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const selected = value === '' ? undefined : addresses[Number(value)];
  const matches = addresses.map((row, index) => ({ row, key: String(index) })).filter(({ row }) =>
    query.toLowerCase().trim().split(/\s+/).every(term => `${row.address} ${row.interfaces.join(' ')}`.toLowerCase().includes(term)));
  useEffect(() => { if (open) search.current?.focus(); }, [open]);
  function choose(key: string) {
    onChange(key);
    setOpen(false);
    button.current?.focus();
  }

  return <div className="peer-picker tunnel-address-picker tunnel-wide"
    onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false); }}
    onKeyDown={event => {
      if (open && event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
        button.current?.focus();
      }
    }}>
    <button ref={button} className="peer-picker-btn" type="button" disabled={disabled}
      aria-label="آدرس خروجی Peer" aria-expanded={open} aria-controls="tunnelAddressOptions"
      onClick={() => { setQuery(''); setOpen(!open); }}>
      <span className="peer-picker-name" dir={selected ? 'ltr' : undefined}>{selected?.address || 'انتخاب آدرس خروجی'}</span>
      {selected && <span className="peer-picker-meta" dir="ltr">{selected.interface}</span>}
    </button>
    <input type="hidden" name="address" value={value} />
    {open && <div className="peer-picker-menu">
      <input ref={search} type="search" className="peer-picker-search" aria-label="جست‌وجوی آدرس خروجی"
        placeholder="جست‌وجوی IP یا اینترفیس" value={query} onChange={event => setQuery(event.target.value)}
        onKeyDown={event => {
          if (event.key === 'Enter') {
            event.preventDefault();
            if (matches[0]) choose(matches[0].key);
          }
        }} />
      <div className="peer-picker-list" id="tunnelAddressOptions">
        {matches.map(({ row, key }) => <button type="button" className={`peer-option${key === value ? ' active' : ''}`}
          key={row.address} onClick={() => choose(key)} aria-pressed={key === value}>
          <span className="peer-option-name" dir="ltr">{row.address}</span><span className="peer-option-hs" dir="ltr">{row.interfaces.join(' · ')}</span>
        </button>)}
        {!matches.length && <p className="peer-picker-empty">موردی پیدا نشد.</p>}
      </div>
    </div>}
  </div>;
}

export function TunnelCreateDialog() {
  const [controller, setController] = useState<TunnelController | null>(null);
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const show = (event: WindowEventMap['exitflow:tunnel-open']) => { setController(event.detail); setOpen(true); };
    window.addEventListener('exitflow:tunnel-open', show);
    return () => window.removeEventListener('exitflow:tunnel-open', show);
  }, []);
  // Keep a pending request mounted so reopening preserves its retry fields.
  return controller && <TunnelForm key={controller.protocol + ':' + controller.targetName} controller={controller} open={open} close={(discard) => { setOpen(false); if (discard) setController(null); }} />;
}

function TunnelForm({ controller, open, close }: { controller: TunnelController; open: boolean; close: (discard: boolean) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const form = useRef<HTMLFormElement>(null);
  const active = useRef(true);
  const running = useRef(false);
  const inventoryRequest = useRef(0);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [ready, setReady] = useState(false);
  const [status, setStatus] = useState(controller.servers.length ? '' : 'ابتدا سرور ExitFlow را در بخش سرورها ثبت کنید.');
  const [hint, setHint] = useState('هر آدرس سرور برای هر پروتکل یک خروجی دارد.');
  const [server, setServer] = useState(controller.selected);
  const [address, setAddress] = useState('');
  const [addresses, setAddresses] = useState<TunnelAddress[]>([]);
  const [defaults, setDefaults] = useState<{ endpoint: string; port: number; keepalive: number }>();
  const [capacity, setCapacity] = useState({ total: 0, available: 0, used: 0 });
  const [paths, setPaths] = useState<{ uplinks: string[]; choices: PathChoice[] }>({ uplinks: [], choices: [] });
  const [uplink, setUplink] = useState('');
  const [gateway, setGateway] = useState('');
  const [advanced, setAdvanced] = useState(false);
  const [state, setState] = useState(controller.getState);
  const sstp = controller.protocol === 'sstp';
  const target = Boolean(controller.targetId || controller.targetName);
  const serverInterface = !sstp && !target;
  const managedPeer = controller.targetKind === 'agent-interface';
  const needsEndpoint = !managedPeer && !serverInterface && addresses[Number(address)]?.needsEndpoint && address !== '';

  useEffect(() => {
    if (open) { if (!dialog.current?.open) dialog.current?.showModal(); }
    else dialog.current?.close();
  }, [open]);
  useEffect(() => {
    active.current = true;
    let current = true;
    void controller.paths().then(async (data) => {
      if (!current || !controller.isCurrent()) return;
      setPaths(data);
      const path = preferredPath(data.choices);
      setUplink(path?.uplink || ''); setGateway(path?.gateway || '');
      setReady(true);
      if (controller.selected) await loadAddresses(controller.selected);
      else setLoading(false);
    }).catch((error: unknown) => { if (current) { setLoading(false); setStatus(error instanceof Error ? error.message : 'دریافت مسیرها ناموفق بود'); } });
    return () => { current = false; active.current = false; inventoryRequest.current++; };
  }, [controller]);

  async function loadAddresses(id: string) {
    const token = ++inventoryRequest.current;
    setLoading(true); setDefaults(undefined); setAddresses([]); setCapacity({ total: 0, available: 0, used: 0 }); setAddress(''); setStatus('');
    const endpoint = form.current?.elements.namedItem('endpoint') as HTMLInputElement | null;
    if (endpoint) endpoint.value = '';
    try {
      const inventory = await controller.addresses(id);
      if (!active.current || token !== inventoryRequest.current || !controller.isCurrent()) return;
      setDefaults(inventory.defaults); setAddresses(inventory.addresses); setCapacity({ total: inventory.total, available: inventory.available, used: inventory.used }); setHint(inventory.hint);
      if (inventory.addresses.length === 1) setAddress('0');
    } catch (error) {
      if (active.current && token === inventoryRequest.current) setStatus(error instanceof Error ? error.message : 'دریافت آدرس‌ها ناموفق بود');
    } finally { if (active.current && token === inventoryRequest.current) setLoading(false); }
  }
  function dismiss() {
    if (running.current) return;
    inventoryRequest.current++;
    controller.close();
    close(!controller.getState().locked);
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (running.current || loading || !ready) return;
    running.current = true; setBusy(true);
    const values = Object.fromEntries(new FormData(event.currentTarget)) as Record<string, string>;
    const password = form.current?.elements.namedItem('password') as HTMLInputElement | null;
    try {
      const success = await controller.create(values, (message) => { if (active.current && controller.isCurrent()) setStatus(message); });
      if (success && active.current) close(true);
    } catch (error) {
      if (active.current) setStatus(error instanceof Error ? error.message : 'ساخت اتصال ناموفق بود');
    } finally {
      delete values.password;
      if (password) password.value = '';
      running.current = false;
      if (active.current) { setBusy(false); setState(controller.getState()); }
    }
  }
  const locked = state.locked;
  const input = (name: string, label: string, props: InputHTMLAttributes<HTMLInputElement> = {}) => <label>{label}<input name={name} dir="ltr" disabled={busy || locked} {...props} /></label>;
  return <dialog ref={dialog} id="tunnelCreateDialog" className="interface-tool-dialog" aria-labelledby="tunnelCreateTitle" aria-describedby="tunnelCreateHint" onCancel={(event) => { event.preventDefault(); dismiss(); }}>
    <form ref={form} id="tunnelCreateForm" onSubmit={(event) => void submit(event)} onInvalid={() => setAdvanced(true)}>
      <header><h2 id="tunnelCreateTitle">{target ? 'افزودن peer به ' + (controller.targetName || controller.targetId) : 'ایجاد اینترفیس جدید ' + (sstp ? 'SSTP' : 'WireGuard')}</h2><p id="tunnelCreateHint" className="tunnel-help">{target ? 'سرور و آی‌پی خروجی این peer را انتخاب کنید. کلید و تنظیمات اینترفیس فعلی حفظ می‌شوند.' : serverInterface ? 'اینترفیس روی سرور ساخته می‌شود. آی‌پی خروجی هنگام افزودن هر peer انتخاب خواهد شد.' : 'سرور ExitFlow را انتخاب کنید. اینترفیس روی سرور ساخته می‌شود و روتر به آن متصل می‌شود.'}</p></header>
      <div className="interface-edit-body"><div className="tunnel-fields">
         <label className="tunnel-wide">سرور ExitFlow <select name="server" required disabled={busy || locked || Boolean(target)} value={server} onChange={(event) => { const id = event.currentTarget.value; setServer(id); void loadAddresses(id); }}><option value="">انتخاب سرور ثبت‌شده</option>{controller.servers.map((row) => <option key={row.id} value={row.id}>{row.label + ' · ' + row.host}</option>)}</select><small>سرورها را از بخش «سرورهای ExitFlow» و با لینک اتصال ثبت کنید.</small></label>
        {!serverInterface && <fieldset className="tunnel-addresses tunnel-wide" disabled={busy || locked || loading}>
          <legend>آدرس خروجی {target ? 'Peer' : 'سرور'}</legend>
          <ExitAddressPicker key={server} addresses={addresses} value={address} disabled={!addresses.length}
            onChange={next => {
              setAddress(next);
              const endpoint = form.current?.elements.namedItem('endpoint') as HTMLInputElement | null;
              if (endpoint) endpoint.value = '';
            }} />
          {!addresses.length && <p role="status">{loading ? 'در حال دریافت آدرس‌های سرور…' : 'آدرس خروجی آزاد وجود ندارد.'}</p>}
          <small>{hint}</small>
        </fieldset>}
        {!serverInterface && <div className="tunnel-capacity tunnel-wide" aria-live="polite"><div><strong>{capacity.available}</strong><span>IP آزاد</span></div><div><strong>{capacity.used}</strong><span>IP متصل</span></div><div><strong>{capacity.total}</strong><span>کل IPهای سرور</span></div><p>هر peer از IP خروجی انتخاب‌شدهٔ خود استفاده می‌کند. هر IP در این اینترفیس به یک peer اختصاص می‌یابد.</p></div>}
        {!serverInterface && !managedPeer && <label className="tunnel-wide" hidden={!needsEndpoint}>IPv4 عمومی سرور <input name="endpoint" dir="ltr" placeholder="203.0.113.10" required={Boolean(needsEndpoint)} disabled={busy || locked} /><small>برای سرور پشت NAT، آدرس عمومی متناظر با خروجی انتخاب‌شده را وارد کنید.</small></label>}
         {!target && input('node_label', 'نام نمایشی node', { maxLength: 60, placeholder: 'مثلاً Amsterdam primary', autoComplete: 'off' })}
         {!target && !serverInterface && input('name', 'نام اینترفیس روی روتر (اختیاری)', { pattern: '[A-Za-z0-9._\\-]{1,30}', maxLength: 30, placeholder: 'خودکار', autoComplete: 'off' })}
        {controller.targetKind === 'agent-interface' && input('peer_label', 'نام نمایشی Peer', { dir: 'auto', maxLength: 60, placeholder: 'پیش‌فرض: آدرس خروجی' })}
        {managedPeer && <label>مقصدهای مجاز CHR
          <select name="allowed_mode" defaultValue="node" disabled={busy || locked}>
            <option value="node">فقط آدرس تونلی نود (/32)</option><option value="internet">کل اینترنت IPv4</option>
          </select>
          <small>برای خروجی اینترنت DHCP یا Mullvad، حالت «کل اینترنت IPv4» را انتخاب کنید.</small>
        </label>}
        {target && controller.targetKind !== 'agent-interface'  && input('allowed_address', 'مقصدهای این peer (Allowed IPs)', { defaultValue: '0.0.0.0/0', required: true })}
      </div>
      {sstp && <div className="tunnel-router-path"><div className="tunnel-fields">
        <label>مسیر اینترنت مستقیم <select name="uplink" required disabled={busy} value={uplink} onChange={(event) => { const value = event.currentTarget.value; setUplink(value); setGateway(preferredPath(paths.choices, value)?.gateway || ''); }}><option value="">انتخاب مسیر اینترنت</option>{paths.uplinks.map((name) => <option key={name}>{name}</option>)}</select></label>
        <label>دروازهٔ اینترنت <input name="gateway" dir="ltr" placeholder="192.168.1.1" required disabled={busy} value={gateway} onChange={(event) => setGateway(event.currentTarget.value)} /></label>
      </div><small>مسیر اتصال روتر به سرور؛ از مسیر فعال اینترنت تشخیص داده می‌شود و قابل تغییر است.</small></div>}
      <details open={advanced} onToggle={(event) => setAdvanced(event.currentTarget.open)}><summary>تنظیمات اختیاری اتصال</summary><div className="tunnel-fields">
        {(serverInterface || managedPeer) && <>
          <label>Endpoint اتصال CHR<input name="endpoint" dir="ltr" maxLength={253}
            placeholder={defaults?.endpoint ?? 'تشخیص خودکار'} disabled={busy || locked} />
            <small>{managedPeer ? 'خالی: از نود به ارث می‌رسد.' : 'آدرس یا نام میزبان سرور تونل را هم می‌توانید وارد کنید.'}</small>
          </label>
          {input('endpoint_port', 'پورت Endpoint اتصال CHR', { type: 'number', min: 1, max: 65535, placeholder: defaults ? String(defaults.port) : 'پورت شنود نود' })}
          {input('keepalive', 'Persistent Keepalive (ثانیه)', { type: 'number', min: 0, max: 65535, placeholder: String(defaults?.keepalive ?? 25) })}
        </>}
        {!managedPeer && input('port', 'پورت شنود سرور', { type: 'number', min: 1, max: 65535, placeholder: 'انتخاب خودکار پورت آزاد' })}
        {!target && input('mtu', 'MTU', { type: 'number', min: 1280, max: 1500, placeholder: 'مقدار مناسب پروتکل' })}
        {!target && <label>DNS <input name="dns" dir="ltr" placeholder="1.1.1.1" disabled={busy || locked} /><small>{sstp ? 'یک IPv4 عمومی DNS.' : 'یک یا دو IPv4 برای DNS این خروجی، جداشده با ویرگول.'}</small></label>}
        {!serverInterface && <label>Address روتر در تونل <input name="client_address" dir="ltr" placeholder="10.245.0.2/30" disabled={busy || locked} /><small>خالی: انتخاب خودکار شبکهٔ خصوصی بدون تداخل؛ مقدار دستی یک آدرس میزبان با /30 یا /32 است.</small></label>}
        {sstp && input('username', 'نام کاربری (اختیاری)', { maxLength: 128, autoComplete: 'off', placeholder: 'ساخت خودکار' })}
        {sstp && input('password', 'رمز عبور (اختیاری)', { type: 'password', maxLength: 256, autoComplete: 'new-password', placeholder: 'ساخت خودکار' })}
      </div></details></div>
      <footer className="interface-edit-footer"><p id="tunnelCreateStatus" role="status" aria-live="polite">{status}</p><div className="interface-edit-actions">
        <button type="submit" className="success" disabled={busy || loading || !ready || !server || (!locked && !serverInterface && !address)}>{state.nodeId ? 'تلاش مجدد اتصال روتر' : locked ? serverInterface ? 'تلاش مجدد ساخت اینترفیس' : 'تلاش مجدد ساخت و اتصال' : target ? 'افزودن peer' : serverInterface ? 'ساخت اینترفیس روی سرور' : 'ساخت روی سرور و اتصال روتر'}</button>
        <button type="button" disabled={busy} onClick={dismiss}>بستن</button>
        {locked && <button type="button" disabled={busy} onClick={() => { controller.abandon(); close(true); }}>صرف‌نظر از اتصال روتر</button>}
      </div></footer>
    </form>
  </dialog>;
}
