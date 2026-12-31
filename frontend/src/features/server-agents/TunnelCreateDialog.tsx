import { BulkPeerDialog } from './BulkPeerDialog';
import { NetworkOptimizationFields } from './NetworkOptimizationFields';
import { Icon } from '../../shared/Icon';
import { reportError } from '../../shared/feedback/report-error';
import { useEffect, useRef, useState, type FormEvent, type InputHTMLAttributes } from 'react';
import { DialogPicker } from './DialogPicker';
import { preferredPath } from '../sstp/SstpEditor';
import type { PathChoice } from '../sstp/types';
import type { TunnelAddress, TunnelController } from './tunnel-types';

export function TunnelCreateDialog() {
  const [controller, setController] = useState<TunnelController | null>(null);
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const show = (event: WindowEventMap['exitflow:tunnel-open']) => { setController(event.detail); setOpen(true); };
    window.addEventListener('exitflow:tunnel-open', show);
    return () => window.removeEventListener('exitflow:tunnel-open', show);
  }, []);
  if (controller?.bulk) return open && <BulkPeerDialog key={controller.targetId} controller={controller}
    close={() => { setOpen(false); setController(null); }} />;
  // Keep a pending request mounted so reopening preserves its retry fields.
  return controller && <TunnelForm key={controller.protocol + ':' + Boolean(controller.serverNode) + ':' + Boolean(controller.customAddress) + ':' + (controller.targetId || controller.targetName)} controller={controller} open={open} close={(discard) => { setOpen(false); if (discard) setController(null); }} />;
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
  const [allowedMode, setAllowedMode] = useState('internet');
  const [address, setAddress] = useState('');
  const [customAddress, setCustomAddress] = useState('');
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
  const serverInterface = controller.serverNode || (!sstp && !target);
  const managedPeer = controller.targetKind === 'agent-interface';
  const custom = Boolean(controller.customAddress && managedPeer && !sstp);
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
    }).catch((error: unknown) => { if (current) { setLoading(false); reportError('دریافت مسیرهای CHR', error); setStatus(''); } });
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
      if (active.current && token === inventoryRequest.current) reportError('دریافت آدرس‌های Peer', error);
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
      if (active.current) { setStatus(''); reportError('ساخت اتصال انجام نشد', error); }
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
      <header><h2 id="tunnelCreateTitle">{target ? 'افزودن peer به ' + (controller.targetName || controller.targetId) : 'ایجاد اینترفیس جدید ' + (sstp ? 'SSTP' : 'WireGuard')}</h2><p id="tunnelCreateHint" className="tunnel-help">{custom ? 'IP سفارشی Peer را وارد کنید. اگر روی سرور وجود نداشته باشد، روی اینترفیس اصلی اضافه و برای بوت‌های بعدی ذخیره می‌شود.' : target ? 'سرور و آی‌پی خروجی این peer را انتخاب کنید. کلید و تنظیمات اینترفیس فعلی حفظ می‌شوند.' : serverInterface ? 'اینترفیس روی سرور ساخته می‌شود. آی‌پی خروجی هنگام افزودن هر peer انتخاب خواهد شد.' : 'سرور ExitFlow را انتخاب کنید. اینترفیس روی سرور ساخته می‌شود و روتر به آن متصل می‌شود.'}</p></header>
      <div className="interface-edit-body"><div className="tunnel-fields">
         <label className="tunnel-wide">سرور ExitFlow <select name="server" required disabled={busy || locked || Boolean(target)} value={server} onChange={(event) => { const id = event.currentTarget.value; setServer(id); void loadAddresses(id); }}><option value="">انتخاب سرور ثبت‌شده</option>{controller.servers.map((row) => <option key={row.id} value={row.id}>{row.label + ' · ' + row.host}</option>)}</select><small>سرورها را از بخش «سرورهای ExitFlow» و با لینک اتصال ثبت کنید.</small></label>
        {!serverInterface && !custom && <fieldset className="tunnel-addresses tunnel-wide" disabled={busy || locked || loading}>
          <legend>آدرس خروجی {target ? 'Peer' : 'سرور'}</legend>
          <DialogPicker key={server} name="address" label="آدرس خروجی Peer" placeholder="انتخاب آدرس خروجی" searchable
            options={addresses.map((row, index) => ({ value: String(index), label: row.address, detail: row.interfaces.join(' · ') }))}
            value={address} disabled={!addresses.length}
            onChange={next => {
              setAddress(next);
              const endpoint = form.current?.elements.namedItem('endpoint') as HTMLInputElement | null;
              if (endpoint) endpoint.value = '';
            }} />
          {!addresses.length && <p role="status">{loading ? 'در حال دریافت آدرس‌های سرور…' : 'آدرس خروجی آزاد وجود ندارد.'}</p>}
          <small>{hint}</small>
        </fieldset>}
        {custom && <label className="tunnel-wide">IPv4 سفارشی Peer<input name="custom_address" dir="ltr"
          placeholder="203.0.113.10" autoComplete="off" required maxLength={15} value={customAddress}
          disabled={busy || locked || loading} onChange={event => setCustomAddress(event.currentTarget.value)} />
          <small>IPv4 بدون پیشوند شبکه؛ IP موجود دوباره اضافه نمی‌شود. آدرس جدید روی اینترفیس اصلی با /32 ذخیره می‌شود. این IP باید توسط ارائه‌دهنده به همین سرور تخصیص یافته باشد.</small>
        </label>}
        {!serverInterface && !custom && <div className="tunnel-capacity tunnel-wide" aria-live="polite"><div><strong>{capacity.available}</strong><span>IP آزاد</span></div><div><strong>{capacity.used}</strong><span>IP متصل</span></div><div><strong>{capacity.total}</strong><span>کل IPهای سرور</span></div><p>هر peer از IP خروجی انتخاب‌شدهٔ خود استفاده می‌کند. هر IP در این اینترفیس به یک peer اختصاص می‌یابد.</p></div>}
        {!serverInterface && !managedPeer && <label className="tunnel-wide" hidden={!needsEndpoint}>IPv4 عمومی سرور <input name="endpoint" dir="ltr" placeholder="203.0.113.10" required={Boolean(needsEndpoint)} disabled={busy || locked} /><small>برای سرور پشت NAT، آدرس عمومی متناظر با خروجی انتخاب‌شده را وارد کنید.</small></label>}
         {!target && input('node_label', 'نام نمایشی node', { maxLength: 60, placeholder: 'مثلاً Amsterdam primary', autoComplete: 'off' })}
         {!target && !serverInterface && input('name', 'نام اینترفیس روی روتر (اختیاری)', { pattern: '[A-Za-z0-9._\\-]{1,30}', maxLength: 30, placeholder: 'خودکار', autoComplete: 'off' })}
        {controller.targetKind === 'agent-interface' && input('peer_label', 'نام نمایشی Peer', { dir: 'auto', maxLength: 60, placeholder: 'پیش‌فرض: آدرس خروجی' })}
        {managedPeer && !sstp && <div>مقصدهای مجاز CHR
          <DialogPicker name="allowed_mode" label="مقصدهای مجاز CHR" value={allowedMode} disabled={busy || locked}
            onChange={setAllowedMode} options={[
              { value: 'node', label: 'فقط آدرس تونلی نود (/32)' },
              { value: 'internet', label: 'کل اینترنت IPv4' },
            ]} />
          <small>برای خروجی اینترنت DHCP یا Mullvad، حالت «کل اینترنت IPv4» را انتخاب کنید.</small>
        </div>}
        {target && controller.targetKind !== 'agent-interface'  && input('allowed_address', 'مقصدهای این peer (Allowed IPs)', { defaultValue: '0.0.0.0/0', required: true })}
        {serverInterface && !sstp && <NetworkOptimizationFields disabled={busy || locked || loading}
          settings={{ mss_enabled: true, mss_value: 1240, block_quic: false }} />}
      </div>
      {sstp && !serverInterface && !managedPeer && <div className="tunnel-router-path"><div className="tunnel-fields">
        <div>مسیر اینترنت مستقیم
          <DialogPicker label="اینترنت خروجی CHR" name="uplink" placeholder="انتخاب مسیر" disabled={busy} value={uplink}
            options={paths.uplinks.map(name => ({ value: name, label: name }))} searchable
            onChange={value => { setUplink(value); setGateway(preferredPath(paths.choices, value)?.gateway || ''); }} />
        </div>
        <label>دروازهٔ اینترنت <input name="gateway" dir="ltr" placeholder="192.168.1.1" required disabled={busy} value={gateway} onChange={(event) => setGateway(event.currentTarget.value)} /></label>
      </div><small>مسیر اتصال روتر به سرور؛ از مسیر فعال اینترنت تشخیص داده می‌شود و قابل تغییر است.</small></div>}
      <details open={advanced} onToggle={(event) => setAdvanced(event.currentTarget.open)}><summary>تنظیمات اختیاری اتصال<Icon name="chevron" size={15} className="summary-chevron" /></summary><div className="tunnel-fields">
        {(serverInterface || managedPeer) && <>
          <label>Endpoint اتصال CHR<input name="endpoint" dir="ltr" maxLength={253}
            placeholder={defaults?.endpoint ?? 'تشخیص خودکار'} disabled={busy || locked} />
            <small>{managedPeer ? 'خالی: از نود به ارث می‌رسد.' : sstp ? 'در SSTP از IPv4 منطبق با گواهی سرور استفاده کنید.' : 'آدرس یا نام میزبان سرور تونل.'}</small>
          </label>
          {input('endpoint_port', 'پورت Endpoint اتصال CHR', { type: 'number', min: 1, max: 65535, placeholder: defaults ? String(defaults.port) : 'پورت شنود نود' })}
          {input('keepalive', 'Persistent Keepalive (ثانیه)', { type: 'number', min: sstp ? 5 : 0, max: sstp ? 3600 : 65535, placeholder: String(defaults?.keepalive ?? (sstp ? 60 : 1)) })}
        </>}
        {(!managedPeer || sstp) && input('port', 'پورت شنود سرور', { type: 'number', min: 1, max: 65535, placeholder: 'انتخاب خودکار پورت آزاد' })}
        {!target && input('mtu', 'MTU', { type: 'number', min: 1280, max: 1500, placeholder: 'مقدار مناسب پروتکل' })}
        {!target && <label>DNS <input name="dns" dir="ltr" placeholder="1.1.1.1" disabled={busy || locked} /><small>{sstp ? 'یک IPv4 عمومی DNS.' : 'یک یا دو IPv4 برای DNS این خروجی، جداشده با ویرگول.'}</small></label>}
        {!serverInterface && <label>Address روتر در تونل <input name="client_address" dir="ltr" placeholder="10.245.0.2/30" disabled={busy || locked} /><small>خالی: انتخاب خودکار شبکهٔ خصوصی بدون تداخل؛ مقدار دستی یک آدرس میزبان با /30 یا /32 است.</small></label>}
        {sstp && !serverInterface && input('username', 'نام کاربری (اختیاری)', { maxLength: 128, autoComplete: 'off', placeholder: 'ساخت خودکار' })}
        {sstp && !serverInterface && input('password', 'رمز عبور (اختیاری)', { type: 'password', maxLength: 256, autoComplete: 'new-password', placeholder: 'ساخت خودکار' })}
      </div></details></div>
      <footer className="interface-edit-footer"><p id="tunnelCreateStatus" role="status" aria-live="polite">{status}</p><div className="interface-edit-actions">
        <button type="submit" className="success" disabled={busy || loading || !ready || !server || (sstp && !serverInterface && !managedPeer && !uplink) || (!locked && !serverInterface && !(custom ? customAddress.trim() : address))}>{state.nodeId ? 'تلاش مجدد اتصال روتر' : locked ? serverInterface ? 'تلاش مجدد ساخت اینترفیس' : 'تلاش مجدد ساخت و اتصال' : target ? 'افزودن peer' : serverInterface ? 'ساخت اینترفیس روی سرور' : 'ساخت روی سرور و اتصال روتر'}</button>
        <button type="button" disabled={busy} onClick={dismiss}>بستن</button>
        {locked && <button type="button" disabled={busy} onClick={() => { controller.abandon(); close(true); }}>صرف‌نظر از اتصال روتر</button>}
      </div></footer>
    </form>
  </dialog>;
}
