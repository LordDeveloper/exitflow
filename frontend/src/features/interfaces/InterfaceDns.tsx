import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { ToggleSwitch } from '../../shared/ToggleSwitch';
import { Icon } from '../../shared/Icon';
import type { DnsSetupAction, DnsSetupStage, InterfaceCard } from './types';

const title = 'نصب و پیکربندی DNS';

export function InterfaceDnsUsage({ card }: { card?: InterfaceCard }) {
  return card && !card.disabled && card.dns?.state !== 'off' && card.dnsActiveIps?.length
    ? <span className="badge badge-ok">DNS در حال استفاده</span> : null;
}

export function InterfaceDnsCard({ card }: { card: Pick<InterfaceCard, 'dns' | 'disabled' | 'dnsActiveIps'> }) {
  const [message, setMessage] = useState('');
  const copy = useRef<HTMLTextAreaElement>(null);
  const dns = card.dns || {};
  const addresses = dns.ips?.length ? dns.ips : dns.ip ? [dns.ip] : [];
  async function copyAddress(ip: string) {
    try {
      if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(ip);
      else {
        const input = copy.current!;
        input.value = ip;
        input.hidden = false;
        input.select();
        if (!document.execCommand('copy')) throw new Error('Copy failed');
      }
      setMessage('آدرس کپی شد.');
    } catch { setMessage('کپی انجام نشد. ' + ip); }
    finally { if (copy.current) copy.current.hidden = true; }
  }
  return <div className="uplink-dns">
    <div className="relay-metrics">
      {addresses.length > 0 && <div className="relay-metric-wide ui-dns-card" role="group" aria-label="DNS">
        {addresses.map(ip => {
          const active = !card.disabled && dns.state !== 'off' && card.dnsActiveIps?.includes(ip);
          return <button key={ip} type="button" className="ui-dns-address" data-active={active || undefined}
            aria-label={`کپی DNS ${ip}${active ? '، در حال استفاده' : ''}`}
            onClick={event => { event.stopPropagation(); void copyAddress(ip); }}>
            <strong dir="ltr">{ip}</strong>
          </button>;
        })}
      </div>}
      {!addresses.length && <div className="relay-metric-wide"><strong>DNS</strong><span>{dns.state === 'pending'
        ? 'در حال ساخت…' : dns.state === 'error' ? 'ناموفق' : 'پیکربندی نشده'}</span></div>}
    </div>
    {dns.detail && <small>{dns.detail}</small>}
    {message && <small role="status">{message}</small>}
    <textarea ref={copy} hidden readOnly aria-hidden="true" tabIndex={-1} />
  </div>;
}

export function InterfaceDnsButton({ session, name, disabled }: { session: number; name: string; disabled: boolean }) {
  const [open, setOpen] = useState(false);
  return <>
    <button type="button" className="relay-icon" data-icon="dns" title={title} aria-label={`${title} ${name}`}
      disabled={disabled} onClick={event => { event.stopPropagation(); setOpen(true); }}><Icon name="dns" /></button>
    {open && <DnsDialog session={session} name={name} close={() => setOpen(false)} />}
  </>;
}

function DnsDialog({ session, name, close }: { session: number; name: string; close(): void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const token = useRef<number | null>(null);
  const current = useRef(false);
  const onClose = useRef(close);
  onClose.current = close;
  const [settings, setSettings] = useState<{ enabled: boolean; created: boolean; addresses: string[] } | null>(null);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState('');
  const [stage, setStage] = useState<DnsSetupStage | null>(null);
  const draft = useRef<{ enabled: boolean; addresses: string[] } | null>(null);
  const submitting = useRef(false);
  const waiting = stage === 'package-reboot' || stage === 'cold-reboot';
  useEffect(() => {
    current.current = true;
    let active = true;
    const node = dialog.current;
    const previous = document.activeElement;
    node?.showModal();
    const dismiss = () => onClose.current();
    const changed = (event: WindowEventMap['exitflow:interfaces']) => {
      if (event.detail.session !== session || !event.detail.connected) dismiss();
    };
    window.addEventListener('exitflow:interfaces', changed);
    window.addEventListener('exitflow:tabchange', dismiss);
    void window.exitflowInterfaces.dnsSettings(session, name).then(draft => {
      if (!active) window.exitflowInterfaces.release(draft.token);
      else { token.current = draft.token; setSettings(draft); }
    }).catch(error => { if (active) setStatus(error instanceof Error ? error.message : String(error)); });
    return () => {
      active = false;
      current.current = false;
      if (token.current !== null) window.exitflowInterfaces.release(token.current);
      token.current = null;
      window.removeEventListener('exitflow:interfaces', changed);
      window.removeEventListener('exitflow:tabchange', dismiss);
      node?.close();
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus();
    };
  }, [session, name]);
  const apply = useCallback(async (input: { enabled: boolean; addresses: string[] }, action?: DnsSetupAction) => {
    if (submitting.current || token.current === null) return;
    submitting.current = true;
    setSaving(true);
    setStatus(action === 'package' ? 'در حال آماده‌سازی نصب Container…'
      : action === 'device-mode' ? 'در حال ارسال درخواست Device Mode…' : 'در حال نصب و اعمال تنظیمات DNS…');
    try {
      const result = await window.exitflowInterfaces.saveDnsSettings(token.current, input, action);
      if (!current.current) return;
      if (!result) { onClose.current(); return; }
      setStage(result.stage);
      setStatus('');
    } catch (error) {
      if (current.current) { setStage(null); setStatus(error instanceof Error ? error.message : String(error)); }
    } finally {
      submitting.current = false;
      if (current.current) setSaving(false);
    }
  }, []);

  useEffect(() => {
    if (!waiting) return;
    const tokenAtStart = token.current;
    const input = draft.current;
    if (tokenAtStart === null || !input) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const deadline = Date.now() + (stage === 'cold-reboot' ? 600_000 : 180_000);
    const poll = async () => {
      try {
        const next = await window.exitflowInterfaces.dnsSetupStatus(tokenAtStart);
        if (!active) return;
        if (next === 'ready') {
          setStage(null);
          await apply(input);
          return;
        }
        if (stage === 'package-reboot' && next === 'device-mode') {
          setStage(next);
          return;
        }
      } catch {
        // A reboot can temporarily interrupt REST. Resume against the captured session only.
      }
      if (!active) return;
      if (Date.now() >= deadline) {
        setStage(null);
        setStatus('تأیید CHR در زمان انتظار دریافت نشد. وضعیت روتر را بررسی کنید و دوباره ایجاد DNS را بزنید.');
      } else timer = setTimeout(poll, 4000);
    };
    timer = setTimeout(poll, 5000);
    return () => { active = false; clearTimeout(timer); };
  }, [apply, stage, waiting]);

  function save(form: HTMLFormElement) {
    const data = new FormData(form);
    const input = { enabled: data.has('enabled'), addresses: ['primary', 'secondary'].map(key => String(data.get(key) || '').trim()) };
    draft.current = input;
    void apply(input);
  }

  return createPortal(<dialog ref={dialog} className="interface-tool-dialog" aria-labelledby={titleId}
    onCancel={event => { event.preventDefault(); if (!saving) close(); }}
    onPointerDown={event => event.stopPropagation()} onClick={event => event.stopPropagation()}>
    <form onSubmit={event => { event.preventDefault(); save(event.currentTarget); }}>
      <header><h2 id={titleId}>{title}</h2><p dir="ltr">{name}</p></header>
      <div className="interface-edit-body">
        {settings ? <div className="interface-fields">
          <ToggleSwitch className="interface-wide" name="enabled" defaultChecked={settings.enabled} disabled={saving || stage !== null}>فعال‌سازی DNS</ToggleSwitch>
          <label>آدرس DNS<input name="primary" dir="ltr" maxLength={15} defaultValue={settings.addresses[0]} disabled={saving || stage !== null} /></label>
          <label>آدرس DNS دوم<input name="secondary" dir="ltr" maxLength={15} defaultValue={settings.addresses[1]} disabled={saving || stage !== null} /></label>
          {!settings.created && <small className="interface-wide">برای تخصیص خودکار، هر دو آدرس را خالی بگذارید.</small>}
        </div> : !status && <p role="status">در حال خواندن تنظیمات…</p>}
      </div>
      {stage && <div className="interface-edit-body" role="status">
        {stage === 'package' && <p>بستهٔ Container لازم است. ExitFlow بستهٔ همین نسخهٔ RouterOS را نصب می‌کند و CHR را برای اعمال آن راه‌اندازی مجدد می‌کند. اتصال شبکه موقتاً قطع می‌شود.</p>}
        {stage === 'package-reboot' && <p>در انتظار راه‌اندازی مجدد CHR هستیم. پس از برقراری اتصال، نصب DNS ادامه پیدا می‌کند.</p>}
        {stage === 'device-mode' && <p>RouterOS برای اجرای کانتینر تأیید Device Mode می‌خواهد. درخواست را از همین‌جا ارسال کنید.</p>}
        {stage === 'cold-reboot' && <p>از پنل میزبان، CHR را کامل خاموش و دوباره روشن کنید. پس از تأیید Device Mode، نصب DNS در همین پنجره ادامه می‌یابد.</p>}
      </div>}
      <footer className="interface-edit-footer"><p role="status">{status}</p><div className="interface-edit-actions">
        {stage === 'package' || stage === 'device-mode'
          ? <button type="button" disabled={saving} onClick={() => { if (draft.current) void apply(draft.current, stage); }}>
            {stage === 'package' ? 'نصب بسته و راه‌اندازی مجدد' : 'ارسال درخواست فعال‌سازی Container'}
          </button>
          : <button type="submit" disabled={!settings || saving || waiting}>{settings?.created ? 'ذخیره' : 'ایجاد DNS'}</button>}
        <button type="button" disabled={saving} onClick={close}>بستن</button>
      </div></footer>
    </form>
  </dialog>, document.body);
}
