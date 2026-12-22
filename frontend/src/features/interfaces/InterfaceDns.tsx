import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from '../../shared/Icon';
import type { InterfaceCard } from './types';

const title = 'پیکربندی DNS';

export function InterfaceDnsCards({ card }: { card: InterfaceCard }) {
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
      {addresses.map((ip, index) => {
        const active = !card.disabled && card.dnsActiveIps?.includes(ip);
        const label = index ? 'DNS ثانویه' : 'DNS اصلی';
        return <button key={ip} type="button" className="relay-metric-wide ui-dns-address" data-active={active || undefined}
          aria-label={`کپی ${label} ${ip}${active ? '، در حال استفاده' : ''}`}
          onClick={event => { event.stopPropagation(); void copyAddress(ip); }}>
          <strong dir="ltr">{ip}</strong><span>{label}{active ? ' · در حال استفاده' : ''}</span>
        </button>;
      })}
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
  const [servers, setServers] = useState<string[] | null>(null);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState('');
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
      else { token.current = draft.token; setServers(draft.servers); }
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
  async function save(form: HTMLFormElement) {
    if (saving || token.current === null) return;
    const data = new FormData(form);
    const values = ['primary', 'secondary'].map(key => String(data.get(key) || '').trim());
    setSaving(true);
    setStatus('در حال ذخیره روی روتر…');
    try {
      await window.exitflowInterfaces.saveDnsSettings(token.current, values);
      if (current.current) onClose.current();
    } catch (error) {
      if (current.current) { setStatus(error instanceof Error ? error.message : String(error)); setSaving(false); }
    }
  }
  return createPortal(<dialog ref={dialog} className="interface-tool-dialog" aria-labelledby={titleId}
    onCancel={event => { event.preventDefault(); if (!saving) close(); }}
    onPointerDown={event => event.stopPropagation()} onClick={event => event.stopPropagation()}>
    <form onSubmit={event => { event.preventDefault(); void save(event.currentTarget); }}>
      <header><h2 id={titleId}>{title}</h2><p dir="ltr">{name}</p></header>
      <div className="interface-edit-body">
        {servers ? <div className="interface-fields">
          <label>DNS بالادستی اصلی<input name="primary" required dir="ltr" maxLength={15} defaultValue={servers[0]} disabled={saving} /></label>
          <label>DNS بالادستی ثانویه<input name="secondary" required dir="ltr" maxLength={15} defaultValue={servers[1]} disabled={saving} /></label>
        </div> : !status && <p role="status">در حال خواندن تنظیمات…</p>}
      </div>
      <footer className="interface-edit-footer"><p role="status">{status}</p><div className="interface-edit-actions">
        <button type="submit" disabled={!servers || saving}>ذخیره</button>
        <button type="button" disabled={saving} onClick={close}>بستن</button>
      </div></footer>
    </form>
  </dialog>, document.body);
}
