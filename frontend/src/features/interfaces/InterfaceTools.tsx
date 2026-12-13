import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import type { ToolDraft } from './types';

export function InterfaceTools({ draft, close }: { draft: ToolDraft; close(): void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const alive = useRef(true);
  const stopped = useRef(true);
  const locked = useRef(false);
  const [address, setAddress] = useState('1.1.1.1');
  const [dnsPrimary, setDnsPrimary] = useState(draft.dns?.[0] || '');
  const [dnsSecondary, setDnsSecondary] = useState(draft.dns?.[1] || '');
  const [mtu, setMtu] = useState(draft.mtu);
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState('');
  const [packets, setPackets] = useState({ sent: 0, received: 0, total: 0, timed: 0, last: '' });
  const [history, setHistory] = useState<{ sent: number; text: string; lost: boolean }[]>([]);
  const continuous = draft.kind === 'continuous';
  useEffect(() => {
    alive.current = true; dialog.current?.showModal();
    return () => { alive.current = false; stopped.current = true; window.exitflowInterfaces.release(draft.token); };
  }, [draft]);
  async function ping() {
    if (locked.current) return;
    locked.current = true; stopped.current = false; setBusy(true); setStatus('در حال پینگ از اینترفیس…'); setHistory([]);
    const stats = { sent: 0, received: 0, total: 0, timed: 0, last: '' };
    setPackets({ ...stats });
    try {
      while (alive.current && !stopped.current) {
        const result = await window.exitflowInterfaces.toolPing(draft.token, address);
        if (!alive.current || stopped.current) break;
        stats.sent++; if (result.received) { stats.received++; if (result.milliseconds !== null) { stats.total += result.milliseconds; stats.timed++; } }
        stats.last = result.received ? result.avg || 'پاسخ دریافت شد' : 'بی‌پاسخ';
        setPackets({ ...stats }); setHistory((rows) => [{ sent: stats.sent, text: stats.last, lost: !result.received }, ...rows].slice(0, 40));
        await new Promise((resolve) => window.setTimeout(resolve, 1000));
      }
    } catch (error) { if (alive.current && !stopped.current) setStatus('پینگ متوقف شد. ' + (error instanceof Error ? error.message : String(error))); }
    finally { locked.current = false; if (alive.current) setBusy(false); }
  }
  async function probe() {
    if (locked.current) return;
    locked.current = true; setBusy(true);
    const active = () => alive.current;
    async function stable(size: number) {
      if (!active()) return false;
      setStatus(`در حال آزمون بسته‌های ${size} بایتی…`);
      try { return (await window.exitflowInterfaces.toolPing(draft.token, address, size)).received >= 3 && active(); }
      catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (/(?:unknown|unsupported|invalid).*do-not-fragment/i.test(message)) throw new Error('این نسخهٔ RouterOS پارامتر do-not-fragment را از طریق REST نمی‌پذیرد. تنظیم دستی MTU همچنان در دسترس است.');
        if (/fragmentation needed|message too long|packet (?:size )?(?:is )?too (?:large|big)|packet size exceeds/i.test(message)) return false;
        throw error;
      }
    }
    try {
      const current = Number(draft.mtu);
      if (!Number.isInteger(current) || current < 68 || current > 65535) throw new Error('MTU فعلی از روتر خوانده نشد.');
      if (!await stable(56)) throw new Error('پاسخ پایدار به بسته‌های کوچک دریافت نشد. MTU قابل پیشنهاد نیست.');
      if (await stable(current)) { if (active()) setStatus(`MTU فعلی (${current}) در این آزمون پایدار بود.`); return; }
      for (const candidate of [1420, 1400, 1380, 1360, 1320, 1280].filter((size) => size < current)) {
        if (!active()) return;
        if (!await stable(candidate)) continue;
        if (await stable(current)) { if (active()) setStatus('MTU فعلی در آزمون مجدد پاسخ داد. تغییر پیشنهاد نمی‌شود.'); return; }
        if (!await stable(candidate)) throw new Error('نتیجهٔ آزمون نوسان داشت. MTU قابل پیشنهاد نیست.');
        if (active()) { setMtu(String(candidate)); setStatus(`MTU پیشنهادی برای این مقصد: ${candidate} بایت. برای اعمال، ذخیره کنید.`); } return;
      }
      if (active()) setStatus('در اندازه‌های آزموده‌شده MTU پایدار پیدا نشد.');
    } catch (error) { if (active()) setStatus(error instanceof Error ? error.message : String(error)); }
    finally { locked.current = false; if (active()) setBusy(false); }
  }
  async function save() {
    if (locked.current) return;
    locked.current = true; setSaving(true); setStatus('در حال ذخیره روی روتر…');
    try { await window.exitflowInterfaces.toolMtu(draft.token, Number(mtu), draft.kind === 'game' ? [dnsPrimary.trim(), dnsSecondary.trim()].filter(Boolean) : undefined); if (alive.current) close(); }
    catch (error) { if (alive.current) setStatus(error instanceof Error ? error.message : String(error)); }
    finally { locked.current = false; if (alive.current) setSaving(false); }
  }
  return createPortal(<dialog ref={dialog} className="interface-tool-dialog" aria-labelledby="interfaceToolTitle" onCancel={(event) => { event.preventDefault(); if (!saving) close(); }}><form onSubmit={(event) => { event.preventDefault(); void (continuous ? ping() : save()); }}>
    <header><h2 id="interfaceToolTitle">{continuous ? 'پینگ پیوسته' : draft.kind === 'game' ? 'تنظیم DNS و MTU' : 'تنظیم MTU'}</h2><p dir="auto">{draft.name}</p></header><div className="interface-edit-body">
      {(continuous || draft.kind === 'game') && <label>IP مقصد<input dir="ltr" maxLength={45} required value={address} disabled={busy || saving} onChange={(event) => setAddress(event.target.value)} autoFocus /></label>}
      {continuous ? <><div className="relay-metrics"><div><strong dir="ltr">{packets.received} / {packets.sent}</strong><span>دریافتی / ارسالی</span></div><div><strong dir="ltr">{packets.sent ? ((packets.sent - packets.received) * 100 / packets.sent).toFixed(1) + '%' : '—'}</strong><span>از دست‌رفته</span></div><div><strong>{packets.last || '—'}</strong><span>آخرین پاسخ</span></div><div><strong>{packets.timed ? `${(packets.total / packets.timed).toFixed(2)} ms` : '—'}</strong><span>میانگین پاسخ</span></div></div><ol className="interface-ping-history">{history.map((row) => <li key={row.sent} data-lost={row.lost}><span dir="ltr">#{row.sent}</span><span>{row.text}</span></li>)}</ol></> : <><label>MTU<input type="number" min="68" max="65535" required value={mtu} disabled={busy || saving} onChange={(event) => setMtu(event.target.value)} /></label>{draft.kind === 'game' && <><label>DNS اصلی کنسول<input dir="ltr" required value={dnsPrimary} disabled={busy || saving} onChange={(event) => setDnsPrimary(event.target.value)} /></label><label>DNS دوم کنسول<input dir="ltr" value={dnsSecondary} disabled={busy || saving} onChange={(event) => setDnsSecondary(event.target.value)} /></label><p className="muted">این آدرس‌ها مقصد DNS اختصاصی کنسول برای همین اینترفیس هستند.</p>{Boolean(draft.consoleDns?.length) && <p>آدرس DNS که باید روی کنسول وارد شود <bdi>{draft.consoleDns?.join(', ')}</bdi></p>}<p className="muted">آزمون بسته‌های بدون fragmentation فقط MTU مناسب همین مقصد را پیشنهاد می‌کند. برای اعمال، ذخیره کنید.</p><button type="button" disabled={busy || saving} onClick={() => { void probe(); }}>آزمون MTU</button></>}</>}
    </div><footer className="interface-edit-footer"><p role="status">{status}</p><div className="interface-edit-actions"><button type="submit" disabled={busy || saving}>{continuous ? 'شروع پینگ' : 'ذخیره تنظیمات'}</button>{continuous && <button type="button" disabled={!busy || stopped.current} onClick={() => { stopped.current = true; setStatus('پینگ متوقف شد.'); }}>توقف</button>}<button type="button" disabled={saving} onClick={close}>بستن</button></div></footer>
  </form></dialog>, document.body);
}
