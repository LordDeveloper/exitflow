import { reportError } from '../../shared/feedback/report-error';
import { useEffect, useRef, useState } from 'react';
import type { SstpSession, SstpTool } from './types';

export function SstpTools({ id, name, session, open, close }: { id: string; name: string; session: SstpSession; open: boolean; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const form = useRef<HTMLFormElement>(null);
  const active = useRef(true);
  const running = useRef(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState('');
  const wireguards = window.exitflowSstp.wireguards();
  useEffect(() => { active.current = true; return () => { active.current = false; }; }, []);
  useEffect(() => {
    if (open) { setResult(''); if (!dialog.current?.open) dialog.current?.showModal(); }
    else dialog.current?.close();
  }, [open, id]);
  async function run(mode: SstpTool) {
    if (running.current || !form.current) return;
    running.current = true;
    setBusy(true);
    let owned = false;
    const update = (message: string) => { if (active.current && session.isCurrent()) setResult(message); };
    try {
      if (!session.isCurrent()) throw new Error('اتصال به روتر تغییر کرد.');
      owned = await session.acquire();
      if (!owned) return;
      update('در حال بررسی…');
      update(await session.tool(id, mode, new FormData(form.current), update));
    } catch (error) { if (active.current) { setResult(''); reportError('آزمایش SSTP انجام نشد', error); } }
    finally { if (owned) session.release(); running.current = false; if (active.current) setBusy(false); }
  }
  return <dialog ref={dialog} id="sstpTools" className="card" onCancel={close}>
    <form ref={form} id="sstpProbeForm" onSubmit={(event) => { event.preventDefault(); void run('probe'); }}>
      <h2>آزمایش {name}</h2>
      <label>مقصد IPv4 <input name="destination" defaultValue="1.1.1.1" required dir="ltr" /></label>
      <label>مسیر <select name="path"><option value="tunnel">مقصد از طریق SSTP</option><option value="peer">همتای PPP</option><option value="endpoint">سرور SSTP از اینترنت مستقیم</option><option value="direct">مقصد از اینترنت مستقیم</option><option value="wireguard">مقصد از طریق WireGuard</option></select></label>
      <label>اینترفیس WireGuard <select name="wireguard"><option value="">انتخاب WireGuard</option>{wireguards.map((value) => <option key={value}>{value}</option>)}</select></label>
      <label>اندازه بسته (اختیاری) <input name="size" type="number" min={64} max={1472} /></label>
      <button type="submit" className="info compact" disabled={busy}>پینگ</button>
      <button type="button" className="info compact" disabled={busy} onClick={() => void run('diagnose')}>عیب‌یابی</button>
      <button type="button" className="info compact" disabled={busy} onClick={() => void run('benchmark')}>مقایسه مسیرها</button>
      <button type="button" className="compact" onClick={close}>بستن</button>
      <pre role="status" style={{ whiteSpace: 'pre-wrap' }} dir="auto">{result}</pre>
    </form>
  </dialog>;
}
