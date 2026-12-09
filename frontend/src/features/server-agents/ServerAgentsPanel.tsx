import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { AgentSummary } from './types';

export function ServerAgentsPanel() {
  const bridge = window.exitflowServers;
  const [servers, setServers] = useState(bridge.getServers);
  const [selected, setSelected] = useState(bridge.getSelected);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const busyRef = useRef(false);
  const request = useRef(0);
  const link = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let active = true;
    const update = () => { setServers(bridge.getServers()); setSelected(bridge.getSelected()); };
    window.addEventListener('exitflow:servers-update', update);
    void bridge.read().catch((reason: unknown) => { if (active) setStatus(reason instanceof Error ? reason.message : 'خطا در سرور محلی'); });
    return () => { active = false; request.current++; window.removeEventListener('exitflow:servers-update', update); };
  }, [bridge]);

  async function run(action: () => Promise<string>, enrollment = false) {
    if (busyRef.current) return;
    busyRef.current = true;
    const token = ++request.current;
    setBusy(true);
    setStatus('در حال ارتباط با سرور…');
    if (enrollment) setError('');
    try {
      const message = await action();
      if (request.current === token) setStatus(message);
    } catch (reason) {
      if (request.current !== token) return;
      const message = reason instanceof Error ? reason.message : 'خطا در سرور محلی';
      if (enrollment) { setStatus(''); setError(message); }
      else setStatus(message);
    } finally {
      if (request.current === token) { busyRef.current = false; setBusy(false); }
    }
  }

  const summary = (info: AgentSummary) => info.host + ' · ' + info.count + ' خروجی';
  function register(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const label = (form.elements.namedItem('label') as HTMLInputElement).value;
    const secret = link.current?.value ?? '';
    void run(async () => {
      const info = await bridge.register(label, secret);
      form.reset();
      return summary(info);
    }, true);
  }

  return <section className="card">
    <div className="relay-board-head"><h2>مدیریت سرورها</h2><button type="button" id="agentBackToLogin" className="compact" onClick={bridge.backToLogin}>بازگشت به اتصال MikroTik</button></div>
    <form className="agent-enrollment" onSubmit={register} onInput={() => setError('')}>
      <div className="agent-enrollment-fields">
        <label>نام سرور <input name="label" maxLength={60} required /></label>
        <label>لینک اتصال ExitFlow <input ref={link} type="password" name="link" maxLength={4096} autoComplete="off" dir="ltr" placeholder="exitflow://…" aria-describedby="agentLinkHint agentEnrollmentError" required /></label>
      </div>
      <p id="agentLinkHint" className="muted">لینک کامل را از خروجی <code>sudo exitflow link</code> کپی کنید.</p>
      <p id="agentEnrollmentError" className="agent-enrollment-error" role="alert">{error}</p>
      <div className="agent-enrollment-actions"><button type="submit" className="success compact" disabled={busy}>افزودن سرور</button></div>
    </form>
    <div className="agent-registered">
      <label className="agent-server-select">سرور ثبت‌شده <select disabled={busy || !servers.length} value={selected} onChange={(event) => {
        const id = event.currentTarget.value;
        setSelected(id); bridge.select(id);
        void run(async () => summary(await bridge.refresh(id)));
      }}>{servers.map((server) => <option key={server.id} value={server.id}>{server.label + ' · ' + server.host}</option>)}</select></label>
      <div className="agent-server-actions">
        <button type="button" className="info compact" disabled={busy || !servers.length} onClick={() => void run(async () => summary(await bridge.refresh(selected)))}>به‌روزرسانی</button>
        <button type="button" className="compact" disabled={busy || !servers.length} onClick={() => void run(async () => { await bridge.forget(selected); return 'سرور از فهرست این داشبورد برداشته شد.'; })}>برداشتن از فهرست</button>
      </div>
    </div>
    <p role="status">{status}</p>
  </section>;
}
