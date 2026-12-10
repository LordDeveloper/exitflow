import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { AgentServer, AgentSummary } from './types';
import { ServerEditDialog } from './ServerEditDialog';

export function ServerAgentsPanel() {
  const bridge = window.exitflowServers;
  const [servers, setServers] = useState(bridge.getServers);
  const [selected, setSelected] = useState(bridge.getSelected);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const [editing, setEditing] = useState<AgentServer | null>(null);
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

  return <section className="card" aria-busy={busy}>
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
      <h3>سرورهای ثبت‌شده</h3>
      <div className="client-cards agent-server-cards">{servers.map(server => <article className={`client-card agent-server-card${server.id === selected ? ' is-selected' : ''}`} key={server.id}>
        <header className="client-card-header"><strong>{server.label}</strong>{server.id === selected && <span className="badge">انتخاب‌شده</span>}</header>
        <dl className="agent-server-endpoint"><div><dt>آدرس</dt><dd dir="ltr">{server.host}</dd></div><div><dt>پورت</dt><dd dir="ltr">{server.port}</dd></div></dl>
        <footer className="agent-server-actions">
          <button type="button" className="info compact" aria-pressed={server.id === selected} disabled={busy} onClick={() => {
            setSelected(server.id);
            bridge.select(server.id);
            void run(async () => summary(await bridge.refresh(server.id)));
          }}>انتخاب سرور</button>
          <button type="button" className="compact" disabled={busy} onClick={() => setEditing(server)}>ویرایش</button>
          <button type="button" className="compact" disabled={busy} onClick={() => void run(async () => summary(await bridge.refresh(server.id)))}>به‌روزرسانی</button>
          <button type="button" className="compact" disabled={busy} onClick={() => void run(async () => { await bridge.forget(server.id); return 'سرور از فهرست این داشبورد برداشته شد.'; })}>برداشتن از فهرست</button>
        </footer>
      </article>)}</div>
      {!servers.length && <p className="empty">هنوز سروری ثبت نشده است.</p>}
    </div>
    {editing && <ServerEditDialog key={editing.id} server={editing} close={() => setEditing(null)} saved={info => { setEditing(null); setStatus('اطلاعات سرور ذخیره شد. ' + summary(info)); }} />}
    <p role="status">{status}</p>
  </section>;
}
