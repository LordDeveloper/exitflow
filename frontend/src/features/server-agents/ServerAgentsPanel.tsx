import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { AgentServer, AgentStatus, AgentSummary } from './types';
import { InterfaceIcon } from '../interfaces/InterfaceIcon';
import { ServerEditDialog } from './ServerEditDialog';

const connectionLabels = {
  connected: 'متصل',
  offline: 'خاموش',
  unreachable: 'عدم برقراری ارتباط',
  checking: 'در حال بررسی…',
};

function serverKey(server: AgentServer) {
  return JSON.stringify([server.id, server.host, server.port]);
}

export function ServerAgentsPanel() {
  const bridge = window.exitflowServers;
  const [servers, setServers] = useState(bridge.getServers);
  const [selected, setSelected] = useState(bridge.getSelected);
  const [busy, setBusy] = useState(false);
  const [checks, setChecks] = useState<Record<string, AgentStatus>>({});
  const [checkCycle, setCheckCycle] = useState(0);
  const [status, setStatus] = useState('');
  const [enrolling, setEnrolling] = useState(false);
  const enrollmentDialog = useRef<HTMLDialogElement>(null);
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

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const check = async () => {
      await Promise.all(servers.map(async server => {
        const key = serverKey(server);
        let info: AgentStatus;
        try {
          info = await bridge.status(server.id);
        } catch {
          info = { connection: 'unreachable' };
        }
        if (!active) return;
        setChecks(previous => ({
          ...previous,
          [key]: {
            ...info,
            version: info.connection === 'connected' ? info.version : previous[key]?.version,
          },
        }));
      }));
      if (active && servers.length) timer = setTimeout(() => void check(), 10_000);
    };
    void check();
    return () => { active = false; clearTimeout(timer); };
  }, [bridge, servers, checkCycle]);

  useEffect(() => {
    const element = enrollmentDialog.current;
    if (!element) return;
    element.showModal();
    return () => element.close();
  }, [enrolling]);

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
      setEnrolling(false);
      return summary(info);
    }, true);
  }

  return <section className="card" aria-busy={busy}>
    <div className="relay-board-head"><h2>مدیریت سرورها</h2><button type="button" id="agentBackToLogin" className="compact" onClick={bridge.backToLogin}>بازگشت به اتصال MikroTik</button></div>
    <button type="button" className="success compact" disabled={busy} onClick={() => { setError(''); setEnrolling(true); }}>افزودن سرور</button>
    {enrolling && <dialog ref={enrollmentDialog} className="interface-tool-dialog" aria-labelledby="agentEnrollTitle"
      onCancel={event => { event.preventDefault(); if (!busyRef.current) setEnrolling(false); }}>
      <form onSubmit={register} onInput={() => setError('')}>
        <header><h2 id="agentEnrollTitle">افزودن سرور</h2></header>
        <div className="interface-edit-body">
          <fieldset className="agent-server-edit-fields" disabled={busy}>
            <label>نام سرور <input name="label" maxLength={60} autoFocus required /></label>
            <label>لینک اتصال ExitFlow <input ref={link} type="password" name="link" maxLength={4096} autoComplete="off" dir="ltr" placeholder="exitflow://…" aria-describedby="agentLinkHint agentEnrollmentError" required /></label>
          </fieldset>
          <p id="agentLinkHint" className="muted">لینک کامل را از خروجی <code>sudo exitflow link</code> کپی کنید.</p>
          <p id="agentEnrollmentError" className="agent-enrollment-error" role="alert">{error}</p>
        </div>
        <footer className="interface-edit-footer"><div className="interface-edit-actions">
          <button type="submit" className="success" disabled={busy}>افزودن سرور</button>
          <button type="button" disabled={busy} onClick={() => setEnrolling(false)}>انصراف</button>
        </div></footer>
      </form>
    </dialog>}
    <div className="agent-registered">
      <h3>سرورهای ثبت‌شده</h3>
      <div className="client-cards">{servers.map(server => {
        const info = checks[serverKey(server)];
        const connection = info?.connection ?? 'checking';
        return <article className={`client-card agent-server-card${server.id === selected ? ' is-selected' : ''}`} key={server.id}>
          <header className="client-card-header">
            <div><strong dir="auto">{server.label}</strong></div>
            <span className={`agent-connection is-${connection}`} title={info?.detail ?? (connection === 'offline' ? 'پورت ایجنت اتصال را رد کرد.' : undefined)}>
              {connectionLabels[connection]}
            </span>
            {server.id === selected && <span className="badge">انتخاب‌شده</span>}
          </header>
          <div className="relay-metrics">
            <div className="relay-metric-wide"><strong dir="ltr">{server.host}</strong><span>آدرس</span></div>
            <div><strong dir="ltr">{server.port}</strong><span>پورت</span></div>
            <div>
              <strong dir={info?.version ? 'ltr' : undefined}>{info?.version || 'نامشخص'}</strong>
              <span>{info?.version && connection !== 'connected' ? 'آخرین نسخهٔ گزارش‌شده' : 'نسخهٔ نصب‌شدهٔ ایجنت'}</span>
            </div>
          </div>
          <footer className="relay-actions">
            <button type="button" className="relay-icon" data-icon="route" aria-label="انتخاب سرور" title="انتخاب سرور"
              aria-pressed={server.id === selected} disabled={busy} onClick={() => {
                setSelected(server.id);
                bridge.select(server.id);
                void run(async () => summary(await bridge.refresh(server.id)));
              }}><InterfaceIcon name="route" /></button>
            <button type="button" className="relay-icon" data-icon="edit" aria-label="ویرایش" title="ویرایش"
              disabled={busy} onClick={() => setEditing(server)}><InterfaceIcon name="edit" /></button>
            <button type="button" className="relay-icon" data-icon="restart" aria-label="بررسی دوباره" title="بررسی دوباره"
              disabled={busy} onClick={() => {
                setCheckCycle(cycle => cycle + 1);
                void run(async () => summary(await bridge.refresh(server.id)));
              }}><InterfaceIcon name="restart" /></button>
            <button type="button" className="relay-icon" data-icon="install" aria-label="به‌روزرسانی ایجنت"
              disabled={busy || !info?.can_update}
              title={connection === 'connected' && !info?.can_update ? 'برای فعال‌کردن این گزینه، ایجنت را یک‌بار از روی سرور به‌روزرسانی کنید.' : 'به‌روزرسانی ایجنت'}
              onClick={() => void run(async () => {
                await bridge.updateAgent(server.id);
                setCheckCycle(cycle => cycle + 1);
                return 'درخواست به‌روزرسانی ایجنت برای «' + server.label + '» ثبت شد. نسخه پس از برقراری ارتباط دوباره بررسی می‌شود.';
              })}><InterfaceIcon name="install" /></button>
            <button type="button" className="relay-icon" data-icon="remove" aria-label="برداشتن از فهرست" title="برداشتن از فهرست"
              disabled={busy} onClick={async () => {
                const confirmed = await window.exitflowFeedback?.confirm(`سرور «${server.label}» از فهرست دسکتاپ برداشته شود؟`, {
                  title: 'برداشتن سرور', acceptLabel: 'برداشتن از فهرست', destructive: true,
                });
                if (confirmed) await run(async () => { await bridge.forget(server.id); return 'سرور از فهرست این داشبورد برداشته شد.'; });
              }}><InterfaceIcon name="remove" /></button>
          </footer>
        </article>;
      })}</div>
      {!servers.length && <p className="empty">هنوز سروری ثبت نشده است.</p>}
    </div>
    {editing && <ServerEditDialog key={editing.id} server={editing} close={() => setEditing(null)} saved={info => { setEditing(null); setStatus('اطلاعات سرور ذخیره شد. ' + summary(info)); }} />}
    <p role="status">{status}</p>
  </section>;
}
