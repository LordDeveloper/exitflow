import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { AgentServer, AgentSummary } from './types';

export function ServerEditDialog({ server, close, saved }: {
  server: AgentServer; close(): void; saved(info: AgentSummary): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const active = useRef(true);
  const saving = useRef(false);
  const [mode, setMode] = useState<'address' | 'link'>('address');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    active.current = true;
    const element = dialog.current!;
    element.showModal();
    return () => { active.current = false; element.close(); };
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving.current) return;
    const data = new FormData(event.currentTarget);
    const label = String(data.get('label') || '').trim();
    const changes = mode === 'link'
      ? { label, link: String(data.get('link') || '').trim() }
      : { label, host: String(data.get('host') || '').trim(), port: Number(data.get('port')) };
    saving.current = true;
    setBusy(true);
    setError('');
    try {
      const info = await window.exitflowServers.update(server.id, changes);
      if (active.current) saved(info);
    } catch (reason) {
      if (active.current) setError(reason instanceof Error ? reason.message : 'ذخیرهٔ اطلاعات سرور ناموفق بود.');
    } finally {
      saving.current = false;
      if (active.current) setBusy(false);
    }
  }

  return <dialog ref={dialog} className="interface-tool-dialog agent-server-edit" aria-labelledby="agentServerEditTitle" onCancel={event => { event.preventDefault(); if (!saving.current) close(); }}>
    <form onSubmit={submit} onInput={() => setError('')} aria-busy={busy}>
      <header><h2 id="agentServerEditTitle">ویرایش سرور</h2><p className="muted">{server.label}</p></header>
      <div className="interface-edit-body">
        <fieldset disabled={busy} className="agent-server-edit-fields">
          <label>نام سرور<input name="label" defaultValue={server.label} maxLength={60} required autoFocus /></label>
          <label>روش ویرایش<select name="mode" value={mode} onChange={event => { setMode(event.target.value as 'address' | 'link'); setError(''); }}><option value="address">آدرس و پورت</option><option value="link">لینک اتصال ExitFlow</option></select></label>
          {mode === 'address' ? <>
            <label key="host">آدرس سرور<input name="host" defaultValue={server.host} maxLength={253} dir="ltr" autoComplete="off" spellCheck={false} required /></label>
            <label key="port">پورت اتصال<input name="port" type="number" min={1} max={65535} step={1} defaultValue={server.port} dir="ltr" required /></label>
            <p className="muted">نام کاربری، رمز عبور و اطلاعات امنیتی اتصال فعلی حفظ می‌شوند.</p>
          </> : <>
            <label key="link">لینک اتصال ExitFlow<input name="link" type="password" maxLength={4096} autoComplete="off" dir="ltr" placeholder="exitflow://…" aria-describedby="agentServerLinkHint" required /></label>
            <p id="agentServerLinkHint" className="muted">لینک کامل خروجی <code>sudo exitflow link</code> را وارد کنید تا اطلاعات اتصال جایگزین شود.</p>
          </>}
        </fieldset>
        <p role="alert" className="agent-enrollment-error">{error}</p>
        {busy && <p role="status">در حال بررسی اتصال و ذخیرهٔ اطلاعات…</p>}
      </div>
      <footer className="interface-edit-footer"><div className="interface-edit-actions"><button type="submit" className="success" disabled={busy}>ذخیره</button><button type="button" disabled={busy} onClick={close}>انصراف</button></div></footer>
    </form>
  </dialog>;
}
