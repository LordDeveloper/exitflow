import { Icon } from '../../shared/Icon';
import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { DesktopUpdate } from '../desktop-update/DesktopUpdate';
import { ThemeToggle } from '../theme/ThemeToggle';
import type { SessionSnapshot } from './types';

function subscribe(callback: () => void) {
  window.addEventListener('exitflow:session-state', callback);
  return () => window.removeEventListener('exitflow:session-state', callback);
}

function useSession(): SessionSnapshot {
  return useSyncExternalStore(subscribe, window.exitflowSession.getSnapshot);
}

export function SessionHeader() {
  const session = useSession();
  const [open, setOpen] = useState(false);
  const menu = useRef<HTMLDetailsElement>(null);
  const summary = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!session.authenticated) setOpen(false);
  }, [session.authenticated]);
  useEffect(() => {
    if (!open) return;
    const outside = (event: MouseEvent) => {
      if (event.target instanceof Node && !menu.current?.contains(event.target)) setOpen(false);
    };
    document.addEventListener('click', outside);
    return () => document.removeEventListener('click', outside);
  }, [open]);

  return <header className="page-head">
    <div>
      <h1>داشبورد Mullvad روی میکروتیک</h1>
      <p>مدیریت تونل‌ها، رله‌ها و مسیر کلاینت‌ها</p>
    </div>
    <div className="head-right">
      <div className="header-actions">
        <ThemeToggle />
        <div className="user-bar" id="userBar" hidden={!session.authenticated}>
          <DesktopUpdate>{({ updateButton, version }) => <>
            <details id="accountMenu" className="account-menu" ref={menu} open={open}
              onToggle={event => setOpen(event.currentTarget.open)}
              onKeyDown={event => {
                if (event.key !== 'Escape' || !open) return;
                event.preventDefault();
                setOpen(false);
                summary.current?.focus();
              }}>
              <summary ref={summary}><strong id="loggedUserLabel">{session.username || 'admin'}</strong><Icon name="chevron" size={15} className="summary-chevron" /></summary>
              <div className="account-actions" onClick={event => {
                if (event.target instanceof Element && event.target.closest('button')) setOpen(false);
              }}>
                {updateButton}
                <button type="button" className="compact" disabled={session.busy} onClick={() => {
                  setOpen(false);
                  void window.exitflowSession.factoryReset();
                }}>بازنشانی به تنظیمات کارخانه</button>
                <button type="button" id="logoutBtn" className="compact" disabled={session.busy} onClick={() => {
                  setOpen(false);
                  window.exitflowSession.logout();
                }}>خروج</button>
              </div>
            </details>
            {version}
          </>}</DesktopUpdate>
        </div>
      </div>
      <div id="routerMeta">{session.routerMeta}</div>
    </div>
  </header>;
}

export function LoginCard() {
  const session = useSession();
  const [credentials, setCredentials] = useState(() => window.exitflowSession.getLogin());
  const password = useRef<HTMLInputElement>(null);
  const revision = useRef(session.loginRevision);
  useEffect(() => {
    setCredentials(window.exitflowSession.getLogin());
    if (revision.current !== session.loginRevision && !session.authenticated) password.current?.focus();
    revision.current = session.loginRevision;
  }, [session.loginRevision, session.authenticated]);

  return <div className="card" id="loginCard" hidden={session.authenticated}>
    <div className="header-flex"><h2>اتصال به REST API میکروتیک (RouterOS v7)</h2></div>
    <form onSubmit={event => {
      event.preventDefault();
      if (!session.busy) void window.exitflowSession.connect(credentials);
    }}>
      <div className="grid">
        <div>
          <label className="field" htmlFor="routerIp">آدرس روتر</label>
          <input type="text" id="routerIp" dir="ltr" spellCheck={false} autoComplete="off" placeholder="192.168.0.150"
            value={credentials.router} disabled={session.busy}
            onChange={event => setCredentials({ ...credentials, router: event.target.value })} />
        </div>
        <div>
          <label className="field" htmlFor="username">نام کاربری</label>
          <input type="text" id="username" dir="ltr" autoComplete="username" placeholder="admin"
            value={credentials.username} disabled={session.busy}
            onChange={event => setCredentials({ ...credentials, username: event.target.value })} />
        </div>
        <div>
          <label className="field" htmlFor="password">رمز عبور</label>
          <input type="password" id="password" ref={password} dir="ltr" autoComplete="current-password" placeholder="رمز عبور"
            value={credentials.password} disabled={session.busy}
            onChange={event => setCredentials({ ...credentials, password: event.target.value })} />
        </div>
        <div>
          <label className="field">&nbsp;</label>
          <button type="submit" id="connectBtn" disabled={session.busy}>اتصال و شروع مانیتورینگ</button>
        </div>
      </div>
    </form>
    <button type="button" className="info compact" id="agentStandalone" disabled={session.busy}
      onClick={() => window.dispatchEvent(new Event('exitflow:agent-standalone'))}>مدیریت سرورها</button>
    <div id="loginStatus" role="status" aria-live="polite"
      style={{ marginTop: 10, fontSize: 13, color: session.error ? 'var(--red)' : 'var(--green)', minHeight: '1.2em' }}>{session.status}</div>
  </div>;
}

export function SessionStatus() {
  const session = useSession();
  return <div className="status-strip" id="statusStrip" hidden={!session.authenticated}>
    <div id="status" role="status" aria-live="polite" style={{ marginTop: 0, color: session.error ? 'var(--red)' : 'var(--green)' }}>{session.status}</div>
    <div id="healLog" style={{ color: session.healWarning ? 'var(--yellow)' : 'var(--muted)' }}>{session.heal}</div>
    <div id="pollStatus" role="status">{session.poll}</div>
  </div>;
}
