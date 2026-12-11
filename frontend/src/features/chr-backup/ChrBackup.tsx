import { Icon } from '../../shared/Icon';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import type { ChrBackupSession } from './types';

export function ChrBackup() {
  const [files, setFiles] = useState<string[]>([]);
  const [hasReadFiles, setHasReadFiles] = useState(false);
  const [archive, setArchive] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const busyRef = useRef(false);
  const savePassword = useRef<HTMLInputElement>(null);
  const restorePassword = useRef<HTMLInputElement>(null);
  const listingSession = useRef<ChrBackupSession | null>(null);

  function resetSelection() {
    listingSession.current = null;
    setFiles([]);
    setHasReadFiles(false);
    setArchive('');
    setConfirmation('');
    if (savePassword.current) savePassword.current.value = '';
    if (restorePassword.current) restorePassword.current.value = '';
  }

  useEffect(() => {
    const changed = () => {
      if (listingSession.current && !listingSession.current.isCurrent()) {
        resetSelection();
        setStatus('اتصال CHR تغییر کرد. دوباره فایل را انتخاب کنید.');
      }
    };
    window.addEventListener('exitflow:session-state', changed);
    return () => window.removeEventListener('exitflow:session-state', changed);
  }, []);

  async function runAction(action: (session: ChrBackupSession) => Promise<void>, origin?: ChrBackupSession) {
    if (busyRef.current) return;
    const session = origin ?? window.exitflowChrBackup?.startSession();
    try {
      if (!session) {
        setStatus('ابتدا به CHR متصل شوید.');
        return;
      }
      if (!checkSession(session)) return;
      busyRef.current = true;
      setBusy(true);
      await action(session);
    } catch {
      if (session?.isCurrent()) setStatus('درخواست بکاپ روی CHR تأیید نشد. اتصال، مجوز کاربر و وضعیت روتر را بررسی کنید.');
      else if (session) checkSession(session);
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  function checkSession(session: ChrBackupSession) {
    if (session.isCurrent()) return true;
    resetSelection();
    setStatus('اتصال CHR تغییر کرد. دوباره فایل را انتخاب کنید.');
    return false;
  }

  function refreshFiles() {
    void runAction(async (session) => {
      const rows = await session.readFiles();
      if (!checkSession(session)) return;
      setFiles(rows);
      listingSession.current = session;
      setHasReadFiles(true);
      setArchive('');
      setConfirmation('');
      setStatus(rows.length ? 'فهرست فایل‌های بکاپ خوانده شد.' : 'فایل .backup روی CHR پیدا نشد.');
    });
  }

  function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const input = savePassword.current;
    const password = input?.value;
    if (!input || !password) return;
    void runAction(async (session) => {
      const name = 'exitflow-chr-' + new Date().toISOString().replace(/[:.]/g, '-');
      setStatus('در حال ساخت بکاپ روی CHR…');
      try {
        await session.save(name, password);
        if (!checkSession(session)) return;
        const rows = await session.readFiles();
        if (!checkSession(session)) return;
        if (!rows.includes(name + '.backup')) throw new Error('Backup not listed');
        setStatus(name + '.backup روی CHR ساخته شد. فایل را از WinBox دانلود کنید.');
      } finally {
        input.value = '';
      }
    });
  }

  function handleRestore(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const input = restorePassword.current;
    const password = input?.value ?? '';
    if (!archive || confirmation !== 'CONFIRM') {
      setStatus('فایل را انتخاب کنید و عبارت CONFIRM را کامل وارد کنید.');
      return;
    }
    const origin = listingSession.current;
    if (!origin || !checkSession(origin)) {
      setStatus('اتصال CHR تغییر کرد. دوباره فایل را انتخاب کنید.');
      return;
    }
    void runAction(async (session) => {
      const rows = await session.readFiles();
      if (!checkSession(session)) return;
      if (!rows.includes(archive)) {
        setStatus('فایل انتخاب‌شده دیگر روی CHR نیست.');
        return;
      }
      if (!window.confirm('تنظیمات فعلی CHR جایگزین و روتر راه‌اندازی مجدد شود؟')) return;
      if (!checkSession(session)) return;
      setStatus('در حال ارسال درخواست بازیابی به CHR…');
      try {
        await session.load(archive, password);
        if (checkSession(session)) setStatus('درخواست بازیابی پذیرفته شد. پس از راه‌اندازی مجدد، وضعیت CHR را بررسی کنید.');
      } catch {
        if (session.isCurrent()) setStatus('پاسخ بازیابی تأیید نشد. ممکن است روتر در حال راه‌اندازی مجدد باشد. پیش از تلاش دوباره وضعیت روتر را در WinBox بررسی کنید.');
      } finally {
        if (input) input.value = '';
        setConfirmation('');
      }
    }, origin);
  }

  return (
    <details>
      <summary>بکاپ تنظیمات خود CHR<Icon name="chevron" size={15} className="summary-chevron" /></summary>
      <p className="muted">بکاپ بومی شامل DHCP، مسیرها، فایروال و تونل‌های روتر است. برای انتقال فایل <bdi>.backup</bdi> بین CHR و کامپیوتر، از <bdi>Files</bdi> در WinBox استفاده کنید.</p>
      <div className="backup-grid">
        <article className="backup-card">
          <h3>ساخت بکاپ روی CHR</h3>
          <form onSubmit={handleSave}>
            <label>رمز فایل<input ref={savePassword} type="password" name="password" autoComplete="new-password" required /></label>
            <button type="submit" disabled={busy}>ساخت بکاپ رمزدار</button>
          </form>
        </article>
        <article className="backup-card">
          <h3>بازیابی CHR</h3>
          <p className="muted">روتر با تنظیمات فایل جایگزین و راه‌اندازی مجدد می‌شود. دسترسی مدیریت ممکن است تغییر کند.</p>
          <button type="button" disabled={busy} onClick={refreshFiles}>خواندن فایل‌های روتر</button>
          <form onSubmit={handleRestore}>
            <label>فایل روی CHR<select name="archive" required value={archive} onChange={(event) => setArchive(event.currentTarget.value)}>
              {hasReadFiles && <option value="">انتخاب فایل</option>}
              {files.map((name) => <option key={name} value={name}>{name}</option>)}
            </select></label>
            <label>رمز فایل<input ref={restorePassword} type="password" name="password" autoComplete="off" /></label>
            <label>عبارت <bdi>CONFIRM</bdi><input name="confirmation" dir="ltr" autoComplete="off" required value={confirmation} onChange={(event) => setConfirmation(event.currentTarget.value)} /></label>
            <button type="submit" className="danger" disabled={busy}>بازیابی و راه‌اندازی مجدد</button>
          </form>
        </article>
      </div>
      <p role="status">{status}</p>
    </details>
  );
}
