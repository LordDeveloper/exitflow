import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { applyDesktopUpdate, checkDesktopUpdate, downloadDesktopInstaller, rollbackDesktopUpdate, type UpdateCheck } from './api';
import { getDesktopUpdateStatus } from '../../shared/api/client';

export function DesktopUpdate() {
  const dialog = useRef<HTMLDialogElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const pending = useRef(false);
  const mounted = useRef(true);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const [update, setUpdate] = useState<UpdateCheck | null>(null);
  const [canRollback, setCanRollback] = useState(false);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function run(action: () => Promise<void>, failure: string) {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    try {
      await action();
    } catch (error) {
      if (mounted.current) setStatus(failure + (error instanceof Error ? error.message : String(error)));
    } finally {
      pending.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  function open() {
    if (pending.current) return;
    setUpdate(null);
    setStatus('در حال بررسی نسخهٔ جدید…');
    dialog.current?.showModal();
    void run(async () => {
      const installed = await getDesktopUpdateStatus(new AbortController().signal);
      if (mounted.current) setCanRollback(installed.can_rollback);
      const result = await checkDesktopUpdate();
      if (!mounted.current) return;
      setUpdate(result);
      if (result.mode === 'current') {
        setStatus('Exitflow به‌روز است (' + result.version + ').');
      } else if (result.mode === 'incremental') {
        const size = new Intl.NumberFormat('fa-IR', { maximumFractionDigits: 1 }).format(result.bytes / 1024);
        setStatus(`نسخهٔ ${result.version} آماده است. حجم فایل‌های تغییرکرده ${size} کیلوبایت است.`);
      } else if (result.mode === 'installer') {
        const reasons: Record<string, string> = {
          compatibility_algorithm_changed: 'نسخهٔ نصب‌شده از قرارداد قدیمی به‌روزرسانی استفاده می‌کند.',
          runtime_changed: 'اجزای اجرایی برنامه تغییر کرده‌اند.',
          installed_manifest_missing: 'اطلاعات نسخهٔ نصب‌شده در دسترس نیست.',
          release_manifest_missing: 'اطلاعات به‌روزرسانی داشبورد در دسترس نیست.',
          dashboard_asset_missing: 'فایل داشبورد این انتشار در دسترس نیست.',
        };
        setStatus(`نسخهٔ ${result.version} به نصب‌کنندهٔ جدید نیاز دارد. ${reasons[result.reason] || result.reason} آن را از همین پنجره دانلود کن، سپس Exitflow را ببند و بسته را نصب کن.`);
      } else {
        setStatus('بستهٔ نصب این نسخه هنوز منتشر نشده است.');
      }
    }, 'بررسی به‌روزرسانی انجام نشد. ');
  }

  if (!window.exitflowDesktop) return null;

  return <>
    <button ref={button} type="button" id="desktopUpdateBtn" className="compact" disabled={busy} onClick={open}>به‌روزرسانی</button>
    {createPortal(<dialog ref={dialog} id="desktopUpdateDialog" aria-labelledby="desktopUpdateTitle"
      onCancel={event => { if (pending.current) event.preventDefault(); }} onClose={() => {
        const menu = button.current?.closest('details');
        if (menu && !menu.open) menu.querySelector('summary')?.focus();
        else button.current?.focus();
      }}>
      <h3 id="desktopUpdateTitle">به‌روزرسانی Exitflow</h3>
      <p id="desktopUpdateStatus" role="status" aria-live="polite">{status}</p>
      <div className="desktop-update-actions">
        {canRollback && <button type="button" disabled={busy} onClick={() => {
          setStatus('در حال بازگردانی داشبورد…');
          void run(async () => { await rollbackDesktopUpdate(); window.location.reload(); }, 'بازگردانی انجام نشد. ');
        }}>بازگشت به داشبورد قبلی</button>}
        {update?.mode === 'incremental' && <button type="button" disabled={busy} onClick={() => {
          setStatus('در حال دانلود و بررسی فایل‌ها…');
          void run(async () => { await applyDesktopUpdate(update.version); window.location.reload(); }, 'به‌روزرسانی اعمال نشد. ');
        }}>دانلود و اعمال</button>}
        {update?.mode === 'installer' && <button type="button" disabled={busy} onClick={() => {
          setStatus('در حال دانلود نصب‌کننده…');
          void run(async () => {
            await downloadDesktopInstaller();
            if (mounted.current) setStatus('دانلود آماده شد. بعد از ذخیره، Exitflow را ببند و بسته را نصب کن.');
          }, 'دانلود نصب‌کننده انجام نشد. ');
        }}>دانلود نصب‌کننده</button>}
        <button type="button" className="compact" disabled={busy} onClick={() => dialog.current?.close()}>بستن</button>
      </div>
    </dialog>, document.body)}
  </>;
}
