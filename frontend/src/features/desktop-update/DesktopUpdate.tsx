import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { applyDesktopUpdate, checkDesktopUpdate, downloadDesktopInstaller, getInstallerProgress,
  rollbackDesktopUpdate, startDesktopInstaller, type InstallerProgress, type UpdateCheck } from './api';
import { getDesktopUpdateStatus } from '../../shared/api/client';
import { DesktopVersion } from './DesktopVersion';

const progressKey = ['desktop-update', 'installer-progress'];

function transferring(progress?: InstallerProgress) {
  return progress && ['downloading', 'verifying', 'installing'].includes(progress.phase);
}

function updateMessage(update?: UpdateCheck) {
  if (!update) return 'در حال بررسی نسخهٔ جدید…';
  if (update.mode === 'current') return `Exitflow به‌روز است (${update.version}).`;
  if (update.mode === 'incremental') {
    const size = new Intl.NumberFormat('fa-IR', { maximumFractionDigits: 1 }).format(update.bytes / 1024);
    return `نسخهٔ ${update.version} آماده است. حجم فایل‌های تغییرکرده ${size} کیلوبایت است.`;
  }
  if (update.mode === 'installer') {
    const reasons: Record<string, string> = {
      compatibility_algorithm_changed: 'نسخهٔ نصب‌شده از قرارداد قدیمی به‌روزرسانی استفاده می‌کند.',
      runtime_changed: 'اجزای اجرایی برنامه تغییر کرده‌اند.',
      installed_manifest_missing: 'اطلاعات نسخهٔ نصب‌شده در دسترس نیست.',
      release_manifest_missing: 'اطلاعات به‌روزرسانی داشبورد در دسترس نیست.',
      dashboard_asset_missing: 'فایل داشبورد این انتشار در دسترس نیست.',
    };
    const installation = update.auto_install
      ? 'با انتخاب نصب خودکار، برنامه پس از دانلود و بررسی فایل بسته می‌شود و بعد از نصب دوباره باز می‌شود.'
      : 'پس از دانلود و ذخیرهٔ نصب‌کننده، Exitflow را ببندید و بسته را نصب کنید.';
    return `نسخهٔ ${update.version} به نصب‌کنندهٔ جدید نیاز دارد. ${reasons[update.reason] || ''} ${installation}`;
  }
  return 'نسخهٔ جدید منتشر شده است؛ بستهٔ نصب هنوز در دسترس نیست.';
}

function DownloadProgress({ progress }: { progress?: InstallerProgress }) {
  if (!progress || progress.phase === 'idle') return null;
  if (progress.phase === 'error') return <div className="desktop-update-progress" role="alert">
    <span>دانلود یا نصب انجام نشد. {progress.error}</span>
  </div>;
  const percent = progress.total_bytes ? Math.floor(progress.downloaded_bytes / progress.total_bytes * 100) : undefined;
  const format = (bytes: number) => new Intl.NumberFormat('fa-IR', { maximumFractionDigits: 1 }).format(bytes / 1024 / 1024);
  const label = progress.phase === 'verifying' ? 'در حال بررسی صحت نصب‌کننده…'
    : progress.phase === 'installing' ? 'در حال اجرای نصب‌کننده؛ برنامه برای به‌روزرسانی بسته می‌شود…'
      : progress.phase === 'ready' ? 'دانلود و بررسی فایل کامل شد. نصب‌کننده آماده است.'
        : 'در حال دانلود نصب‌کننده…';
  return <div className="desktop-update-progress">
    <span role="status">{label}</span>
    <progress aria-label="پیشرفت دانلود نصب‌کننده" max={100} value={percent} dir="ltr" />
    {progress.total_bytes > 0 && <span>{percent}٪ · {format(progress.downloaded_bytes)} از {format(progress.total_bytes)} مگابایت</span>}
  </div>;
}

export function DesktopUpdate({ children }: {
  children: (controls: { updateButton: ReactNode; version: ReactNode }) => ReactNode;
}) {
  const enabled = window.exitflowDesktop === true;
  const client = useQueryClient();
  const dialog = useRef<HTMLDialogElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const pending = useRef(false);
  const mounted = useRef(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const installer = useQuery({
    queryKey: progressKey,
    queryFn: ({ signal }) => getInstallerProgress(signal),
    enabled,
    retry: false,
    refetchInterval: query => !query.state.error && transferring(query.state.data) ? 500 : false,
    refetchIntervalInBackground: true,
  });
  const downloading = Boolean(transferring(installer.data));
  const checking = useQuery({
    queryKey: ['desktop-update', 'check'],
    queryFn: ({ signal }) => checkDesktopUpdate(signal),
    enabled: enabled && !downloading && !busy && !installer.isPending,
    retry: false,
    staleTime: 15 * 60 * 1000,
    refetchInterval: 60 * 60 * 1000,
    refetchOnWindowFocus: false,
  });
  const installed = useQuery({
    queryKey: ['desktop-update', 'status'],
    queryFn: ({ signal }) => getDesktopUpdateStatus(signal),
    enabled,
    staleTime: Infinity,
    retry: false,
  });
  const update = checking.data;
  const blocked = busy || downloading || checking.isFetching;
  const available = Boolean(update && update.mode !== 'current');
  const ready = installer.data?.phase === 'ready' && installer.data.version === update?.version;
  const status = message || (installer.data?.phase === 'error' ? `دانلود یا نصب انجام نشد. ${installer.data.error || ''}`
    : checking.isError ? `بررسی به‌روزرسانی انجام نشد. ${checking.error.message}`
      : updateMessage(update));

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
      if (mounted.current) setMessage(failure + (error instanceof Error ? error.message : String(error)));
    } finally {
      pending.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  function open(source: HTMLButtonElement) {
    trigger.current = source;
    if (!dialog.current?.open) dialog.current?.showModal();
    if (installer.isError) void installer.refetch();
  }

  function startInstaller(install: boolean) {
    if (!update || blocked) return;
    setMessage('');
    void run(async () => {
      const progress = await startDesktopInstaller(update.version, install);
      client.setQueryData(progressKey, progress);
    }, 'آماده‌سازی نصب‌کننده انجام نشد. ');
  }

  function applyUpdate() {
    if (!update || blocked) return;
    setMessage('در حال دانلود و بررسی فایل‌ها…');
    void run(async () => { await applyDesktopUpdate(update.version); window.location.reload(); }, 'به‌روزرسانی اعمال نشد. ');
  }

  if (!enabled) return children({ updateButton: null, version: null });

  const updateButton = <button ref={button} type="button" id="desktopUpdateBtn" className="compact"
    onClick={event => open(event.currentTarget)}>
    {downloading ? 'مشاهدهٔ پیشرفت به‌روزرسانی' : 'به‌روزرسانی'}
  </button>;
  const version = <div className="desktop-version-info">
    <div className="desktop-version-label">
      <DesktopVersion />
      {available && <button type="button" id="desktopUpdateNotice" className="desktop-update-notice" disabled={blocked}
        onClick={event => {
          open(event.currentTarget);
          if (update?.mode === 'incremental') applyUpdate();
          else if (update?.mode === 'installer') startInstaller(update.auto_install);
        }}>بروزرسانی جدید در دسترس است!</button>}
    </div>
    <DownloadProgress progress={installer.data} />
  </div>;

  return <>
    {children({ updateButton, version })}
    {createPortal(<dialog ref={dialog} id="desktopUpdateDialog" aria-labelledby="desktopUpdateTitle"
      onCancel={event => { if (pending.current) event.preventDefault(); }} onClose={() => {
        const source = trigger.current || button.current;
        const menu = source?.closest('details');
        if (menu && !menu.open) menu.querySelector('summary')?.focus();
        else source?.focus();
      }}>
      <h3 id="desktopUpdateTitle">به‌روزرسانی Exitflow</h3>
      <p id="desktopUpdateStatus" role="status" aria-live="polite">{status}</p>
      <DownloadProgress progress={installer.data} />
      {installer.isError && <p role="alert">دریافت پیشرفت دانلود انجام نشد. <button type="button" className="compact"
        onClick={() => { void installer.refetch(); }}>تلاش دوباره</button></p>}
      <div className="desktop-update-actions">
        <button type="button" className="compact" disabled={blocked} onClick={() => {
          setMessage('');
          void checking.refetch();
        }}>بررسی دوباره</button>
        {installed.data?.can_rollback && <button type="button" disabled={blocked} onClick={() => {
          setMessage('در حال بازگردانی داشبورد…');
          void run(async () => { await rollbackDesktopUpdate(); window.location.reload(); }, 'بازگردانی انجام نشد. ');
        }}>بازگشت به داشبورد قبلی</button>}
        {update?.mode === 'incremental' && <button type="button" disabled={blocked} onClick={applyUpdate}>دانلود و اعمال</button>}
        {update?.mode === 'installer' && <>
          {update.auto_install && <button type="button" disabled={blocked} onClick={() => startInstaller(true)}>
            {ready ? 'نصب و راه‌اندازی مجدد' : 'دانلود و نصب خودکار'}
          </button>}
          <button type="button" disabled={blocked} onClick={() => {
            if (!ready) { startInstaller(false); return; }
            setMessage('در حال آماده‌سازی فایل برای ذخیره…');
            void run(async () => {
              await downloadDesktopInstaller();
              if (mounted.current) setMessage('نصب‌کننده برای ذخیره آماده شد. پس از ذخیره، Exitflow را ببندید و بسته را نصب کنید.');
            }, 'ذخیرهٔ نصب‌کننده انجام نشد. ');
          }}>{ready ? 'ذخیرهٔ نصب‌کننده' : 'دانلود نصب‌کننده'}</button>
        </>}
        <button type="button" className="compact" disabled={busy} onClick={() => dialog.current?.close()}>بستن</button>
      </div>
    </dialog>, document.body)}
  </>;
}
