import { Icon } from '../../shared/Icon';
import { useState, type FormEvent } from 'react';
import { applyBrowserBackup, exportBrowserBackup, restoreBrowserBackup } from './api';

const MAX_BACKUP_SIZE = 16 * 1024 * 1024;

function getErrorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'خطا در سرور محلی';
}

function readBackupFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.addEventListener('load', () => {
      const encoded = String(reader.result).split(',')[1];
      if (encoded) resolve(encoded);
      else reject(new Error('فایل بکاپ قابل خواندن نیست.'));
    });
    reader.addEventListener('error', () => reject(new Error('خواندن فایل بکاپ ناموفق بود.')));
    reader.readAsDataURL(file);
  });
}

function downloadBackup(archive: string) {
  const bytes = Uint8Array.from(atob(archive), (character) => character.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/gzip' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = `exitflow-${new Date().toISOString().replace(/[:.]/g, '-')}.json.gz`;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function BrowserBackup() {
  const [file, setFile] = useState<File | null>(null);
  const [confirmation, setConfirmation] = useState('');
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const canRestore = !busy && file !== null && confirmation === 'CONFIRM';

  async function handleDownload() {
    setBusy(true);
    setStatus('در حال ساخت بکاپ…');
    try {
      downloadBackup(await exportBrowserBackup());
      setStatus('فایل بکاپ آماده شد.');
    } catch (error) {
      setStatus(getErrorMessage(error));
    } finally {
      setBusy(false);
    }
  }

  async function handleRestore(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canRestore || !file) return;
    if (file.size > MAX_BACKUP_SIZE) {
      setStatus('حجم فایل بکاپ بیش از حد مجاز است.');
      return;
    }

    setBusy(true);
    setStatus('در حال بازیابی تنظیمات…');
    try {
      const browser = await restoreBrowserBackup(await readBackupFile(file));
      try {
        applyBrowserBackup(browser);
      } catch {
        setStatus('داده‌های پنل بازیابی شد، اما ذخیرهٔ ترجیحات مرورگر ممکن نبود. صفحه را تازه‌سازی کنید.');
        return;
      }
      window.location.reload();
    } catch (error) {
      setStatus(getErrorMessage(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h2>پشتیبان‌گیری Exitflow</h2>
      <div className="backup-grid">
        <article className="backup-card">
          <span className="backup-icon" aria-hidden="true"><Icon name="down" size={19} /></span>
          <h3>دانلود بکاپ</h3>
          <p className="muted">تنظیمات ذخیره‌شدهٔ پنل و کلیدهای Mullvad در فایل JSON فشرده قرار می‌گیرند. فایل را محرمانه نگه دارید.</p>
          <button type="button" disabled={busy} onClick={() => void handleDownload()}>دانلود <bdi>.json.gz</bdi></button>
        </article>
        <article className="backup-card">
          <span className="backup-icon" aria-hidden="true"><Icon name="up" size={19} /></span>
          <h3>بازیابی بکاپ</h3>
          <p className="muted">بازیابی، تنظیمات محلی فعلی پنل را با محتوای فایل جایگزین می‌کند.</p>
          <form onSubmit={(event) => void handleRestore(event)}>
            <label>فایل بکاپ<input type="file" accept=".gz,application/gzip" required disabled={busy} onChange={(event) => setFile(event.currentTarget.files?.[0] ?? null)} /></label>
            <label>عبارت <bdi>CONFIRM</bdi> را وارد کنید
              <input dir="ltr" autoComplete="off" required disabled={busy} value={confirmation} onChange={(event) => setConfirmation(event.currentTarget.value)} />
            </label>
            <button type="submit" className="danger" disabled={!canRestore}>بازیابی تنظیمات</button>
          </form>
        </article>
      </div>
      <p role="status">{status}</p>
    </>
  );
}
