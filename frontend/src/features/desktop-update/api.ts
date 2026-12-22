export interface UpdateCheck {
  mode: string;
  version: string;
  bytes: number;
  reason: string;
  auto_install: boolean;
}

export interface InstallerProgress {
  phase: 'idle' | 'downloading' | 'verifying' | 'ready' | 'installing' | 'error';
  downloaded_bytes: number;
  total_bytes: number;
  auto_install_supported: boolean;
  version?: string;
  error?: string;
}

async function updateRequest(path: string, version?: string, signal?: AbortSignal): Promise<unknown> {
  const response = await fetch('/dashboard/desktop-update/' + path, {
    cache: 'no-store',
    signal,
    ...(version === undefined ? {} : {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ version }),
    }),
  });
  const result: unknown = await response.json();
  if (!response.ok) {
    const error = result && typeof result === 'object' && 'error' in result ? String(result.error) : `HTTP ${response.status}`;
    throw new Error(error);
  }
  return result;
}

export async function checkDesktopUpdate(signal?: AbortSignal): Promise<UpdateCheck> {
  const result = await updateRequest('check', undefined, signal);
  if (!result || typeof result !== 'object' || !('mode' in result) || typeof result.mode !== 'string') {
    throw new Error('Invalid desktop update response');
  }
  const version = 'version' in result && typeof result.version === 'string' ? result.version : '';
  const bytes = 'bytes' in result && typeof result.bytes === 'number' ? result.bytes : 0;
  if (['current', 'incremental', 'installer'].includes(result.mode) && !version) {
    throw new Error('Missing desktop update version');
  }
  const reason = 'reason' in result && typeof result.reason === 'string' ? result.reason : '';
  return { mode: result.mode, version, bytes, reason, auto_install: 'auto_install' in result && result.auto_install === true };
}

function installerProgress(result: unknown): InstallerProgress {
  if (!result || typeof result !== 'object' || !('phase' in result)
      || !['idle', 'downloading', 'verifying', 'ready', 'installing', 'error'].includes(String(result.phase))
      || !('downloaded_bytes' in result) || typeof result.downloaded_bytes !== 'number' || !Number.isFinite(result.downloaded_bytes)
      || !('total_bytes' in result) || typeof result.total_bytes !== 'number' || !Number.isFinite(result.total_bytes)
      || result.downloaded_bytes < 0 || result.total_bytes < 0 || result.downloaded_bytes > result.total_bytes) {
    throw new Error('Invalid installer progress response');
  }
  return {
    phase: result.phase as InstallerProgress['phase'],
    downloaded_bytes: result.downloaded_bytes,
    total_bytes: result.total_bytes,
    auto_install_supported: 'auto_install_supported' in result && result.auto_install_supported === true,
    version: 'version' in result && typeof result.version === 'string' ? result.version : undefined,
    error: 'error' in result && typeof result.error === 'string' ? result.error : undefined,
  };
}

export async function getInstallerProgress(signal?: AbortSignal): Promise<InstallerProgress> {
  return installerProgress(await updateRequest('installer/progress', undefined, signal));
}

export async function startDesktopInstaller(version: string, install: boolean): Promise<InstallerProgress> {
  return installerProgress(await updateRequest(install ? 'installer/install' : 'installer/start', version));
}

export async function applyDesktopUpdate(version: string): Promise<void> {
  const servedVersion = window.exitflowDesktopVersion;
  try {
    await updateRequest('apply', version);
  } catch (error) {
    if (!(error instanceof Error) || error.message !== 'Confirm or roll back the active dashboard before another update') throw error;
    if (!servedVersion) throw new Error('داشبورد را دوباره بارگیری کنید و سپس به‌روزرسانی را تکرار کنید.');
    try {
      await confirmDesktopUpdate(servedVersion);
    } catch (confirmationError) {
      if (!(confirmationError instanceof Error) || confirmationError.message !== 'Dashboard version changed before confirmation') throw confirmationError;
      throw new Error('داشبورد در پنجرهٔ دیگری تغییر کرده است. این صفحه را دوباره بارگیری کنید و سپس به‌روزرسانی را تکرار کنید.');
    }
    await updateRequest('apply', version);
  }
}

export async function confirmDesktopUpdate(version: string): Promise<void> {
  await updateRequest('confirm', version);
}

export async function rollbackDesktopUpdate(): Promise<void> {
  await updateRequest('rollback', '');
}

export async function downloadDesktopInstaller(): Promise<void> {
  const response = await fetch('/dashboard/desktop-update/installer', { cache: 'no-store' });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const name = response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1];
  if (!name) throw new Error('نام فایل دریافت نشد.');
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
