export interface UpdateCheck {
  mode: string;
  version: string;
  bytes: number;
  reason: string;
}

async function updateRequest(path: string, version?: string): Promise<unknown> {
  const response = await fetch('/dashboard/desktop-update/' + path, {
    cache: 'no-store',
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

export async function checkDesktopUpdate(): Promise<UpdateCheck> {
  const result = await updateRequest('check');
  if (!result || typeof result !== 'object' || !('mode' in result) || typeof result.mode !== 'string') {
    throw new Error('Invalid desktop update response');
  }
  const version = 'version' in result && typeof result.version === 'string' ? result.version : '';
  const bytes = 'bytes' in result && typeof result.bytes === 'number' ? result.bytes : 0;
  if (['current', 'incremental', 'installer'].includes(result.mode) && !version) {
    throw new Error('Missing desktop update version');
  }
  const reason = 'reason' in result && typeof result.reason === 'string' ? result.reason : '';
  return { mode: result.mode, version, bytes, reason };
}

export async function applyDesktopUpdate(version: string): Promise<void> {
  await updateRequest('apply', version);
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
