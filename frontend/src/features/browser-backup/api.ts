const browserFields = {
  routerIp: 'mullvadDash.routerIp',
  username: 'mullvadDash.username',
  showWired: 'mullvadDash.showWired',
  groupByInterface: 'mullvadDash.groupByInterface',
} as const;

async function postBackup<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(`/dashboard/backup/${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const result: unknown = await response.json();
  if (!response.ok) {
    const message = typeof result === 'object' && result !== null && 'error' in result
      ? String(result.error)
      : 'خطا در سرور محلی';
    throw new Error(message);
  }
  if (typeof result !== 'object' || result === null) throw new Error('پاسخ سرور محلی نامعتبر است.');
  return result as T;
}

export async function exportBrowserBackup(): Promise<string> {
  const browser = Object.fromEntries(Object.entries(browserFields).flatMap(([name, key]) => {
    const value = localStorage.getItem(key);
    return value === null ? [] : [[name, value]];
  }));
  const result = await postBackup<{ archive?: unknown }>('export', { browser });
  if (typeof result.archive !== 'string') throw new Error('پاسخ سرور محلی نامعتبر است.');
  return result.archive;
}

export async function restoreBrowserBackup(archive: string): Promise<Record<string, string>> {
  const result = await postBackup<{ browser?: unknown }>('restore', { archive, confirmation: 'CONFIRM' });
  if (typeof result.browser !== 'object' || result.browser === null || Array.isArray(result.browser)) {
    throw new Error('پاسخ سرور محلی نامعتبر است.');
  }
  return result.browser as Record<string, string>;
}

export function applyBrowserBackup(browser: Record<string, string>) {
  for (const name of Object.keys(browserFields) as Array<keyof typeof browserFields>) {
    const value = browser[name];
    if (value !== undefined) localStorage.setItem(browserFields[name], value);
    else localStorage.removeItem(browserFields[name]);
  }
  localStorage.removeItem('mullvadDash.password');
  localStorage.removeItem('mullvadDash.loggedIn');
}
