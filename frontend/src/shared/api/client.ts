export interface DesktopUpdateStatus {
  installed_version: string;
  dashboard_version: string;
  can_rollback: boolean;
}

export async function getDesktopUpdateStatus(signal: AbortSignal): Promise<DesktopUpdateStatus> {
  const response = await fetch('/dashboard/desktop-update/status', { signal, cache: 'no-store' });
  const result: unknown = await response.json();

  if (!response.ok) {
    const message = typeof result === 'object' && result !== null && 'error' in result
      ? String(result.error)
      : 'Desktop update status is unavailable';
    throw new Error(message);
  }

  if (typeof result !== 'object' || result === null || !('installed_version' in result)
      || !('dashboard_version' in result)) {
    throw new Error('Invalid desktop update status response');
  }

  return {
    installed_version: String(result.installed_version),
    dashboard_version: String(result.dashboard_version),
    can_rollback: 'can_rollback' in result && result.can_rollback === true,
  };
}
