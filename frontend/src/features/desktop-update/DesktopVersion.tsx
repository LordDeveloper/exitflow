import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef } from 'react';
import { getDesktopUpdateStatus } from '../../shared/api/client';
import { confirmDesktopUpdate } from './api';

export function DesktopVersion() {
  const enabled = window.exitflowDesktop === true;
  const mountedVersion = useRef<string | null>(null);
  const { data, isPending, isError } = useQuery({
    queryKey: ['desktop-update', 'status'],
    queryFn: ({ signal }) => getDesktopUpdateStatus(signal),
    enabled,
    staleTime: Infinity,
    retry: false,
  });
  useEffect(() => {
    if (!enabled || !window.exitflowDesktopVersion || mountedVersion.current !== null) return;
    mountedVersion.current = window.exitflowDesktopVersion;
    void confirmDesktopUpdate(mountedVersion.current).catch(() => {});
  }, [enabled]);

  const label = isError
    ? 'نسخهٔ نصب‌شده در دسترس نیست'
    : data
      ? data.dashboard_version === data.installed_version
        ? `نسخهٔ نصب‌شده ${data.installed_version}`
        : `نسخهٔ نصب‌شده ${data.installed_version} · داشبورد ${data.dashboard_version}`
      : '';

  return <span id="desktopInstalledVersion" className="text-xs" hidden={!enabled || isPending}>{label}</span>;
}
