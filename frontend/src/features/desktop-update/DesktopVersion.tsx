import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef } from 'react';
import { getDesktopUpdateStatus } from '../../shared/api/client';
import { confirmDesktopUpdate } from './api';

export function DesktopVersion() {
  const enabled = window.exitflowDesktop === true;
  const mountedVersion = useRef<string | null>(null);
  const { data, isError } = useQuery({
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

  const version = window.exitflowDesktopVersion || data?.dashboard_version;
  const title = data ? `نسخهٔ نصب‌شده ${data.installed_version} · داشبورد ${data.dashboard_version}`
    : isError ? 'نسخهٔ نصب‌شده در دسترس نیست' : undefined;

  return <span id="desktopInstalledVersion" className="text-xs" dir="ltr" title={title} hidden={!enabled}>
    {version ? `Exitflow v${version.replace(/^v/, '')}` : 'Exitflow'}
  </span>;
}
