import { useQuery } from '@tanstack/react-query';
import { getDesktopUpdateStatus } from '../../shared/api/client';

export function DesktopVersion() {
  const enabled = window.exitflowDesktop === true;
  const { data, isPending, isError } = useQuery({
    queryKey: ['desktop-update', 'status'],
    queryFn: ({ signal }) => getDesktopUpdateStatus(signal),
    enabled,
    staleTime: Infinity,
    retry: false,
  });

  const label = isError
    ? 'نسخهٔ نصب‌شده در دسترس نیست'
    : data
      ? data.dashboard_version === data.installed_version
        ? `نسخهٔ نصب‌شده ${data.installed_version}`
        : `نسخهٔ نصب‌شده ${data.installed_version} · داشبورد ${data.dashboard_version}`
      : '';

  return <span id="desktopInstalledVersion" className="text-xs" hidden={!enabled || isPending}>{label}</span>;
}
