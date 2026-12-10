export const tabs = [
  { id: 'clients', label: 'کلاینت‌ها', panel: 'tabClients', countId: 'clientsTabCount' },
  { id: 'modems', label: 'مودم‌ها', panel: 'tabModems' },
  { id: 'chr', label: 'تنظیمات DHCP', panel: 'tabChr' },
  { id: 'wireguard', label: 'اینترفیس‌های مولواد', panel: 'tabWireguard', countId: 'wgTabCount' },
  { id: 'interfaces', label: 'WireGuard Interfaces', panel: 'tabInterfaces' },
  { id: 'nodes', label: 'Node Management', panel: 'tabNodes' },
  { id: 'serverAgents', label: 'مدیریت سرورها', panel: 'tabServerAgents' },
  { id: 'backup', label: 'پشتیبان‌گیری', panel: 'tabBackup' },
  { id: 'credentials', label: 'کلیدهای Mullvad', panel: 'tabCredentials', countId: 'credentialsTabCount' },
] as const;

export type TabId = (typeof tabs)[number]['id'];
