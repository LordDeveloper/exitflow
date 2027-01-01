import type { InterfacesSnapshot } from '../frontend/src/features/interfaces/types';
import { SharedFeedback } from '../frontend/src/shared/feedback/SharedFeedback';
import { feedback } from '../frontend/src/shared/feedback/store.js';
import { playConnectionSound } from '../frontend/src/shared/feedback/connection-sound';
import { createClientNotifications } from '../frontend/src/features/devices/monitoring/notifications.js';
import { ModemsPanel } from '../frontend/src/features/network/NetworkPanels';
import type { NetworkSnapshot } from '../frontend/src/features/network/types';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { InterfacesPanel } from '../frontend/src/features/interfaces/InterfacesPanel';
import { SstpEditor } from '../frontend/src/features/sstp/SstpEditor';
import { LoginCard, SessionHeader } from '../frontend/src/features/session/SessionShell';
import { applyDesktopUpdate, getInstallerProgress, rollbackDesktopUpdate } from '../frontend/src/features/desktop-update/api';
import { TunnelCreateDialog } from '../frontend/src/features/server-agents/TunnelCreateDialog';
import type { TunnelController } from '../frontend/src/features/server-agents/tunnel-types';
import { register as registerNavigation } from '../frontend/src/features/navigation/runtime.js';
import { NodeManagement } from '../frontend/src/features/server-agents/NodeManagement';
import { createServerRegistry } from '../frontend/src/features/server-agents/registry.js';
import { ExistingNodesDialog, type ExistingNode } from '../frontend/src/features/server-agents/ExistingNodesDialog';
import { ServerAgentsPanel } from '../frontend/src/features/server-agents/ServerAgentsPanel';
import type { AgentInventory, AgentParent, AgentServerUpdate } from '../frontend/src/features/server-agents/types';
import { themeRegressions } from './theme-regressions';

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
const container = document.getElementById('test-root')!;
const root = createRoot(container);
function check(value: unknown, message: string): asserts value {
  if (!value) throw new Error(message);
}
const input = (name: string) => document.querySelector<HTMLInputElement>(`[name="${name}"]`)!;
const results: string[] = [];

async function modemCards() {
  const previous = window.exitflowNetwork;
  const snapshot: NetworkSnapshot = {
    session: 1, connected: true, busy: false, status: '', modemStatus: '', addStatus: '', empty: '',
    lan: { iface: 'ether3', address: '10.0.0.1/24', count: 10, egress: '', dns: [], exists: true },
    modems: Array.from({ length: 5 }, (_, index) => ({
      key: String(index), name: 'Modem ' + index, gateway: '192.168.1.1', address: '192.168.1.2',
      port: 'ether' + index, subnet: '192.168.1.0/24', down: index === 4, enabled: index !== 4, selected: index === 0, dhcpEgress: false,
      seen: true, download: '5 B/s', upload: '2 B/s', rateNote: '',
      trafficStatus: index === 0 ? 'online' : 'upload-only',
      clients: index === 0 ? [{ ip: '10.0.0.2', name: 'Desktop client' }] : [],
      interfaces: index === 0 ? ['exit-peer'] : [],
    })),
  };
  const actions: unknown[][] = [];
  window.exitflowNetwork = { ...previous, getSnapshot: () => snapshot, action: async (...args) => {
    actions.push(args);
    return true;
  } } as NonNullable<typeof window.exitflowNetwork>;
  try {
    await act(async () => root.render(<ModemsPanel />));
    const cards = [...container.querySelectorAll('.client-card')];
    check(cards.length === 5 && cards[0]?.querySelector('[data-traffic-status=online]')
      && cards[1]?.textContent?.includes('بدون اینترنت') && cards[0]?.textContent?.includes('5 B/s'), 'Modem traffic and status are shown');
    const enable = cards[4]?.querySelector<HTMLButtonElement>('button[aria-label="فعال کردن مودم"]');
    check(enable?.getAttribute('aria-pressed') === 'false', 'Disabled modem has an unpressed power toggle');
    await act(async () => enable?.click());
    check(JSON.stringify(actions) === JSON.stringify([['toggle', 1, '4']]), 'Power toggle targets only the selected modem');
    const modem = cards[0]!;
    check([...modem.querySelectorAll('.modem-attachments strong')].map(item => item.textContent).join(',') === '1,1'
      && !modem.textContent?.includes('Desktop client') && !modem.textContent?.includes('exit-peer'),
      'Modem cards show counts without names');
    results.push('Modem cards show traffic status and attachment counts');
  } finally {
    await act(async () => root.render(null));
    window.exitflowNetwork = previous;
  }
}

async function interfaces() {
  const cards = [
    { id: '*A', name: 'new-wg', isNew: true, serverPeerId: 'ef12345678', serverNode: false, nodeOnlyPeer: true },
    { id: '*B', name: 'legacy-wg', isNew: false },
    { id: '*C', name: 'mv-wg-de-test', isNew: true, serverExitId: 'ef12345679', serverNode: true },
    { id: '*D', name: 'disabled-wg', isNew: false, disabled: true },
    { id: '*E', name: 'mv-wg-unmanaged', isNew: true },
    { id: '*F', name: 'chr-peer', isNew: true, serverExitId: 'ef12345680', serverPeerId: 'ef12345680',
      serverParentExitId: 'efparent01', serverNode: false, nodeOnlyPeer: false },
    { id: '*G', name: 'server-node', isNew: true, serverExitId: 'ef12345681', serverNode: true },
  ].map(card => ({ ...card, dns: card.name === 'legacy-wg' ? { ips: ['172.31.253.11', '172.31.253.12'] } : {},
    dnsConfigurable: card.name === 'legacy-wg', dnsActiveIps: ['172.31.253.12'], modem: '', state: 'ready' }));
  const snapshot = { session: 1, connected: true, cards, modems: [], busy: false };
  const exports: [number, string][] = [];
  const downloads: { filename: string; url: string }[] = [];
  const content = '[Interface]\nPrivateKey = test-key\nAddress = 10.0.0.2/32\n';
  let qrContent = content;
  let holdExport = false;
  let finishExport: (value: { filename: string; content: string }) => void = () => {};
  let failExport = false;
  const dnsSaves: [number, { enabled: boolean; addresses: string[] }][] = [];
  let needsContainer = false;
  const setupActions: string[] = [];

  const onDownload = (event: MouseEvent) => {
    if (event.target instanceof HTMLAnchorElement && event.target.download) {
      event.preventDefault();
      downloads.push({ filename: event.target.download, url: event.target.href });
    }
  };
  document.addEventListener('click', onDownload);
  Object.assign(window, { exitflowInterfaces: {
    snapshot: async () => snapshot,
    release() {},
    dnsSettings: async (session: number, name: string) => {
      check(session === 1 && name === 'legacy-wg', 'DNS settings read the selected interface and session');
      return { token: 42, created: true, enabled: true, addresses: ['172.31.253.11', '172.31.253.12'] };
    },
    saveDnsSettings: async (token: number, settings: { enabled: boolean; addresses: string[] }, action?: string) => {
      if (needsContainer) {
        if (!action) return { stage: 'package' };
        setupActions.push(action);
        return { stage: 'package-reboot' };
      }
      dnsSaves.push([token, settings]);
    },
    exportConfig: async (session: number, name: string) => {
      exports.push([session, name]);
      if (failExport) throw new Error('WireGuard private key is unavailable.');
      if (holdExport) return new Promise<{ filename: string; content: string }>(resolve => { finishExport = resolve; });
      return { filename: name + '.conf', content: qrContent };
    },
  } });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(['wireguard-interfaces'], snapshot);
  await act(async () => root.render(<QueryClientProvider client={client}><InterfacesPanel /></QueryClientProvider>));
  check(document.querySelectorAll('article.client-card').length === 3, 'Mullvad, server nodes, and node-only peers stay out of normal WireGuard cards');
  for (const card of cards) {
    const article = [...document.querySelectorAll('article.client-card')].find(node => node.querySelector('strong')?.textContent === card.name)!;
    if (card.serverNode || card.nodeOnlyPeer || card.name.startsWith('mv-wg-')) { check(!article, 'Managed interfaces stay outside normal cards'); continue; }
    check(Boolean(article), `Real CHR interface remains visible: ${card.name}`);
    check(article.getAttribute('data-presence') === (card.disabled ? 'off' : 'on'),
      `Interface background follows its enabled state: ${card.name}`);
    check(!article.querySelector('button[data-icon="peers"]'), `Peer management stays in the Nodes panel: ${card.name}`);
    const download = article.querySelector<HTMLButtonElement>('footer button[data-icon="download"]');
    check(download && !download.disabled && download.title === 'دانلود', `Download is available even for disabled interfaces: ${card.name}`);
    const qr = article.querySelector<HTMLButtonElement>('footer button[data-icon="qr"]');
    check(qr && !qr.disabled,
      `QR export is available even for disabled interfaces: ${card.name}`);
  }
  const dnsCard = container.querySelector('.ui-dns-card')!;
  const dnsAddresses = [...dnsCard.querySelectorAll<HTMLButtonElement>('.ui-dns-address')];
  const modem = dnsCard.closest('article')!.querySelector('.uplink-modem')!;
  check(dnsAddresses.length === 2 && dnsCard.classList.contains('relay-metric-wide')
    && Boolean(dnsCard.compareDocumentPosition(modem) & Node.DOCUMENT_POSITION_FOLLOWING),
    'Both DNS addresses share one full-width card above the modem controls');
  check(dnsAddresses.map(button => button.textContent).join(' ') === '172.31.253.11 172.31.253.12',
    'The merged DNS card displays the addresses without slot labels');
  check(dnsCard.closest('article')?.querySelector('header .badge-ok')?.textContent === 'DNS در حال استفاده',
    'Active DNS is shown in the card header');
  check(dnsAddresses[0].dataset.active === undefined && dnsAddresses[1].dataset.active === 'true',
    'Only the DNS address with observed traffic has active styling');
  await act(async () => container.querySelector<HTMLButtonElement>('footer button[data-icon="dns"]')!.click());
  const dnsDialog = document.querySelector<HTMLDialogElement>('dialog[open]')!;
  check(dnsDialog.querySelector('input[role="switch"][name="enabled"] + .switch-ui'),
    'The DNS dialog uses the shared compact switch');
  const primary = dnsDialog.querySelector<HTMLInputElement>('input[name="primary"]')!;
  check(dnsDialog.open && primary.value === '172.31.253.11', 'DNS footer action opens the saved settings');
  primary.value = '172.31.253.13';
  await act(async () => dnsDialog.querySelector<HTMLInputElement>('input[name=enabled]')!.click());
  await act(async () => dnsDialog.querySelector('form')!.requestSubmit());
  check(JSON.stringify(dnsSaves) === JSON.stringify([[42, { enabled: false, addresses: ['172.31.253.13', '172.31.253.12'] }]]) && !dnsDialog.open,
    'Saving DNS submits the edited values for the opened interface and closes the modal');
  needsContainer = true;
  await act(async () => container.querySelector<HTMLButtonElement>('footer button[data-icon="dns"]')!.click());
  const setupDialog = document.querySelector<HTMLDialogElement>('dialog[open]')!;
  await act(async () => setupDialog.querySelector('form')!.requestSubmit());
  const install = [...setupDialog.querySelectorAll('button')].find(button => button.textContent === 'نصب بسته و راه‌اندازی مجدد')!;
  check(install && !setupActions.length, 'DNS presents package installation and restart in its existing modal before taking action');
  await act(async () => install.click());
  check(setupActions.join(',') === 'package' && setupDialog.textContent?.includes('در انتظار راه‌اندازی مجدد'),
    'The confirmed action shows the automatic restart waiting state');
  await act(async () => [...setupDialog.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
  needsContainer = false;
  await act(async () => container.querySelector<HTMLButtonElement>('button[aria-label="دانلود disabled-wg"]')!.click());
  check(JSON.stringify(exports) === JSON.stringify([[1, 'disabled-wg']]), 'Download captures the selected interface and router session');
  check(downloads[0]?.filename === 'disabled-wg.conf' && await (await fetch(downloads[0].url)).text() === content,
    'Download saves the exact exported configuration as a conf file');
  check(!document.querySelector('a[download]'), 'Temporary download links are removed');
  const qrButton = container.querySelector<HTMLButtonElement>('button[aria-label="QR Code disabled-wg"]')!;
  qrButton.focus();
  await act(async () => qrButton.click());
  const qrDialog = document.querySelector<HTMLDialogElement>('.interface-qr-dialog')!;
  check(qrDialog?.open && qrDialog.textContent?.includes('disabled-wg'), 'QR button opens a modal for the selected interface');
  const qrSvg = qrDialog.querySelector('svg[role="img"]');
  check(qrSvg?.querySelector('path')?.getAttribute('d')?.length && qrSvg.querySelector('rect')?.getAttribute('fill') === '#fff'
    && exports.at(-1)?.join(':') === '1:disabled-wg', 'QR is generated from the selected interface configuration with a white background');
  check(!qrDialog.textContent?.includes('test-key') && !qrDialog.querySelector('img, iframe'),
    'QR rendering does not expose raw keys or load a remote image');
  await act(async () => qrDialog.dispatchEvent(new Event('cancel', { cancelable: true })));
  check(!document.querySelector('.interface-qr-dialog') && document.activeElement === qrButton,
    'Escape closes the QR modal and restores focus to its trigger');
  await act(async () => qrButton.click());
  await act(async () => document.querySelector<HTMLDialogElement>('.interface-qr-dialog')!.click());
  check(!document.querySelector('.interface-qr-dialog'), 'Clicking the backdrop closes the QR modal');
  qrContent = 'x'.repeat(4000);
  await act(async () => qrButton.click());
  check(document.querySelector('.interface-qr-dialog [role="alert"]')?.textContent?.includes('too large')
    && !document.querySelector('.interface-qr-dialog svg[role="img"]'), 'Oversized configurations show an error instead of an invalid QR');
  await act(async () => document.querySelector<HTMLButtonElement>('.interface-qr-dialog button')!.click());
  qrContent = content;
  holdExport = true;
  await act(async () => qrButton.click());
  check(document.querySelector('.interface-qr-dialog [role="status"]'), 'The QR modal shows loading while the configuration is fetched');
  await act(async () => window.dispatchEvent(new CustomEvent('exitflow:interfaces', { detail: { ...snapshot, session: 2 } })));
  check(!document.querySelector('.interface-qr-dialog'), 'Changing routers closes the QR modal');
  await act(async () => finishExport({ filename: 'disabled-wg.conf', content }));
  check(!document.querySelector('.interface-qr-dialog'), 'Late configuration results cannot reopen a closed QR modal');
  holdExport = false;
  await act(async () => window.dispatchEvent(new CustomEvent('exitflow:interfaces', { detail: snapshot })));
  failExport = true;
  await act(async () => qrButton.click());
  check(document.querySelector('.interface-qr-dialog [role="alert"]')?.textContent?.includes('private key is unavailable')
    && !document.querySelector('.interface-qr-dialog svg[role="img"]'), 'Export failures show an error without a QR code');
  await act(async () => document.querySelector<HTMLButtonElement>('.interface-qr-dialog button')!.click());
  await act(async () => container.querySelector<HTMLButtonElement>('button[aria-label="دانلود legacy-wg"]')!.click());
  check(downloads.length === 1 && container.textContent?.includes('WireGuard private key is unavailable.'),
    'Failed export shows an error without downloading an incomplete file');
  document.removeEventListener('click', onDownload);
  check(!document.getElementById('wireguard-new-panel'), 'Managed peer panel is removed from legacy interfaces');
  await act(async () => root.render(null));
  client.clear();
  results.push('WireGuard cards retain CHR egress and leave peer management in Nodes');
}

async function sstp() {
  for (const editing of [false, true]) {
    const data = { id: editing ? 'ef-sstp-123456abcdef' : '', version: '7.25.2', sni: true,
      uplinks: ['ether1'], cas: [], choices: [{ uplink: 'ether1', gateway: '192.168.1.1', distance: 1 }],
      values: { name: editing ? 'sstp-a' : 'sstp-3', gateway: editing ? '192.168.1.254' : '192.168.1.1',
        uplink: 'ether1', mtu: editing ? '1400' : '1460', dns: editing ? '9.9.9.9' : '1.1.1.1', fallback: editing } };
    await act(async () => root.render(<SstpEditor key={String(editing)} data={data} busy={false} status="" close={() => {}} save={async () => {}} />));
    check(document.getElementById('sstpEditor')!.hasAttribute('open'), 'SSTP editor opens');
    check(input('name').value === data.values.name && input('name').readOnly === editing, 'SSTP name and edit protection');
    check(input('password').required === !editing, 'SSTP password is required only for creation');
    check(input('gateway').value === data.values.gateway, 'Saved gateway is preserved');
    check(input('mtu').value === data.values.mtu && input('dns').value === data.values.dns, 'Saved MTU and DNS are preserved');
    check(input('fallback').checked === editing, 'Fallback is preserved');
    check(!document.querySelector('details')!.open, 'Advanced settings start closed');
    const select = document.querySelector<HTMLSelectElement>('[name="uplink"]')!;
    await act(async () => { select.value = 'ether1'; select.dispatchEvent(new Event('change', { bubbles: true })); });
    check(input('gateway').value === '192.168.1.1', 'Changing uplink recalculates gateway');
  }
  await act(async () => root.render(null));
  results.push('SSTP editor defaults, saved values, password requirements and path selection');
}

async function desktopUpdate() {
  const originalFetch = window.fetch;
  const originalSession = window.exitflowSession;
  const calls: { url: string; body: string; method: string }[] = [];
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const session = { authenticated: true, username: 'admin', busy: false, status: '', error: false,
    heal: '', healWarning: false, poll: '', routerMeta: '', loginRevision: 0 };
  Object.assign(window, { exitflowDesktop: true, exitflowDesktopVersion: '1.0.0',
    exitflowSession: { getSnapshot: () => session, getLogin: () => ({ router: "", username: "", password: "" }), logout() {} } });
  let applyAttempts = 0;
  let staleConfirmation = false;
  let progress = { phase: 'idle', downloaded_bytes: 0, total_bytes: 0, auto_install_supported: true, version: '3.0.0' };
  window.fetch = async (url, options) => {
    calls.push({ url: String(url), body: String(options?.body || ''), method: options?.method || 'GET' });
    if (String(url).endsWith('/apply') && ++applyAttempts === 1) {
      return Response.json({ error: 'Confirm or roll back the active dashboard before another update' }, { status: 400 });
    }
    if (String(url).endsWith('/confirm') && staleConfirmation) {
      return Response.json({ error: 'Dashboard version changed before confirmation' }, { status: 400 });
    }
    if (String(url).endsWith('/installer/install') || String(url).endsWith('/installer/start')) {
      progress = { ...progress, phase: 'downloading', downloaded_bytes: 1024, total_bytes: 4096 };
    }
    const data = String(url).includes('/installer/') ? progress : String(url).endsWith('/status')
      ? { installed_version: '0.9.0', dashboard_version: '2.0.0', can_rollback: true }
      : String(url).endsWith('/check')
        ? { mode: 'installer', version: '3.0.0', reason: 'runtime_changed', auto_install: true } : {};
    return new Response(JSON.stringify(data), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  try {
    session.authenticated = false;
    await act(async () => root.render(<LoginCard />));
    check(![...container.querySelectorAll('button')].some(button => button.textContent?.includes('مدیریت سرورها')),
      'The login card has no link to server management');
    session.authenticated = true;
    await act(async () => root.render(<QueryClientProvider client={client}><SessionHeader /></QueryClientProvider>));
    check(calls.some(call => call.url.endsWith('/confirm') && JSON.parse(call.body).version === '1.0.0'), 'Mount confirms the served page identity');
    check(!calls.some(call => call.url.endsWith('/confirm') && JSON.parse(call.body).version === '2.0.0'), 'Stale page never confirms a later status version');
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 30)); });
    check(calls.some(call => call.url.endsWith('/check')), 'Updates are checked automatically on mount');
    const menu = document.getElementById('accountMenu') as HTMLDetailsElement;
    const notice = document.getElementById('desktopUpdateNotice') as HTMLButtonElement;
    check(document.getElementById('desktopInstalledVersion')?.textContent?.trim() === 'Exitflow v1.0.0', 'Account version shows the mounted dashboard identity');
    check(notice?.textContent === 'بروزرسانی جدید در دسترس است!', 'Account version is followed by the update notice');
    check(!menu.contains(notice) && notice.closest('#userBar'), 'Version notice stays next to the collapsed profile menu');
    check(menu.querySelector('.account-actions #desktopUpdateBtn'), 'Update button belongs to the profile dropdown');
    check(!container.querySelector('.desktop-update-strip'), 'Separate top update banner is removed');
    check(!calls.some(call => call.url.endsWith('/installer/install')), 'Detection alone never starts installation');
    await act(async () => { menu.querySelector('summary')!.click(); await new Promise(resolve => setTimeout(resolve, 10)); });
    check(menu.open, 'Clicking the account name opens the profile menu');
    await act(async () => document.getElementById('desktopUpdateBtn')!.click());
    const dialog = document.getElementById('desktopUpdateDialog')!;
    check(dialog.textContent?.includes('اجزای اجرایی برنامه تغییر کرده‌اند.'), 'Installer fallback explains the concrete reason');
    check([...dialog.querySelectorAll('button')].some(button => button.textContent === 'بازگشت به داشبورد قبلی'), 'Previous dashboard rollback is exposed');
    const install = [...dialog.querySelectorAll('button')].find(button => button.textContent?.includes('دانلود و نصب خودکار'))!;
    check(install, 'Supported Windows builds expose automatic installation');
    await act(async () => {
      dialog.querySelector<HTMLButtonElement>('.desktop-update-actions > button:last-child')!.click();
      await new Promise(resolve => setTimeout(resolve, 20));
    });
    check(document.activeElement === menu.querySelector('summary'), 'Closing update details returns focus to the collapsed account menu');
    await act(async () => notice.click());
    check(dialog.hasAttribute('open'), 'Clicking the notice opens update progress');
    check(calls.some(call => call.url.endsWith('/installer/install') && call.method === 'POST' && JSON.parse(call.body).version === '3.0.0'), 'Installation requires explicit POST for the checked version');
    check(dialog.querySelector('progress')?.value === 25, 'Progress shows actual downloaded bytes');
    check(install.disabled, 'Repeated installer actions are disabled while downloading');
    await act(async () => { dialog.querySelector<HTMLButtonElement>('.desktop-update-actions > button:last-child')!.click(); });
    check(!dialog.hasAttribute('open') && container.querySelector('progress')?.value === 25, 'Download progress remains visible after closing the dialog');
    await act(async () => {
      client.setQueryData(['desktop-update', 'installer-progress'], { ...progress, phase: 'verifying', downloaded_bytes: 4096 });
      await new Promise(resolve => setTimeout(resolve, 10));
    });
    check(container.textContent?.includes('در حال بررسی صحت نصب‌کننده'), 'Verification is distinct from download completion');
    await act(async () => {
      client.setQueryData(['desktop-update', 'installer-progress'], { ...progress, phase: 'error', error: 'Download interrupted' });
      await new Promise(resolve => setTimeout(resolve, 10));
      document.getElementById('desktopUpdateBtn')!.click();
    });
    check(dialog.textContent?.includes('Download interrupted'), 'Download errors are visible and allow retry');
    check(!install.disabled, 'Failed downloads can be retried');
    await act(async () => {
      client.setQueryData(['desktop-update', 'installer-progress'], { ...progress, phase: 'ready', downloaded_bytes: 4096 });
      await new Promise(resolve => setTimeout(resolve, 10));
    });
    check([...dialog.querySelectorAll('button')].some(button => button.textContent === 'ذخیرهٔ نصب‌کننده'), 'Verified download can be saved for manual installation');
    await rollbackDesktopUpdate();
    check(calls.some(call => call.url.endsWith('/rollback') && call.method === 'POST'), 'Rollback uses the POST transport');
    progress = { ...progress, downloaded_bytes: 5000 };
    let invalidRejected = false;
    try { await getInstallerProgress(); } catch { invalidRejected = true; }
    check(invalidRejected, 'Malformed progress cannot display a false completion');
    await act(async () => {
      client.setQueryData(['desktop-update', 'check'], { mode: 'current', version: '1.0.0', bytes: 0, reason: '', auto_install: false });
      await new Promise(resolve => setTimeout(resolve, 10));
    });
    check(!document.getElementById('desktopUpdateNotice'), 'Current version has no update notice');
    check(document.getElementById('desktopInstalledVersion')?.textContent?.includes('Exitflow v1.0.0'), 'App version remains visible when up to date');
    const beforeRecovery = calls.length;
    await applyDesktopUpdate('v3.0.0');
    check(calls.slice(beforeRecovery).map(call => call.url.split('/').at(-1)).join(',') === 'apply,confirm,apply'
      && JSON.parse(calls[beforeRecovery + 1].body).version === '1.0.0',
      'A pending dashboard is confirmed using the served version, then apply retries once');
    applyAttempts = 0;
    staleConfirmation = true;
    const beforeStale = calls.length;
    let staleMessage = '';
    try { await applyDesktopUpdate('v3.0.0'); } catch (error) { staleMessage = (error as Error).message; }
    check(staleMessage.includes('دوباره بارگیری') && calls.length === beforeStale + 2,
      'A stale page prompts a reload without confirming or retrying for a newer version');
    results.push('Profile update menu/version, clickable update notice, verified progress, retry and rollback');
  } finally {
    await act(async () => root.render(null));
    client.clear(); window.fetch = originalFetch; window.exitflowSession = originalSession;
    delete window.exitflowDesktop; delete window.exitflowDesktopVersion;
  }
}

async function tunnelCreation() {
  const submissions: Record<string, string>[] = [];
  const addresses = [
    { address: '203.0.113.9', interface: 'eth0', interfaces: ['eth0'], needsEndpoint: false },
    { address: '203.0.113.10', interface: 'eth1', interfaces: ['eth1'], needsEndpoint: false },
  ];
  let current = true;
  const controller: TunnelController = {
    protocol: 'wireguard', targetName: '', selected: 'server-a',
    servers: [{ id: 'server-a', label: 'Server', host: 'agent.example', port: 8443 }],
    isCurrent: () => current, getState: () => ({ locked: false, nodeId: '' }),
    paths: async () => ({ uplinks: [], choices: [] }),
    addresses: async () => ({ addresses, hint: 'Select a peer egress IP', total: 2, available: 2, used: 0 }),
    create: async values => { submissions.push(values); return false; },
    close() { current = false; }, abandon() {},
  };
  try {
    await act(async () => root.render(<TunnelCreateDialog />));
    await act(async () => window.dispatchEvent(new CustomEvent('exitflow:tunnel-open', { detail: controller })));
    const form = document.getElementById('tunnelCreateForm') as HTMLFormElement;
    const submit = form.querySelector<HTMLButtonElement>('[type="submit"]')!;
    check(!form.elements.namedItem('address'), 'Server interfaces have no outbound IP field');
    check(!form.querySelector('.tunnel-capacity'), 'Peer capacity is excluded from interface creation');
    check(!submit.disabled, 'Interface creation is enabled without an outbound IP');
    const optimization = form.querySelector<HTMLFieldSetElement>('fieldset:has([name="mss_enabled"])')!;
    const mssInput = optimization.querySelector<HTMLInputElement>('input[type="number"]')!;
    const switches = optimization.querySelectorAll<HTMLInputElement>('input[type="checkbox"]');
    check(switches[0]?.checked && !switches[1]?.checked && mssInput.value === '1240',
      'New WireGuard nodes default to MSS 1240 with QUIC allowed');
    await act(async () => switches[1]!.click());
    await act(async () => switches[0]!.click());
    check(mssInput.disabled && switches[1]?.checked, 'Disabling MSS disables its value input independently of QUIC');
    await act(async () => form.requestSubmit());
    check(!Object.hasOwn(submissions[0]!, 'address'), 'Interface submission omits outbound allocation');
    check(submissions[0]?.mss_enabled === 'false' && submissions[0]?.mss_value === '1240'
      && submissions[0]?.block_quic === 'true', 'Submission preserves disabled MSS value and independent QUIC flag');
    await act(async () => switches[0]!.click());
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(mssInput, '535');
      mssInput.dispatchEvent(new Event('input', { bubbles: true }));
    });
    check(!mssInput.checkValidity(), 'MSS values below the backend range fail browser validation');
    await act(async () => switches[0]!.click());
    await act(async () => form.requestSubmit());
    check(submissions.at(-1)?.mss_enabled === 'false' && submissions.at(-1)?.mss_value === '1240',
      'Disabling MSS after invalid input restores the last valid value and permits independent changes');
    await act(async () => switches[0]!.click());
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(mssInput, '1300');
      mssInput.dispatchEvent(new Event('input', { bubbles: true }));
      switches[1]!.click();
    });
    await act(async () => form.requestSubmit());
    check(submissions.at(-1)?.mss_value === '1300' && submissions.at(-1)?.block_quic === 'false',
      'Custom MSS and disabled QUIC are submitted independently');
    check(form.querySelectorAll('[name="endpoint"]').length === 1, 'Interface endpoint override has a single input');
    await act(async () => [...form.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
    current = true;
    await act(async () => window.dispatchEvent(new CustomEvent('exitflow:tunnel-open', {
      detail: { ...controller, targetName: 'Node', targetId: 'efparent01', targetKind: 'agent-interface' },
    })));
    const peerForm = document.getElementById('tunnelCreateForm') as HTMLFormElement;
    check(!peerForm.elements.namedItem('mss_enabled'), 'Peer creation does not expose parent network settings');
    const picker = peerForm.querySelector<HTMLButtonElement>('.tunnel-address-picker .peer-picker-btn')!;
    const peerSubmit = peerForm.querySelector<HTMLButtonElement>('[type="submit"]')!;
    check(peerSubmit.disabled && !peerForm.querySelector('input[type="radio"]'), 'Peer creation requires a searchable IP selection');
    await act(async () => picker.click());
    const search = peerForm.querySelector<HTMLInputElement>('.peer-picker-search')!;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(search, 'eth1');
      search.dispatchEvent(new Event('input', { bubbles: true }));
    });
    const choices = peerForm.querySelectorAll<HTMLButtonElement>('.peer-option');
    check(choices.length === 1 && choices[0]?.textContent?.includes('203.0.113.10'), 'Search filters Peers by host interface');
    await act(async () => choices[0]!.click());
    check(!peerSubmit.disabled && picker.textContent?.includes('203.0.113.10'), 'Selecting an IP enables Peer creation');
    check(document.querySelector<HTMLDialogElement>('#tunnelCreateDialog')?.matches(':modal'), 'Selecting an IP keeps the modal open');
    await act(async () => peerForm.requestSubmit());
    check(submissions.at(-1)?.address === '1' && submissions.at(-1)?.allowed_mode === 'internet',
      'Peer submission carries the selected IP and defaults to full IPv4 traffic');
    const allowed = peerForm.querySelector<HTMLButtonElement>('[aria-label="مقصدهای مجاز CHR"]')!;
    await act(async () => allowed.click());
    check(allowed.getAttribute('aria-expanded') === 'true', 'Allowed destinations stay open inside the dialog');
    await act(async () => [...peerForm.querySelectorAll<HTMLButtonElement>('.peer-option')]
      .find(button => button.textContent === 'فقط آدرس تونلی نود (/32)')!.click());
    await act(async () => peerForm.requestSubmit());
    check(submissions.at(-1)?.allowed_mode === 'node', 'Allowed destinations can be changed inside the modal');
    await act(async () => [...peerForm.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
    current = true;
    await act(async () => window.dispatchEvent(new CustomEvent('exitflow:tunnel-open', {
      detail: { ...controller, targetName: 'Node', targetId: 'ef12345678', targetKind: 'agent-interface', customAddress: true,
        addresses: async () => ({ addresses: [], hint: '', total: 0, available: 0, used: 0 }) },
    })));
    const customForm = document.getElementById('tunnelCreateForm') as HTMLFormElement;
    const customInput = customForm.elements.namedItem('custom_address') as HTMLInputElement;
    const customSubmit = customForm.querySelector<HTMLButtonElement>('[type="submit"]')!;
    check(customInput && !customForm.elements.namedItem('address') && customSubmit.disabled,
      'Custom peer mode accepts an IP field even when the server has no free listed addresses');
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(customInput, '203.0.113.25');
      customInput.dispatchEvent(new Event('input', { bubbles: true }));
    });
    check(!customSubmit.disabled, 'Entering a custom IPv4 enables peer creation');
    await act(async () => customForm.requestSubmit());
    check(submissions.at(-1)?.custom_address === '203.0.113.25' && !Object.hasOwn(submissions.at(-1)!, 'address'),
      'Custom peer submission carries its IPv4 without an inventory slot index');
    await act(async () => [...customForm.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
    current = true;
    await act(async () => window.dispatchEvent(new CustomEvent('exitflow:tunnel-open', {
      detail: { ...controller, protocol: 'sstp', serverNode: true },
    })));
    const sstpNode = document.getElementById('tunnelCreateForm') as HTMLFormElement;
    check(!sstpNode.elements.namedItem('mss_enabled'), 'SSTP nodes do not expose WireGuard network settings');
    check(sstpNode.closest('dialog')?.matches(':modal') && sstpNode.textContent?.includes('SSTP'), 'SSTP node creation uses the same modal');
    check(!sstpNode.elements.namedItem('address') && !sstpNode.elements.namedItem('gateway'),
      'SSTP node creation does not allocate a peer IP or select a CHR route');
    await act(async () => sstpNode.requestSubmit());
    check(!Object.hasOwn(submissions.at(-1)!, 'address'), 'SSTP node form submits without an IP allocation');
    await act(async () => [...sstpNode.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
    current = true;
    await act(async () => window.dispatchEvent(new CustomEvent('exitflow:tunnel-open', {
      detail: { ...controller, protocol: 'sstp', serverNode: false, targetKind: 'agent-interface', targetId: 'ef12345678' },
    })));
    const sstpPeer = document.getElementById('tunnelCreateForm') as HTMLFormElement;
    check(sstpPeer.elements.namedItem('address') && !sstpPeer.elements.namedItem('gateway') && !sstpPeer.elements.namedItem('uplink'),
      'Managed SSTP peer form leaves modem selection to the peer card');
    results.push('Server interface creation without egress allocation and persistent per-peer IP selection');
  } finally {
    await act(async () => root.render(null));
  }
}

async function bulkPeerProgress() {
  const addresses = ['203.0.113.8', '203.0.113.9'].map(address => ({
    address, interface: 'eth0', interfaces: ['eth0'], needsEndpoint: false,
  }));
  const items = addresses.map(row => ({ ...row, state: 'done' as const, message: '' }));
  const controller = {
    bulk: true, targetId: 'ef00000001', targetName: 'Node A', selected: 'server-a',
    isCurrent: () => true, bulkStatus: () => [], close() {},
    addresses: async () => ({ addresses }),
    createAll: async (progress: (rows: typeof items) => void) => { progress(items); return items; },
  } as TunnelController;
  try {
    await act(async () => root.render(<TunnelCreateDialog />));
    await act(async () => window.dispatchEvent(new CustomEvent('exitflow:tunnel-open', { detail: controller })));
    const modal = container.querySelector<HTMLDialogElement>('.bulk-peer-dialog')!;
    check(modal.matches(':modal') && modal.querySelectorAll('li').length === 2, 'Bulk Peer modal previews all free addresses');
    const start = modal.querySelector<HTMLButtonElement>('.interface-edit-actions .success')!;
    await act(async () => start.click());
    check(modal.querySelector('progress')?.value === 2 && modal.querySelectorAll('[data-state="done"]').length === 2, 'Bulk progress reports each configured Peer');
    results.push('Bulk Peer modal previews free addresses and shows completed Peer progress');
  } finally { await act(async () => root.render(null)); }
}

async function existingNodePicker() {
  const serverA = { id: 'a', label: 'Server A', host: 'a.example', port: 8443 };
  const serverB = { id: 'b', label: 'Server B', host: 'b.example', port: 8443 };
  const base: ExistingNode = { id: 'ef00000001', label: 'Amsterdam', kind: 'interface', protocol: 'wireguard',
    address: '', interface: 'wg-main', endpoint: '203.0.113.1', port: 51820, enabled: true, active: true,
    server: serverA, peers: [], capacity: 8 };
  const nodes = [base, { ...base, id: 'ef00000002', label: 'Berlin' }, { ...base, label: 'London', server: serverB }];
  let added: ExistingNode[] = [];
  let closed = false;
  const render = () => root.render(<ExistingNodesDialog nodes={nodes} disabled={false} close={() => { closed = true; }}
    add={selection => { added = selection; }} createNew={() => { throw new Error('Unexpected creation'); }} />);
  try {
    await act(async () => render());
    let picker = container.querySelector<HTMLDialogElement>('.existing-nodes-dialog')!;
    check(picker.matches(':modal') && picker.querySelectorAll('.existing-node-group').length === 2,
      'Existing nodes are grouped by server in a native modal');
    check(picker.querySelector<HTMLButtonElement>('[type="submit"]')!.disabled, 'Import requires at least one selection');
    await act(async () => picker.querySelector<HTMLInputElement>('input[type="checkbox"]')!.click());
    const search = picker.querySelector<HTMLInputElement>('input[type="search"]')!;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(search, 'b.example');
      search.dispatchEvent(new Event('input', { bubbles: true }));
    });
    check(picker.querySelectorAll('.existing-node-option').length === 1 && picker.textContent?.includes('London'),
      'Search filters by server address');
    await act(async () => picker.querySelector<HTMLInputElement>('input[type="checkbox"]')!.click());
    await act(async () => picker.querySelector('form')!.requestSubmit());
    check(added.length === 2 && added[0]?.server.id === 'a' && added[1]?.server.id === 'b',
      'Multi-select preserves hidden selections and distinguishes equal node IDs on different servers');
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(search, 'no-match');
      search.dispatchEvent(new Event('input', { bubbles: true }));
    });
    check(!picker.querySelector('.existing-node-option') && picker.textContent?.includes('پیدا نشد'), 'Empty search has a local empty state');
    await act(async () => picker.querySelector<HTMLButtonElement>('[aria-label="بستن انتخاب نودها"]')!.click());
    check(closed, 'Cancel closes the picker without importing another node');
    await act(async () => root.render(null));
    added = [];
    await act(async () => render());
    picker = container.querySelector<HTMLDialogElement>('.existing-nodes-dialog')!;
    check(!picker.querySelector('input:checked'), 'Reopening starts with no stale selections');
    await act(async () => picker.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')[1]!.click());
    await act(async () => picker.querySelector('form')!.requestSubmit());
    check(added.length === 1 && added[0]?.id === 'ef00000002', 'A single selected node can be imported independently');
    results.push('Existing node picker supports single/multiple selection, server groups, search and cancellation');
  } finally { await act(async () => root.render(null)); }
}

async function previousNodeMigration() {
  const originalServers = window.exitflowServers;
  const originalInterfaces = window.exitflowInterfaces;
  const values = new Map<string, string>();
  const storage = { getItem: (key: string) => values.get(key) ?? null, setItem: (key: string, value: string) => { values.set(key, value); } };
  const servers = ['a', 'b', 'c'].map(id => ({ id, label: `Server ${id}`, host: `${id}.example`, port: 8443 }));
  const parent: AgentParent = { id: 'ef00000001', label: 'Previous node', kind: 'interface', protocol: 'wireguard',
    address: '', interface: 'eth0', endpoint: '203.0.113.1', port: 51820, active: true, enabled: true };
  const peer = { id: 'ef00000002', parent_id: parent.id, label: 'Previous peer', kind: 'peer', protocol: 'wireguard',
    address: '203.0.113.2', interface: 'eth0', active: true, enabled: true };
  const makeBridge = () => createServerRegistry({ ownerStorage: storage, localDashboard: async (_area: string, payload?: { id: string }) => {
    if (!payload) return { servers };
    return { exits: [parent, ...(payload.id === 'c' ? [] : [{ ...peer, dashboard_owned: payload.id === 'a' }])] };
  } }).bridge;
  const snapshot = { session: 8, connected: true, busy: false, pingAllBusy: false, status: '', modems: [], cards: [] } as InterfacesSnapshot;
  window.exitflowInterfaces = { ...originalInterfaces, snapshot: () => snapshot, refresh: async () => {
    snapshot.cards = [{ serverId: 'b', serverPeerId: peer.id, serverParentExitId: parent.id, serverExitId: peer.id }] as InterfacesSnapshot['cards'];
    window.dispatchEvent(new CustomEvent('exitflow:interfaces', { detail: { ...snapshot } }));
    return true;
  } };
  window.exitflowServers = makeBridge();
  try {
    await act(async () => root.render(<NodeManagement />));
    check(window.exitflowServers.hasNode('a', parent.id) && window.exitflowServers.hasNode('b', parent.id),
      'Pre-update nodes recover from dashboard-owned peers and legacy RouterOS links');
    check(!window.exitflowServers.hasNode('c', parent.id) && container.querySelectorAll('.node-card').length === 2,
      'Migration keeps unrelated server nodes hidden');
    await act(async () => window.exitflowServers.forgetNode('b', parent.id));
    check(!window.exitflowServers.hasNode('b', parent.id) && container.querySelectorAll('.node-card').length === 1,
      'A stale router link cannot restore an explicitly forgotten node');
    await act(async () => root.render(null));
    window.exitflowServers = makeBridge();
    await act(async () => root.render(<NodeManagement />));
    check(!window.exitflowServers.hasNode('b', parent.id), 'Forgotten nodes remain forgotten after profile reload');
    await act(async () => window.exitflowServers.addNode('b', parent.id));
    check(container.querySelectorAll('.node-card').length === 2, 'The node picker can explicitly add a forgotten node again');
    results.push('Pre-update node migration restores owned/linked nodes and preserves explicit removals across reloads');
  } finally {
    await act(async () => root.render(null));
    window.exitflowServers = originalServers;
    window.exitflowInterfaces = originalInterfaces;
  }
}

async function agentNodeLifecycle() {
  const originalFeedback = window.exitflowFeedback;
  const originalServers = window.exitflowServers;
  const originalInterfaces = window.exitflowInterfaces;
  const servers = [
    { id: 'server-a', label: 'Server A', host: 'a.example', port: 8443 },
    { id: 'server-b', label: 'Server B', host: 'b.example', port: 8443 },
  ];
  const parent: AgentParent = { id: 'ef12345678', label: 'Node A', kind: 'interface', protocol: 'wireguard',
    address: '', interface: 'ef12345678', endpoint: '203.0.113.1', port: 51820, enabled: true, active: true };
  const peer = { id: 'ef87654321', parent_id: parent.id, label: 'Peer A', kind: 'peer' as const,
    protocol: 'wireguard' as const, address: '203.0.113.9', interface: 'eth0', remote: '10.0.0.2',
    endpoint: parent.endpoint, endpoint_port: parent.port, allowed_mode: 'internet' as const, enabled: true, active: true };
  const inventory = (label: string): AgentInventory => ({ host: 'agent.example', exits: [{ ...parent, label },
      { ...peer, dashboard_owned: label.startsWith('Node B') || label === 'Node with unlinked peer' },
      ...(label === 'Node A' ? [{ ...peer, id: 'ef00000042', label: 'Peer from another dashboard' }] : [])],
    peer_slots: [{ parent_id: parent.id, address: peer.address, available: false },
      { parent_id: parent.id, address: '203.0.113.10', available: true }] });
  let request: Record<string, unknown> | undefined;
  const removed: string[] = [];
  const savedNodes = new Set<string>();
  const forgotten: string[] = [];
  const groupCalls: string[] = [];
  const confirmations: string[] = [];
  let confirmBatch = true;
  let failBulk = false;
  let bulkWait: Promise<void> | null = null;
  window.exitflowFeedback = { ...originalFeedback, toast: () => {}, confirm: async (message) => {
    confirmations.push(message);
    return confirmBatch;
  } } as typeof window.exitflowFeedback;
  let load: (id: string) => Promise<AgentInventory> = async id => inventory(id === 'server-a' ? 'Node A' : 'Node B');
  window.exitflowServers = { ...originalServers, getServers: () => servers,
    hasNode: (server, id) => savedNodes.has(server + ':' + id),
    recoverNodes() {},
    addNode: (server, id) => { savedNodes.add(server + ':' + id); window.dispatchEvent(new Event('exitflow:servers-update')); },
    forgetNode: (server, id) => { savedNodes.delete(server + ':' + id); forgotten.push(server + ':' + id); },
    read: async () => { window.dispatchEvent(new Event('exitflow:servers-update')); }, inventory: id => load(id),
    request: async (id, fields) => {
      request = fields;
      if (fields.id === parent.id && ['start', 'stop', 'restart'].includes(String(fields.action))) {
        parent.enabled = parent.active = fields.action !== 'stop';
        parent.node_suspended = fields.action === 'stop';
      }
      if (fields.action === 'remove') removed.push(id + ':' + fields.id);
      if (fields.action === 'bulk-remove') {
        if (bulkWait) await bulkWait;
        if (failBulk) throw new Error('Bulk deletion failed');
        for (const peer of fields.ids as string[]) removed.push(id + ':' + peer);
        return { removed_ids: fields.ids };
      }
    } };
  const routerSnapshot: InterfacesSnapshot = { session: 1, connected: true, busy: false, pingAllBusy: false, status: '', cards: [], modems: [] };
  let peerInterface: string | undefined;
  window.exitflowInterfaces = { ...originalInterfaces,
    snapshot: () => routerSnapshot,
    refresh: async () => {
      routerSnapshot.cards = [{
        id: '*1', name: 'ef87654321', serverId: servers[0]!.id, serverHost: 'old.example', serverPort: 9443,
        serverPeerId: peer.id, serverParentExitId: parent.id, handshake: '10s', online: true, clientCount: 3, mullvadCount: 2,
        dnsConfigurable: true, dns: { ips: ['172.31.253.1'] }, dnsActiveIps: ['172.31.253.1'],
        publicIp: '203.0.113.20', modem: 'smart', modemName: 'UTEL #2', modemNote: 'Diagnostic modem note', test: 'Traffic diagnostic detail',
      }] as InterfacesSnapshot['cards'];
      window.dispatchEvent(new CustomEvent('exitflow:interfaces', { detail: { ...routerSnapshot } }));
      return true;
    },
    action: async (action, _session, name) => { groupCalls.push(action + ':' + name); },
    removeNodePeerExits: async (_session, names, onRemoved) => {
      for (const name of names) { groupCalls.push('remove:' + name); onRemoved(name); }
    },
    pingNodePeers: async (_session, peers, progress) => {
      request = { action: 'pingAll', peers };
      progress(0, peers.length);
      progress(peers.length, peers.length);
    },
    manageAgentPeer: async (_session, _server, _parent, id, action, name) => {
      request = { id, action };
      peerInterface = name;
    } };
  try {
    await act(async () => root.render(<NodeManagement />));
    check(!document.querySelector('.node-card'), 'Server nodes stay hidden before explicit import');
    await act(async () => container.querySelector<HTMLButtonElement>('.relay-board-head button')!.click());
    let picker = container.querySelector<HTMLDialogElement>('.existing-nodes-dialog')!;
    check(picker.matches(':modal') && picker.querySelectorAll('input[type="checkbox"]').length === 2,
      'Creating opens a node picker with only nodes not already added');
    await act(async () => [...picker.querySelectorAll('button')].find(button => button.textContent === 'ساخت نود جدید')!.click());
    check(savedNodes.size === 0 && groupCalls.at(-1)?.startsWith('createTunnel:'), 'Choosing a new node does not import existing nodes');
    groupCalls.length = 0;
    await act(async () => container.querySelector<HTMLButtonElement>('.relay-board-head button')!.click());
    picker = container.querySelector<HTMLDialogElement>('.existing-nodes-dialog')!;
    await act(async () => [...picker.querySelectorAll('button')].find(button => button.textContent === 'انتخاب همه')!.click());
    await act(async () => picker.querySelector('form')!.requestSubmit());
    check(savedNodes.size === 2 && !groupCalls.length, 'Selected nodes are imported without creating new ones');
    check(document.querySelectorAll('.node-card').length === 2, 'Equal node IDs on different servers remain separate');
    check([...container.querySelectorAll('.node-card')].every(card => card.getAttribute('data-presence') === 'on'),
      'Enabled WireGuard node cards expose the active background state');
    parent.enabled = false;
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    check([...container.querySelectorAll('.node-card')].every(card => card.getAttribute('data-presence') === 'off'),
      'Disabled WireGuard node cards expose the inactive background state even before runtime activity changes');
    parent.enabled = true;
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    parent.last_error = 'wg-quick failed: Interface configuration is unavailable';
    parent.last_error_at = 1700000000;
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    check(container.querySelector('.node-last-error')?.textContent?.includes(parent.last_error)
      && container.querySelector('.node-last-error time'), 'Node cards show the latest failure with its timestamp');
    let nodeFooter = container.querySelector<HTMLElement>('.node-actions')!;
    check(nodeFooter.querySelector('[data-icon="restart"] svg') && nodeFooter.querySelector('[data-icon="power"] svg'),
      'Node lifecycle controls reuse the existing icon footer');
    await act(async () => nodeFooter.querySelector<HTMLButtonElement>('[data-icon="power"]')!.click());
    check(request?.action === 'stop' && request.id === parent.id, 'Stop icon targets the selected server node');
    nodeFooter = container.querySelector<HTMLElement>('.node-actions')!;
    await act(async () => nodeFooter.querySelector<HTMLButtonElement>('[data-icon="start"]')!.click());
    check(String(request?.action) === 'start', 'A manually stopped node exposes its start icon');
    await act(async () => container.querySelector<HTMLButtonElement>('.node-actions [data-icon="restart"]')!.click());
    check(String(request?.action) === 'restart' && request?.id === parent.id, 'Restart icon restarts the server node');
    const openNodeEditor = async () => {
      await act(async () => container.querySelector<HTMLButtonElement>('.node-actions button[aria-label^="ویرایش"]')!.click());
      return container.querySelector<HTMLDialogElement>('[aria-labelledby="nodeEditTitle"]')!;
    };
    let nodeEditor = await openNodeEditor();
    check(nodeEditor.querySelector<HTMLFieldSetElement>('fieldset')?.disabled,
      'Older Agent node settings are disabled with an upgrade notice');
    await act(async () => [...nodeEditor.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
    parent.wg_optimization = true;
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    nodeEditor = await openNodeEditor();
    check(!nodeEditor.querySelector<HTMLInputElement>('input[type="checkbox"]')?.checked
      && nodeEditor.querySelector<HTMLInputElement>('input[name="mss_value"][type="number"]')?.disabled,
      'Existing nodes with absent settings preserve disabled optimization');
    await act(async () => [...nodeEditor.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
    Object.assign(parent, { mss_enabled: true, mss_value: 1380, block_quic: false });
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    nodeEditor = await openNodeEditor();
    const savedMss = nodeEditor.querySelector<HTMLInputElement>('input[type="number"][name="mss_value"]')!;
    const nodeSwitches = nodeEditor.querySelectorAll<HTMLInputElement>('input[type="checkbox"]');
    check(savedMss.value === '1380' && nodeSwitches[0]?.checked && !nodeSwitches[1]?.checked,
      'Editing loads the actual persisted optimization settings');
    await act(async () => nodeSwitches[1]!.click());
    await act(async () => nodeEditor.querySelector('form')!.requestSubmit());
    check(request?.action === 'update' && request.block_quic === true && !Object.hasOwn(request, 'mss_enabled'),
      'Editing submits only the changed optimization setting');
    Object.assign(parent, { optimization_profile: null, mss_value: 1240 });
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    nodeEditor = await openNodeEditor();
    const profileButton = () => nodeEditor.querySelector<HTMLButtonElement>('[aria-label="پروفایل بهینه‌سازی"]')!;
    const selectProfile = async (text: string) => {
      await act(async () => profileButton().click());
      const option = [...nodeEditor.querySelectorAll<HTMLButtonElement>('[role="listbox"] button')]
        .find(button => button.textContent?.includes(text))!;
      await act(async () => option.click());
    };
    const previousRequest = request;
    await selectProfile('Xbox و بازی آنلاین');
    let nodeFields = new FormData(nodeEditor.querySelector('form')!);
    check(nodeFields.get('mss_value') === '1240' && nodeFields.get('block_quic') === 'false' && request === previousRequest,
      'Xbox profile stages node settings without sending a request');
    await act(async () => nodeEditor.querySelector('form')!.requestSubmit());
    const xboxRequest = request as Record<string, unknown> | undefined;
    check(xboxRequest?.optimization_profile === 'xbox' && !Object.hasOwn(xboxRequest, 'mss_value'),
      'Saving Xbox stores its identity even though Balanced uses identical rules');
    parent.optimization_profile = 'xbox';
    parent.service_active = false;

    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    const refreshedCard = container.querySelector('.node-card')!;
    check(refreshedCard.querySelector('.badge')?.textContent === 'فعال'
      && refreshedCard.textContent?.includes('متوقفسرویس systemd')
      && refreshedCard.textContent?.includes('Xbox و بازی آنلاین')
      && refreshedCard.textContent?.includes('1240TCP MSS'),
      'The card distinguishes link and service state and displays the saved optimization');
    nodeEditor = await openNodeEditor();
    check(profileButton().textContent?.includes('Xbox و بازی آنلاین'), 'Reopening shows the profile saved on the Agent');
    await act(async () => [...nodeEditor.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
    parent.optimization_profile = null;
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    nodeEditor = await openNodeEditor();
    await selectProfile('تست سرعت مستقیم');
    nodeFields = new FormData(nodeEditor.querySelector('form')!);
    check(nodeFields.get('mss_enabled') === 'false', 'Direct speed profile disables MSS limiting');
    await selectProfile('مسیر با MTU پایین');
    await act(async () => nodeEditor.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')[1]!.click());
    check(profileButton().textContent?.includes('سفارشی'), 'Manual changes select the custom profile');
    await selectProfile('مسیر با MTU پایین');
    await act(async () => nodeEditor.querySelector('form')!.requestSubmit());
    const profileRequest = request as Record<string, unknown> | undefined;
    check(profileRequest?.mss_value === 1200 && profileRequest.optimization_profile === 'lowMtu' && !Object.hasOwn(profileRequest, 'tcp_bbr'),
      'Saving the low MTU profile updates node MSS independently of host TCP');
    Object.assign(parent, { tcp_bbr: false, tcp_mtu_probing: 0 });
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    nodeEditor = await openNodeEditor();
    const hostTcp = nodeEditor.querySelector<HTMLFieldSetElement>('fieldset:has([name="tcp_bbr"])')!;
    await act(async () => hostTcp.querySelector<HTMLInputElement>('input[type="checkbox"]')!.click());
    const mtuMode = hostTcp.querySelector<HTMLSelectElement>('select[name="tcp_mtu_probing"]')!;
    mtuMode.value = '2';
    await act(async () => nodeEditor.querySelector('form')!.requestSubmit());
    const hostRequest = request as Record<string, unknown> | undefined;
    check(hostRequest?.tcp_bbr === true && hostRequest.tcp_mtu_probing === 2 && !Object.hasOwn(hostRequest, 'label'),
      'Host TCP changes are applied separately from WireGuard node settings');
    await act(async () => root.render(<NodeManagement view="interfaces" />));
    let allPeers = [...container.querySelectorAll('#tabNodeInterfaces .node-peer-card')];
    check(allPeers.length === 2 && allPeers[0]?.querySelector('.peer-node-badge')?.textContent?.includes('Node A')
      && allPeers[1]?.querySelector('.peer-node-badge')?.textContent?.includes('Node B'),
      'The global WireGuard tab labels every Peer with its own node');
    check(allPeers[0]?.getAttribute('data-presence') === 'on' && allPeers[1]?.getAttribute('data-presence') === 'missing',
      'Linked enabled peers use the active background and missing peers remain neutral');
    check(allPeers[0]?.textContent?.includes('3کلاینت‌ها') && allPeers[0]?.textContent?.includes('2اینترفیس‌های Mullvad'),
      'Peer cards show client and Mullvad interface counts');
    check(allPeers[0]?.textContent?.includes('203.0.113.20IP خروجی') &&
      allPeers[0]?.textContent?.includes('10.0.0.2آدرس آیپی') && allPeers[1]?.textContent?.includes('203.0.113.9IP خروجی'),
      'Peer cards show cached public IP, compact tunnel address and saved allocation before a probe');
    check(allPeers[0]?.querySelector('footer button[data-icon="dns"]') &&
      allPeers[0]?.querySelector('.ui-dns-address[data-active="true"]')?.textContent?.includes('172.31.253.1') &&
      !allPeers[1]?.querySelector('footer button[data-icon="dns"]') &&
      allPeers[0]?.querySelector('.uplink-dns + .uplink-modem'),
      'Only the linked internet peer shows the DNS configuration action and active DNS metric');
    const endpointCards = [...allPeers[0]!.querySelectorAll('.relay-metrics > div')];
    check(endpointCards.some(metric => metric.textContent === '203.0.113.1Endpoint')
      && endpointCards.some(metric => metric.textContent === '51820پورت Endpoint'),
      'The interface shows endpoint host and port in separate metric cards');
    check([...container.querySelectorAll('#tabNodeInterfaces button')].some(button =>
      button.textContent?.includes('راه‌اندازی مجدد همگانی')), 'Bulk restart is present in the interfaces toolbar');
    check(allPeers[0]?.textContent?.includes('UTEL #2مودم متصل'), 'Smart Peer cards show the resolved modem name');
    check(!allPeers[0]?.textContent?.includes('Traffic diagnostic detail')
      && !allPeers[0]?.textContent?.includes('مودم خروجی CHR'), 'Peer cards leave test details to toasts and use the shorter modem label');
    const filters = container.querySelector('#tabNodeInterfaces .client-filters')!;
    const search = filters.querySelector<HTMLInputElement>('input[type=search]')!;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(search, 'Node A 203.0.113.20');
      search.dispatchEvent(new Event('input', { bubbles: true }));
    });
    check(container.querySelectorAll('#tabNodeInterfaces .node-peer-card').length === 1,
      'WireGuard search combines node name and public IP');
    const statusFilter = filters.querySelector<HTMLSelectElement>('select')!;
    await act(async () => {
      statusFilter.value = 'unlinked';
      statusFilter.dispatchEvent(new Event('change', { bubbles: true }));
    });
    check(container.querySelectorAll('#tabNodeInterfaces .node-peer-card').length === 0,
      'WireGuard search and status filter combine');
    await act(async () => filters.querySelector('button')!.click());
    check(container.querySelectorAll('#tabNodeInterfaces .node-peer-card').length === 2,
      'Clearing WireGuard filters restores all cards');
    allPeers = [...container.querySelectorAll('#tabNodeInterfaces .node-peer-card')];
    await act(async () => allPeers[0]!.dispatchEvent(new MouseEvent('dblclick', { bubbles: true, detail: 2 })));
    check(allPeers[0]?.getAttribute('data-selected') === 'true', 'Double-click enters Peer selection mode');
    await act(async () => {
      allPeers[1]!.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, pointerType: 'touch', isPrimary: true, pointerId: 7 }));
      await new Promise(resolve => setTimeout(resolve, 520));
      allPeers[1]!.dispatchEvent(new PointerEvent('pointerup', { bubbles: true, pointerType: 'touch', isPrimary: true, pointerId: 7 }));
      allPeers[1]!.dispatchEvent(new MouseEvent('click', { bubbles: true, detail: 1 }));
    });
    check(allPeers[1]?.getAttribute('data-selected') === 'true', 'A touch hold adds the second Peer without toggling back');
    const batch = container.querySelector<HTMLElement>('.peer-batch-tools')!;
    const selectBatch = async (label: string) => {
      await act(async () => batch.querySelector<HTMLButtonElement>('[aria-label="عملیات گروهی Peer"]')!.click());
      await act(async () => [...batch.querySelectorAll<HTMLButtonElement>('.peer-option')]
        .find(option => option.textContent === label)!.click());
    };
    const runBatch = () => [...batch.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent === 'اجرا')!.click();
    await selectBatch('پینگ گرفتن');
    await act(async () => runBatch());
    check(groupCalls.join() === 'ping:ef87654321', 'Group ping runs for the selected connected Peer only');
    await selectBatch('حذف');
    confirmBatch = false;
    await act(async () => runBatch());
    check(confirmations.at(-1)?.includes('2 Peer') && !removed.length && groupCalls.length === 1,
      'Declining batch removal leaves all selected peers untouched');
    confirmBatch = true;
    await act(async () => runBatch());
    check(groupCalls.at(-1) === 'remove:ef87654321' && removed.join() === 'server-b:' + peer.id,
      'Confirmed removal deletes both the linked and unlinked selected peers');
    check(!container.querySelector('#tabNodeInterfaces .node-peer-card'), 'Successfully removed peers leave the global tab');
    removed.length = 0;
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    await act(async () => root.render(<NodeManagement />));
    await act(async () => container.querySelector<HTMLButtonElement>('.node-actions button')!.click());
    const peers = container.querySelector<HTMLDialogElement>('.node-peer-dialog')!;
    check(peers.matches(':modal') && peers.textContent?.includes('Peer A'), 'Peers open in the native top layer');
    check(peers.textContent?.includes('10s') && !peers.textContent.includes('به این روتر متصل نشده است.'),
      'Opening peers reads CHR interfaces and recognizes the saved link after an enrollment address change');
    await act(async () => [...peers.querySelectorAll<HTMLButtonElement>('button')]
      .find(button => button.textContent === 'پینگ همگانی')!.click());
    check(request?.action === 'pingAll' && JSON.stringify(request.peers) === '[{"name":"ef87654321"}]',
      'Ping all targets only the enabled Peer of the open node');
    await act(async () => peers.querySelector<HTMLButtonElement>('[data-icon="restart"]')!.click());
    check(String(request?.action) === 'restart' && request?.id === peer.id && peerInterface === 'ef87654321', 'Peer restart targets the selected server peer and its CHR interface');
    await act(async () => peers.querySelector<HTMLButtonElement>('[data-icon="edit"]')!.click());
    const editor = container.querySelector<HTMLDialogElement>('[aria-labelledby="nodeEditTitle"]')!;
    check(editor.matches(':modal') && editor.querySelector('input')?.value === peer.label, 'Peer name opens in a modal form');
    editor.querySelector<HTMLInputElement>('[name="peer_endpoint"]')!.value = 'tunnel.example';
    editor.querySelector<HTMLInputElement>('[name="peer_endpoint_port"]')!.value = '51999';
    await act(async () => editor.querySelector<HTMLButtonElement>('[aria-label="مقصدهای مجاز CHR"]')!.click());
    await act(async () => [...editor.querySelectorAll<HTMLButtonElement>('.peer-option')]
      .find(button => button.textContent === 'فقط آدرس تونلی نود (/32)')!.click());
    await act(async () => editor.querySelector<HTMLFormElement>('form')!.requestSubmit());
    check(String(request?.action) === 'update' && request?.id === peer.id &&
      request.endpoint === 'tunnel.example' && request.endpoint_port === 51999 && request.allowed_mode === 'node',
      'Peer form saves its custom endpoint, port and allowed traffic');
    peer.enabled = false;
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    const activate = peers.querySelector<HTMLButtonElement>('[data-icon="start"]');
    check(activate?.querySelector('svg') && !activate.disabled, 'Stopped peer shows an enabled activation icon');
    await act(async () => activate!.click());
    check(String(request?.action) === 'start' && request?.id === peer.id, 'Activation icon starts the same peer');
    peer.enabled = true;
    await act(async () => peers.querySelector<HTMLButtonElement>('footer.interface-edit-footer button:last-child')!.click());
    load = async id => { if (id === 'server-a') throw new Error('Server unavailable'); return inventory('Node B refreshed'); };
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    const stale = [...document.querySelectorAll('.node-card')].find(card => card.textContent?.includes('Node A'))!;
    check(stale.textContent?.includes('آخرین وضعیت'), 'Unavailable nodes visibly retain their last known status');
    check(stale.querySelector<HTMLButtonElement>('[data-icon="remove"]')?.disabled, 'Unavailable cached nodes cannot be deleted');
    check(container.textContent?.includes('Node B refreshed'), 'One unavailable server does not discard another server inventory');
    const pending: ((value: AgentInventory) => void)[] = [];
    load = () => new Promise(resolve => pending.push(resolve));
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    load = async () => inventory('Latest node');
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    await act(async () => { pending.forEach(resolve => resolve(inventory('Obsolete node'))); });
    check(container.textContent?.includes('Latest node') && !container.textContent?.includes('Obsolete node'), 'Late refresh responses cannot overwrite current nodes');
    const loaded: string[] = [];
    const navigation: { showTab?: (tab: string) => void; publishNavigation: () => void; loadPanel: (panel: string) => Promise<void> } = {
      publishNavigation() {}, loadPanel: async panel => { loaded.push(panel); },
    };
    registerNavigation(navigation);
    load = async () => { throw new Error('Agent inventory unavailable'); };
    await act(async () => navigation.showTab!('nodes'));
    check(!loaded.includes('tabNodes'), 'Node navigation does not run a second registry loader');
    const retry = container.querySelector<HTMLButtonElement>('[data-retry-nodes]')!;
    check(retry?.textContent?.includes('تلاش دوباره'), 'Inventory failures display a local retry action');
    load = async () => inventory('Recovered node');
    await act(async () => retry.click());
    check(container.textContent?.includes('Recovered node') && !container.querySelector('[data-retry-nodes]'), 'Retry refreshes both registry and live inventories');
    load = async id => id === 'server-a' ? { ...inventory('Empty node'), exits: [parent] } : inventory('Node with unlinked peer');
    await act(async () => window.dispatchEvent(new Event('exitflow:servers-update')));
    await act(async () => container.querySelector<HTMLButtonElement>('.node-actions [data-icon="remove"]')!.click());
    check(!removed.includes('server-a:' + parent.id) && forgotten.includes('server-a:' + parent.id), 'Removing an empty node only forgets its dashboard membership');
    const finishedRemoval = container.querySelector<HTMLDialogElement>('.node-removal-dialog')!;
    check(finishedRemoval.matches(':modal') && finishedRemoval.querySelector('progress')?.value === 100,
      'Completed node deletion stays visible at 100 percent');
    await act(async () => [...finishedRemoval.querySelectorAll('button')].find(button => button.textContent === 'بستن')!.click());
    parent.has_other_dashboard_peers = true;
    failBulk = true;
    await act(async () => container.querySelector<HTMLButtonElement>('.node-actions [data-icon="remove"]')!.click());
    check(savedNodes.has('server-b:' + parent.id) && container.querySelector('.node-card'), 'Failed peer cleanup preserves node membership for retry');
    const failedRemoval = container.querySelector<HTMLDialogElement>('.node-removal-dialog')!;
    check(failedRemoval.querySelector('[role="alert"]')?.textContent?.includes('Bulk deletion failed'), 'Removal failures show actionable detail');
    failBulk = false;
    let releaseBatch: () => void = () => {};
    bulkWait = new Promise(resolve => { releaseBatch = resolve; });
    await act(async () => [...failedRemoval.querySelectorAll('button')].find(button => button.textContent === 'تلاش مجدد')!.click());
    check(failedRemoval.querySelector('[data-state="running"]') && failedRemoval.querySelector<HTMLButtonElement>('footer button')?.disabled,
      'Retry displays real pending progress and prevents closing during deletion');
    await act(async () => { releaseBatch(); });
    bulkWait = null;
    check(removed.includes('server-b:' + peer.id) && !removed.includes('server-b:' + parent.id) && forgotten.includes('server-b:' + parent.id),
      'Node removal deletes dashboard peers in bulk and preserves the server parent');
    check(!container.querySelector('.node-card'), 'Successfully removed nodes leave the inventory cards');
    results.push('Agent nodes preserve partial inventories, mark unavailable state and reject stale responses');
  } finally {
    await act(async () => root.render(null));
    window.exitflowFeedback = originalFeedback;
    window.exitflowServers = originalServers;
    window.exitflowInterfaces = originalInterfaces;
  }
}

async function serverCards() {
  const original = window.exitflowServers;
  const originalFeedback = window.exitflowFeedback;
  window.exitflowFeedback = { ...originalFeedback, confirm: async () => true } as typeof window.exitflowFeedback;
  let servers = [
    { id: 'server-a', label: 'Server A', host: 'a.example', port: 8443 },
    { id: 'server-b', label: 'Server B', host: 'b.example', port: 9443 },
  ];
  let selected = 'server-a';
  let rejectUpdate = false;
  const updates: { id: string; changes: AgentServerUpdate }[] = [];
  const refreshed: string[] = [];
  const agentUpdates: string[] = [];
  const publish = () => window.dispatchEvent(new Event('exitflow:servers-update'));
  window.exitflowServers = { ...original,
    getServers: () => servers, getSelected: () => selected,
    read: async () => { publish(); }, select: id => { selected = id; publish(); },
    status: async id => id === 'server-a'
      ? { connection: 'connected', version: agentUpdates.length ? '1.2.4' : '1.2.3', can_update: true }
      : { connection: servers.find(server => server.id === id)?.host === 'new.example' ? 'unreachable' : 'offline' },
    updateAgent: async id => { agentUpdates.push(id); },
    refresh: async id => { refreshed.push(id); return { host: servers.find(server => server.id === id)!.host, count: 2 }; },
    update: async (id, changes) => {
      updates.push({ id, changes });
      if (rejectUpdate) throw new Error('Connection failed');
      servers = servers.map(server => server.id !== id ? server : { ...server, label: changes.label,
        ...('link' in changes ? { host: 'new.example', port: 443 } : { host: changes.host, port: changes.port }) });
      publish();
      return { host: servers.find(server => server.id === id)!.host, count: 2 };
    },
    forget: async id => { servers = servers.filter(server => server.id !== id); publish(); },
  };
  const card = (name: string) => [...document.querySelectorAll<HTMLElement>('.agent-server-card')].find(item => item.querySelector('strong')?.textContent === name)!;
  const button = (element: Element, text: string) => [...element.querySelectorAll('button')].find(item => (item.getAttribute('aria-label') ?? item.textContent) === text)!;
  const editForm = () => document.querySelector<HTMLFormElement>('.agent-server-edit form')!;
  try {
    await act(async () => root.render(<ServerAgentsPanel />));
    const header = document.querySelector('.relay-board-head')!;
    check(header.querySelector('h2')?.textContent === 'مدیریت سرورها'
      && header.querySelector('button')?.textContent === 'افزودن سرور',
      'The add-server button shares the heading row');
    check(document.querySelectorAll('.agent-server-card').length === 2, 'Every registered server has its own card');
    check(card('Server B').textContent?.includes('b.example') && card('Server B').textContent?.includes('9443'), 'Cards show address and port');
    check(card('Server A').querySelector('.agent-connection.is-connected')?.textContent?.includes('متصل') &&
      card('Server A').textContent?.includes('1.2.3'), 'Connected cards show the installed agent version');
    check(card('Server B').querySelector('.agent-connection.is-offline')?.textContent?.includes('خاموش') &&
      button(card('Server B'), 'به‌روزرسانی ایجنت').disabled, 'An offline agent cannot be updated');
    check(!card('Server B').querySelector('[data-icon="route"]'), 'Server cards have no route selection action');
    await act(async () => button(card('Server B'), 'بررسی دوباره').click());
    await act(async () => button(card('Server A'), 'به‌روزرسانی ایجنت').click());
    check(agentUpdates.join() === 'server-a' && card('Server A').textContent?.includes('1.2.4'), 'Updating targets that card and refreshes the reported version');

    check(refreshed.at(-1) === 'server-b', 'Refresh targets the clicked card');
    await act(async () => button(card('Server A'), 'ویرایش').click());
    check(document.querySelector<HTMLDialogElement>('.agent-server-edit')?.matches(':modal'), 'Server editing uses a modal dialog');
    check(input('host').value === 'a.example' && input('port').value === '8443', 'Editing uses the clicked server rather than the selected server');
    editForm().querySelector<HTMLInputElement>('[name="label"]')!.value = 'Renamed A';
    input('host').value = 'changed.example'; input('port').value = '443';
    await act(async () => editForm().requestSubmit());
    const manual = updates.at(-1)!;
    check(manual.id === 'server-a' && 'host' in manual.changes && manual.changes.host === 'changed.example' && manual.changes.port === 443 && !('link' in manual.changes), 'Manual changes keep existing credentials at the backend');
    check(!editForm() && card('Renamed A').textContent?.includes('changed.example'), 'Saved cards refresh independently');
    await act(async () => button(card('Server B'), 'ویرایش').click());
    rejectUpdate = true;
    input('port').value = '0';
    check(!input('port').checkValidity(), 'Invalid ports are blocked by the form');
    input('port').value = '9443';
    await act(async () => editForm().requestSubmit());
    check(editForm()?.textContent?.includes('Connection failed') && input('host').value === 'b.example', 'Failed saves keep the dialog, inputs and error visible');
    const mode = editForm().querySelector<HTMLSelectElement>('[name="mode"]')!;
    await act(async () => { mode.value = 'link'; mode.dispatchEvent(new Event('change', { bubbles: true })); });
    const secret = editForm().querySelector<HTMLInputElement>('[name="link"]')!;
    check(secret.type === 'password' && !secret.value && !editForm().elements.namedItem('host'), 'Link mode starts empty and hides credentials and manual fields');
    secret.value = 'exitflow://user:password@new.example:443?psk=secret';
    rejectUpdate = false;
    await act(async () => editForm().requestSubmit());
    const linked = updates.at(-1)!;
    check(linked.id === 'server-b' && 'link' in linked.changes && linked.changes.link === secret.value && !('port' in linked.changes), 'Link replacement targets the same registered ID');
    check(card('Server B').querySelector('.agent-connection.is-unreachable')?.textContent?.includes('عدم برقراری ارتباط'), 'An unreachable agent has a distinct status');
    check(card('Server B').textContent?.includes('new.example') && !container.textContent?.includes('psk=secret'), 'Updated cards expose no credentials');
    await act(async () => button(card('Renamed A'), 'ویرایش').click());
    const count = updates.length;
    await act(async () => button(editForm(), 'انصراف').click());
    check(!editForm() && updates.length === count, 'Cancel closes without saving');
    await act(async () => button(card('Renamed A'), 'برداشتن از فهرست').click());
    check(document.querySelectorAll('.agent-server-card').length === 1 && card('Server B'), 'Removal targets its own card');
    results.push('Server cards, independent actions, address/port edits, link replacement, failed saves and cancellation');
  } finally {
    await act(async () => root.render(null));
    window.exitflowServers = original;
    window.exitflowFeedback = originalFeedback;
  }
}

async function clientConnectionFeedback() {
  const original = window.AudioContext;
  const tones: number[][] = [];
  let closed = false;
  class TestAudioContext {
    state = 'running';
    currentTime = 0;
    destination = {};
    createGain() {
      return { connect() {}, disconnect() {}, gain: { setValueAtTime() {}, linearRampToValueAtTime() {} } };
    }
    createOscillator() {
      const frequencies: number[] = [];
      return { connect() {}, disconnect() {}, start() { tones.push(frequencies); }, stop() {},
        frequency: { setValueAtTime(value: number) { frequencies.push(value); } } };
    }
    close() { closed = true; return Promise.resolve(); }
  }
  Object.defineProperty(window, 'AudioContext', { configurable: true, writable: true, value: TestAudioContext });
  try {
    await act(async () => root.render(<SharedFeedback />));
    const update = createClientNotifications((row: { host: string; ip: string }, connected: boolean) => {
      feedback.toast(connected ? 'کلاینت متصل شد' : 'کلاینت قطع شد', `${row.host} · ${row.ip}`);
      playConnectionSound(connected);
    });
    const device = { ip: '10.0.0.2', host: 'Test laptop', connected: false };
    await act(async () => update([device], 1, 0));
    check(!document.querySelector('.relay-toast'), 'Initial client snapshot stays silent');
    const online = { ...device, connected: true };
    await act(async () => { update([online], 1, 1000); update([online], 1, 5999); });
    check(!document.querySelector('.relay-toast'), 'Connection waits at least five seconds');
    await act(async () => update([online], 1, 6000));
    check(document.querySelector('.relay-toast')?.textContent?.includes('Test laptop · 10.0.0.2'), 'Connection toast identifies the client');
    check(tones.length === 0, 'Audio waits for a user gesture');
    document.dispatchEvent(new Event('pointerdown'));
    await act(async () => { update([device], 1, 7000); update([online], 1, 11999); });
    check(tones.length === 0 && !document.querySelector('#relayToasts')?.textContent?.includes('کلاینت قطع شد'),
      'Brief disconnection produces neither toast nor sound');
    await act(async () => { update([device], 1, 12000); update([device], 1, 72000); });
    check(document.querySelector('#relayToasts')?.textContent?.includes('کلاینت قطع شد'), 'Disconnection toast is visible');
    await act(async () => { update([online], 1, 73000); update([online], 1, 78000); });
    check(JSON.stringify(tones) === '[[780,520],[520,780]]', 'Disconnect and connect sounds use distinct descending and ascending tones');
    await act(async () => root.render(null));
    check(closed, 'Audio resources are closed on unmount');
    results.push('Client connection/disconnection toasts, gesture-gated distinct sounds and audio cleanup');
  } finally {
    await act(async () => root.render(null));
    Object.defineProperty(window, 'AudioContext', { configurable: true, writable: true, value: original });
  }
}

try {
  await clientConnectionFeedback();
  await themeRegressions(root, container);
  results.push('Light theme preference, synchronization, factory reset and WCAG AA text contrast');
  await interfaces();
  await modemCards();
  await sstp();
  await desktopUpdate();
  await tunnelCreation();
  await bulkPeerProgress();
  await existingNodePicker();
  await previousNodeMigration();
  await agentNodeLifecycle();
  await serverCards();
  Object.assign(window, { regressionResult: { passed: results } });
} catch (error) {
  Object.assign(window, { regressionResult: { error: error instanceof Error ? error.stack : String(error) } });
}
