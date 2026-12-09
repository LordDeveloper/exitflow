import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { InterfacesPanel } from '../frontend/src/features/interfaces/InterfacesPanel';
import { SstpEditor } from '../frontend/src/features/sstp/SstpEditor';
import { SessionHeader } from '../frontend/src/features/session/SessionShell';
import { getInstallerProgress, rollbackDesktopUpdate } from '../frontend/src/features/desktop-update/api';

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
const container = document.getElementById('test-root')!;
const root = createRoot(container);
function check(value: unknown, message: string): asserts value {
  if (!value) throw new Error(message);
}
const input = (name: string) => document.querySelector<HTMLInputElement>(`[name="${name}"]`)!;
const results: string[] = [];

async function interfaces() {
  const opened: string[] = [];
  const cards = [
    { id: '*A', name: 'new-wg', isNew: true },
    { id: '*B', name: 'legacy-wg', isNew: false },
    { id: '*C', name: 'mv-wg-de-test', isNew: true },
    { id: '*D', name: 'disabled-wg', isNew: true, disabled: true },
  ].map(card => ({ ...card, dns: {}, modem: '', state: 'ready' }));
  const snapshot = { session: 1, connected: true, cards, modems: [], busy: false };
  Object.assign(window, { exitflowInterfaces: {
    snapshot: async () => snapshot,
    peers: async (_session: number, name: string) => { opened.push(name); return { token: name, name, peers: [] }; },
    release() {},
  } });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(['wireguard-interfaces'], snapshot);
  await act(async () => root.render(<QueryClientProvider client={client}><InterfacesPanel /></QueryClientProvider>));
  check(document.querySelectorAll('article.client-card').length === cards.length, 'Every interface must render');
  for (const card of cards) {
    const article = [...document.querySelectorAll('article.client-card')].find(node => node.querySelector('strong')?.textContent === card.name)!;
    const peers = article.querySelector<HTMLButtonElement>('button[data-icon="peers"]');
    check(Boolean(peers) === card.isNew, `Peer management classification: ${card.name}`);
    if (peers) {
      check(peers.querySelector('svg') && peers.title && peers.getAttribute('aria-label'), 'Peer icon has an accessible label and title');
      await act(async () => peers.click());
      check(opened.at(-1) === card.name, 'Peer manager must receive the selected interface');
      check(document.getElementById('wireguardPeerManager')?.hasAttribute('open'), 'Peer manager must open');
      const dialog = document.getElementById('wireguardPeerManager')!;
      const add = [...dialog.querySelectorAll('button')].find(button => button.type === 'button' && button.classList.contains('success'))!;
      await act(async () => add.click());
      for (const name of ['allowed-address', 'public-key', 'persistent-keepalive', 'endpoint-address']) {
        check(input(name), `Peer editor field ${name}`);
      }
      await act(async () => [...dialog.querySelectorAll('button')].at(-1)!.click());
    }
  }
  const tabs = [...document.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
  await act(async () => { tabs[0].focus(); tabs[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })); });
  check(tabs[1].getAttribute('aria-selected') === 'true' && tabs[0].tabIndex === -1, 'Keyboard navigation selects one tab');
  check(document.activeElement === tabs[1], 'Keyboard navigation moves focus');
  check(document.getElementById('wireguard-new-panel')!.hidden && !document.getElementById('wireguard-legacy-panel')!.hidden, 'Only selected panel is visible');
  await act(async () => window.dispatchEvent(new CustomEvent('exitflow:interfaces-group', { detail: { group: 'new', focus: true } })));
  check(document.activeElement === tabs[0] && tabs[0].getAttribute('aria-selected') === 'true', 'Service group selection restores focus');
  await act(async () => root.render(null));
  client.clear();
  results.push('Interface cards, peer management fields and keyboard navigation');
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
    exitflowSession: { getSnapshot: () => session, logout() {} } });
  let progress = { phase: 'idle', downloaded_bytes: 0, total_bytes: 0, auto_install_supported: true, version: '3.0.0' };
  window.fetch = async (url, options) => {
    calls.push({ url: String(url), body: String(options?.body || ''), method: options?.method || 'GET' });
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
    results.push('Profile update menu/version, clickable update notice, verified progress, retry and rollback');
  } finally {
    await act(async () => root.render(null));
    client.clear(); window.fetch = originalFetch; window.exitflowSession = originalSession;
    delete window.exitflowDesktop; delete window.exitflowDesktopVersion;
  }
}

try {
  await interfaces();
  await sstp();
  await desktopUpdate();
  Object.assign(window, { regressionResult: { passed: results } });
} catch (error) {
  Object.assign(window, { regressionResult: { error: error instanceof Error ? error.stack : String(error) } });
}
