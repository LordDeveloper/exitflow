import { act } from 'react';
import type { Root } from 'react-dom/client';
import { InterfaceDnsCard } from '../frontend/src/features/interfaces/InterfaceDns';
import { ThemeToggle } from '../frontend/src/features/theme/ThemeToggle';
import { SstpPanel } from '../frontend/src/features/sstp/SstpPanel';
import { currentTheme, initializeTheme, readTheme, setTheme } from '../frontend/src/features/theme/theme';

function check(value: unknown, message: string): asserts value {
  if (!value) throw new Error(message);
}

function contrast(element: HTMLElement) {
  const rgba = (value: string) => value.match(/[\d.]+/g)!.map(Number);
  const ancestors: HTMLElement[] = [];
  for (let node: HTMLElement | null = element; node; node = node.parentElement) ancestors.unshift(node);
  let background = [255, 255, 255];
  for (const node of ancestors) {
    const color = rgba(getComputedStyle(node).backgroundColor);
    const alpha = color[3] ?? 1;
    background = background.map((channel, index) => channel * (1 - alpha) + color[index]! * alpha);
  }
  const luminance = (rgb: number[]) => rgb.slice(0, 3).map(channel => {
    const value = channel / 255;
    return value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4;
  }).reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index]!, 0);
  const foreground = luminance(rgba(getComputedStyle(element).color));
  const backdrop = luminance(background);
  return (Math.max(foreground, backdrop) + .05) / (Math.min(foreground, backdrop) + .05);
}

export async function themeRegressions(root: Root, container: HTMLElement) {
  const saved = localStorage.getItem('mullvadDash.theme');
  const bodyClass = document.body.className;
  const sstpBridge = window.exitflowSstp;
  const sstpCards = [false, true].map(disabled => ({
    id: `sstp-${disabled}`, name: `SSTP ${disabled ? 'disabled' : 'enabled'}`, disabled,
    state: disabled ? 'Disabled' : 'Enabled', modem: '', connection: '', traffic: '', probe: '', detail: '',
  }));
  const links = ['layout', 'panels', 'theme'].map(name => {
    const link = document.createElement('link');
    link.rel = 'stylesheet'; link.href = `/frontend/src/styles/${name}.css`;
    return link;
  });
  let cleanup = () => {};
  try {
    await Promise.all(links.map(link => new Promise<void>((resolve, reject) => {
      link.onload = () => resolve(); link.onerror = () => reject(new Error('Theme stylesheet failed to load'));
      document.head.append(link);
    })));
    document.body.classList.add('is-authenticated');
    localStorage.setItem('mullvadDash.theme', 'invalid');
    cleanup = initializeTheme();
    check(currentTheme() === 'dark', 'Invalid preferences fall back to dark');
    window.exitflowSstp = { ...sstpBridge, getSnapshot: () => ({ monitoring: true, busy: false, cards: sstpCards }) };
    await act(async () => root.render(<>
      <div className="container"><header className="page-head"><ThemeToggle /></header></div>
      <InterfaceDnsCard card={{ disabled: false, dns: { ips: ['172.31.253.1', '172.31.253.2'] }, dnsActiveIps: ['172.31.253.1'] }} />
      <div data-sstp-cards><SstpPanel /></div>
      <div className="card"><p data-contrast>Primary text</p><p className="muted" data-contrast>Secondary text</p></div>
      <div className="client-card"><strong data-contrast>Interface name</strong><p className="client-modem" data-contrast>Modem</p>
        <div className="relay-metrics"><div><strong data-contrast>42</strong><span data-contrast>Clients</span></div></div>
        <div className="relay-traffic"><div><strong className="relay-rx" data-contrast>Download</strong><strong className="relay-tx" data-contrast>Upload</strong></div></div>
        <div className="relay-actions">{['power', 'start', 'ping', 'restart', 'traffic', 'trace', 'route', 'edit', 'remove', 'download', 'qr'].map(icon =>
          <button key={icon} className="relay-icon" data-icon={icon} data-contrast>A</button>)}</div>
      </div>
      {['on', 'off', 'missing'].map(state => <div key={state} className="relay-city" data-presence={state}>
        <header className="relay-city-header"><strong data-contrast>Relay</strong></header>
        <div className="relay-peer" data-presence={state}><strong data-contrast>Interface</strong><span className="relay-state" data-contrast>Status</span><p className="relay-meta" data-contrast>Details</p></div>
      </div>)}
      {['normal', 'offline', 'problem'].map(health => ['on', 'off', 'missing'].map(state => <article key={`interface-${health}-${state}`}
        className={`client-card node-peer-card${health === 'offline' ? ' is-offline' : ''}`} data-presence={state}
        data-uplink-interface={health === 'offline' ? 'wg-test' : undefined}
        data-relay-interface={health === 'problem' ? 'wg-test' : undefined} data-health={health === 'problem' ? 'problem' : undefined}>
        <header className="client-card-header"><strong data-contrast>WireGuard interface</strong><span className="badge" data-contrast>State</span></header>
        <p className="muted" data-contrast>Interface details</p>
      </article>))}
      <div className="account-actions"><button data-contrast>Account</button></div>
      <div className="peer-picker-menu"><button className="peer-option"><span className="peer-option-name" data-contrast>Name</span><span className="peer-option-hs" data-contrast>Last handshake</span></button></div>
      <div className="dhcp-form"><p className="dhcp-hint" data-contrast>Warning</p><p className="dhcp-range" data-contrast>Range</p></div>
      <div className="tunnel-capacity"><div><strong data-contrast>10</strong><span data-contrast>Slots</span></div></div>
      <div className="relay-select-bar"><strong data-contrast>Selected</strong><button className="relay-select-delete" data-contrast>Delete</button></div>
      <div className="relay-toast"><strong data-contrast>Success</strong><span data-contrast>Details</span></div>
      <div className="relay-toast" data-failed="true"><strong data-contrast>Error</strong><span data-contrast>Details</span></div>
      {['direct', 'dns', 'vpn', 'warn', 'ok', 'bad'].map(kind => <span key={kind} className={`badge badge-${kind}`} data-contrast>State</span>)}
      {['online', 'upload-only', 'unreachable'].map(state => <span key={state} className="badge" data-traffic-status={state} data-contrast>Traffic state</span>)}
      {['ghost', 'info', 'success', 'warning', 'danger'].map(kind => <button key={kind} className={kind} data-contrast>Action</button>)}
      <button className="tab active" data-contrast>Active tab</button><button className="tab" data-contrast>Inactive tab</button>
      <input defaultValue="Input" data-contrast /><select defaultValue="value" data-contrast><option value="value">Select</option></select><textarea defaultValue="Config" data-contrast />
      <table><thead><tr><th data-contrast>Column</th></tr></thead><tbody><tr><td data-contrast>Value</td></tr></tbody></table>
      <dialog open className="interface-tool-dialog"><header><h2 data-contrast>Dialog</h2><p data-contrast>Hint</p></header><p data-contrast>Dialog text</p></dialog>
    </>));
    const activeDns = container.querySelector('.ui-dns-address[data-active="true"] > strong')!;
    const idleDns = container.querySelector('.ui-dns-address:not([data-active]) > strong')!;
    const greenDns = () => {
      const [red, green, blue] = getComputedStyle(activeDns).color.match(/\d+/g)!.map(Number);
      return green > Math.max(red, blue) && getComputedStyle(activeDns).color !== getComputedStyle(idleDns).color;
    };
    check(greenDns(), 'Active DNS text is green in dark mode');
    const darkBackgrounds = Array.from(container.querySelectorAll<HTMLElement>('.client-card[data-presence]'), card => getComputedStyle(card).backgroundColor);
    const renderedSstpCards = container.querySelectorAll<HTMLElement>('[data-sstp-cards] .client-card');
    check(renderedSstpCards[0]?.dataset.presence === 'on' && renderedSstpCards[1]?.dataset.presence === 'off',
      'SSTP cards expose their actual enabled and disabled state');
    const toggle = container.querySelector<HTMLButtonElement>('.theme-toggle')!;
    await act(async () => toggle.click());
    check(currentTheme() === 'light' && readTheme() === 'light' && document.documentElement.style.colorScheme === 'light',
      'The theme toggle applies and persists light mode');
    check(toggle.getAttribute('aria-pressed') === 'true' && toggle.getAttribute('aria-label')?.includes('تیره'),
      'The toggle exposes its state and the next action');
    // Background transitions retain intermediate dark colors after React finishes updating.
    await Promise.all(container.getAnimations({ subtree: true })
      .filter(animation => animation instanceof CSSTransition)
      .map(animation => animation.finished));
    for (const element of container.querySelectorAll<HTMLElement>('[data-contrast], [data-sstp-cards] .client-card :is(strong, span, p)')) {
      const ratio = contrast(element);
      const style = getComputedStyle(element);
      const target = `${element.className || element.tagName}${element.dataset.icon ? `[data-icon="${element.dataset.icon}"]` : ''}`;
      check(ratio >= 4.5, `Light theme contrast is ${ratio.toFixed(2)} for ${target}: ${element.textContent}; foreground ${style.color}, background ${style.backgroundColor}`);
    }
    check(getComputedStyle(container.querySelector('select')!).colorScheme === 'light', 'Native form controls use light mode');
    for (const [state, badge] of [['on', '.badge-ok'], ['off', '.badge-bad']] as const) {
      const expected = getComputedStyle(container.querySelector(badge)!).backgroundColor;
      for (const card of container.querySelectorAll<HTMLElement>(`.client-card[data-presence="${state}"], .relay-city[data-presence="${state}"]`)) {
        check(getComputedStyle(card).backgroundColor === expected, `The ${state} interface background matches its light theme status color`);
      }
    }
    check(greenDns(), 'Active DNS text is green in light mode');
    const neutral = getComputedStyle(container.querySelector('.relay-metrics > div')!).backgroundColor;
    for (const card of container.querySelectorAll<HTMLElement>('[data-presence="missing"]:is(.client-card, .relay-city)')) {
      check(getComputedStyle(card).backgroundColor === neutral, 'Missing interfaces retain a neutral background');
    }
    document.body.classList.remove('is-authenticated');
    check(getComputedStyle(container.querySelector('.page-head')!).display !== 'none', 'The theme control stays available before login');
    document.body.classList.add('is-authenticated');
    await act(async () => {
      localStorage.setItem('mullvadDash.theme', 'dark');
      window.dispatchEvent(new StorageEvent('storage', { key: 'mullvadDash.theme' }));
    });
    check(currentTheme() === 'dark' && toggle.getAttribute('aria-pressed') === 'false', 'Other windows synchronize the selected theme');
    await Promise.all(container.getAnimations({ subtree: true })
      .filter(animation => animation instanceof CSSTransition)
      .map(animation => animation.finished));
    Array.from(container.querySelectorAll<HTMLElement>('.client-card[data-presence]')).forEach((card, index) => {
      check(getComputedStyle(card).backgroundColor === darkBackgrounds[index], 'Dark mode preserves the original interface backgrounds');
    });
    await act(async () => setTheme('light'));
    await act(async () => window.dispatchEvent(new Event('exitflow:factory-reset')));
    check(currentTheme() === 'dark' && readTheme() === 'dark', 'Factory reset also resets the active appearance');
  } finally {
    await act(async () => root.render(null));
    cleanup();
    setTheme(saved === 'light' ? 'light' : 'dark');
    if (saved === null) localStorage.removeItem('mullvadDash.theme');
    else localStorage.setItem('mullvadDash.theme', saved);
    document.body.className = bodyClass;
    window.exitflowSstp = sstpBridge;
    links.forEach(link => link.remove());
  }
}
