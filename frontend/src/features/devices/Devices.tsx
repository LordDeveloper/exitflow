import { Icon } from '../../shared/Icon';
import { Gamepad2, Monitor, Network, Smartphone, Tablet, Tv, type LucideIcon } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { ClientTrafficDialog } from './ClientTrafficDialog';
import { AddClientModal } from './AddClientModal';
import type { ClientCardData, ClientPanelBridge, ClientPanelSnapshot, ClientPeer } from './types';

const emptySnapshot: ClientPanelSnapshot = { monitoring: false, busy: false, rows: [], peers: [] };

function readPreference(key: string, fallback = false) {
  try {
    const stored = localStorage.getItem(key);
    return stored === null ? fallback : stored === '1';
  } catch {
    return fallback;
  }
}

function useClientSnapshot() {
  const [snapshot, setSnapshot] = useState(() => window.exitflowClients?.getSnapshot() ?? emptySnapshot);

  useEffect(() => {
    const update = (event: Event) => setSnapshot((event as CustomEvent<ClientPanelSnapshot>).detail);
    const busy = (event: Event) => setSnapshot((current) => ({
      ...current,
      busy: (event as CustomEvent<{ busy: boolean }>).detail.busy,
    }));
    window.addEventListener('exitflow:clients-update', update);
    window.addEventListener('exitflow:client-busy', busy);
    setSnapshot(window.exitflowClients?.getSnapshot() ?? emptySnapshot);
    return () => {
      window.removeEventListener('exitflow:clients-update', update);
      window.removeEventListener('exitflow:client-busy', busy);
    };
  }, []);

  return snapshot;
}

function DeviceIcon({ host }: { host: string }) {
  const patterns: [RegExp, string, LucideIcon][] = [
    [/iphone|android|galaxy|samsung|pixel|xiaomi|redmi|huawei|honor|oneplus|motorola|oppo|vivo|poco|sm-[a-z]\d{3}|s\d{2}[- ]?ultra/i, 'گوشی، بر اساس نام دستگاه', Smartphone],
    [/ipad|tablet/i, 'تبلت، بر اساس نام دستگاه', Tablet],
    [/xbox|playstation|ps[-_ ]?[345]|nintendo|steam[-_ ]?deck/i, 'کنسول بازی، بر اساس نام دستگاه', Gamepad2],
    [/macbook|laptop|desktop|windows|thinkpad|imac/i, 'رایانه، بر اساس نام دستگاه', Monitor],
    [/smart.?tv|bravia|chromecast/i, 'تلویزیون، بر اساس نام دستگاه', Tv],
  ];
  const match = patterns.find(([pattern]) => pattern.test(host));
  const label = match?.[1] ?? 'دستگاه شبکه';
  const DeviceGlyph = match?.[2] ?? Network;

  return (
    <span className="client-device-icon" title={label} aria-label={label} role="img">
      <DeviceGlyph size={18} strokeWidth={1.7} aria-hidden="true" />
    </span>
  );
}

function IconButton({
  action,
  icon,
  label,
  style,
  pressed,
  hidden,
  onAction,
}: {
  action: 'iran-bypass' | 'game-split' | 'ping' | 'flush' | 'disconnect';
  icon: 'publicIp' | 'game' | 'ping' | 'restart' | 'power';
  label: string;
  style: 'info' | 'warning' | 'danger';
  pressed?: boolean;
  hidden?: boolean;
  onAction: (action: string) => Promise<void>;
}) {
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  return (
    <button
      type="button"
      className={`${style} relay-icon`}
      data-action={action}
      title={label}
      aria-label={label}
      aria-pressed={pressed}
      aria-busy={pending || undefined}
      disabled={pending}
      hidden={hidden}
      onClick={async () => {
        if (inFlight.current) return;
        inFlight.current = true;
        setPending(true);
        try {
          await onAction(action);
        } finally {
          inFlight.current = false;
          if (mounted.current) setPending(false);
        }
      }}
    >
      <Icon name={icon} />
    </button>
  );
}

function PeerPicker({
  ip,
  assigned,
  value,
  peers,
  busy,
  assignedLabel,
  assignedMeta,
  assignedDisabled,
  onChange,
}: {
  ip: string;
  assigned: string;
  value: string;
  peers: ClientPeer[];
  busy: boolean;
  assignedLabel: string;
  assignedMeta: string;
  assignedDisabled: boolean;
  onChange: (value: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const buttonRef = useRef<HTMLButtonElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const current = peers.find((peer) => peer.name === value);
  const visiblePeers = peers.filter((peer) => {
    const haystack = peer.searchText.toLocaleLowerCase();
    return query.trim().toLocaleLowerCase().split(/\s+/).filter(Boolean).every((part) => haystack.includes(part));
  });
  const directVisible = query.toLocaleLowerCase().split(/\s+/).filter(Boolean).every((token) => 'اینترنت عادی بدون مولواد'.includes(token));

  useEffect(() => {
    if (!open) return;
    const place = () => {
      const button = buttonRef.current;
      const menu = menuRef.current;
      if (!button || !menu) return;
      const rect = button.getBoundingClientRect();
      const width = Math.max(rect.width, 300);
      const left = Math.max(8, Math.min(rect.left, window.innerWidth - width - 8));
      menu.style.width = `${width}px`;
      menu.style.left = `${left}px`;
      menu.style.top = `${rect.bottom + 6}px`;
      if (menu.getBoundingClientRect().bottom > window.innerHeight - 8) {
        menu.style.top = `${Math.max(8, rect.top - menu.getBoundingClientRect().height - 6)}px`;
      }
    };
    place();
    searchRef.current?.focus();
    searchRef.current?.select();
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => {
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
    };
  }, [open]);

  useEffect(() => {
    const close = (event: Event) => {
      const except = (event as CustomEvent<{ ip?: string }>).detail?.ip;
      if (except !== ip) setOpen(false);
    };
    window.addEventListener('exitflow:close-client-pickers', close);
    return () => window.removeEventListener('exitflow:close-client-pickers', close);
  }, [ip]);

  useEffect(() => {
    if (!open) return;
    const outside = (event: PointerEvent) => {
      if (event.target instanceof Node && !buttonRef.current?.contains(event.target) && !menuRef.current?.contains(event.target)) setOpen(false);
    };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [open]);

  function select(next: string) {
    if (busy) return;
    if (next !== assigned) onChange(next);
    setOpen(false);
  }

  function toggle() {
    const next = !open;
    if (next) {
      window.dispatchEvent(new CustomEvent('exitflow:close-client-pickers', { detail: { ip } }));
      setOpen(true);
    } else setOpen(false);
  }

  return (
    <div className="peer-picker" data-ip={ip} data-assigned={assigned} data-draft={value !== assigned ? '1' : ''} data-open={open ? '1' : undefined}
      onKeyDown={event => {
        if (event.key !== 'Escape' || !open) return;
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
        buttonRef.current?.focus();
      }}>
      <button ref={buttonRef} type="button" className={`peer-picker-btn${current?.disabled || (value === assigned && assignedDisabled) ? ' is-down' : ''}`} aria-expanded={open} aria-haspopup="listbox" disabled={busy} onClick={toggle}>
        <span className="peer-picker-name">{current?.label ?? (value === assigned ? assignedLabel : value || 'اینترنت عادی')}</span>
        <span className="peer-picker-meta">{current?.meta ?? (value === assigned ? assignedMeta : value ? 'اطلاعات Peer در فهرست فعلی موجود نیست' : 'بدون مولواد')}{value !== assigned ? ' · اعمال نشده' : ''}</span>
        <Icon name="chevron" size={15} className="peer-picker-chevron" />
      </button>
      <div ref={menuRef} className="peer-picker-menu" hidden={!open}>
        <input ref={searchRef} type="search" className="peer-picker-search" aria-label="جست‌وجوی peer" placeholder="کشور، شهر یا نام peer" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onKeyDown={(event) => {
          if (event.key === 'Enter') {
            event.preventDefault();
            const first = visiblePeers.find((peer) => !peer.unavailable || peer.name === value);
            if (directVisible) select('');
            else if (first) select(first.name);
          }
        }} />
        <div className="peer-picker-list" role="listbox">
          {directVisible && <button type="button" className={`peer-option${value ? '' : ' active'}`} data-peer="" onClick={() => select('')}><span className="peer-option-name">اینترنت عادی</span><span className="peer-option-hs">بدون مولواد</span></button>}
          {visiblePeers.map((peer) => (
            <button
              key={peer.name}
              type="button"
              className={`peer-option${peer.disabled ? ' is-down' : ''}${value === peer.name ? ' active' : ''}`}
              data-peer={peer.name}
              disabled={busy || (peer.unavailable && peer.name !== value)}
              onClick={() => select(peer.name)}
            >
              <span className="peer-option-name">{peer.flag && <img className="relay-flag" src={peer.flag} alt="" onError={(event) => { event.currentTarget.hidden = true; }} />}{peer.label}</span>
              <span className="peer-option-hs">{peer.meta}</span>
            </button>
          ))}
          {!directVisible && !visiblePeers.length && <div className="peer-picker-empty">موردی پیدا نشد</div>}
        </div>
      </div>
      <input type="hidden" data-field="peer-value" value={value} readOnly />
    </div>
  );
}

function DeviceCard({
  client,
  peers,
  selected,
  busy,
  status,
  onSelection,
  onAction,
}: {
  client: ClientCardData;
  peers: ClientPeer[];
  selected: string;
  busy: boolean;
  status: string;
  onSelection: (value: string) => void;
  onAction: (action: string, payload: { ip?: string; enabled?: boolean }) => Promise<void>;
}) {
  const [trafficOpen, setTrafficOpen] = useState(false);
  const splitLabel = client.gameSplit ? `ترافیک بازی از ${client.routeKey || 'خروجی انتخاب‌شده'} روشن است` : 'ترافیک بازی از خروجی انتخاب‌شده';
  return (
    <article
      className={`client-card${client.here ? ' is-self' : ''}${client.offline ? ' is-offline' : ''}`}
      data-key={client.ip}
      data-ip={client.ip}
      data-lease-id={client.leaseId}
      data-dynamic={client.dynamic ? 'true' : 'false'}
      data-host={client.host}
    >
      <header className="client-card-header device-card-header">
        <DeviceIcon host={client.name + " " + client.host} />
        <div>
          <button type="button" className="client-name" title="برای تغییر نام دو بار کلیک کنید" aria-label={`تغییر نام ${client.name}`} onClick={(event) => { if (event.detail === 0) onAction('rename', { ip: client.ip }); }} onDoubleClick={() => onAction('rename', { ip: client.ip })}>{client.name}</button>
          {client.here && <span className="badge">دستگاه فعلی</span>}
          <span className="muted">{client.kind}</span>
          <span className={`badge badge-${client.badge.kind === 'warning' ? 'warn' : client.badge.kind}`}>
            {client.badge.label}{client.badge.address && <> · <bdi dir="ltr">{client.badge.address}</bdi></>}
          </span>
        </div>
      </header>
      <div className="client-addresses" dir="ltr"><strong>{client.ip}</strong><span>{client.mac}</span></div>
      <div className="client-metrics">
        <div><span>دانلود</span><strong dir="ltr" className="speed-down"><Icon name="down" size={13} className="inline-icon" /> {client.downloadSpeed}</strong></div>
        <div><span>آپلود</span><strong dir="ltr" className="speed-up"><Icon name="up" size={13} className="inline-icon" /> {client.uploadSpeed}</strong></div>
        {client.peerModem && <div className="client-session"><span>مودم خروجی</span><strong dir="auto">{client.peerModem}</strong></div>}
        <div className="client-session"><span>{client.connections} کانکشن ثبت‌شده</span><strong dir="ltr"><Icon name="down" size={13} className="inline-icon" /> {client.download} / <Icon name="up" size={13} className="inline-icon" /> {client.upload}</strong></div>
      </div>
      <PeerPicker ip={client.ip} assigned={client.assigned} assignedLabel={client.assignedLabel} assignedMeta={client.assignedMeta} assignedDisabled={client.assignedDisabled} value={selected} peers={peers} busy={busy} onChange={onSelection} />
      <p className="client-change-status" role="status">{status}</p>
      <footer className="relay-actions">
        {client.gameSplitEnabled && <button type="button" className="relay-icon" title="ترافیک زندهٔ دستگاه" aria-label="ترافیک زندهٔ دستگاه" onClick={() => setTrafficOpen(true)}><Icon name="traffic" /></button>}
        {client.iranBypassAvailable && <IconButton action="iran-bypass" icon="publicIp" style="info"
          label={client.iranBypass
            ? (client.iranBypassActive ? 'ترافیک ایران از مودم خروجی · غیرفعال کردن' : 'مسیر ترافیک ایران معلق است · غیرفعال کردن')
            : 'عبور ترافیک ایران از مودم خروجی'}
          pressed={Boolean(client.iranBypassActive)}
          onAction={() => onAction('iran-bypass', { ip: client.ip, enabled: !client.iranBypass })} />}
        <IconButton action="game-split" icon="game" style="info" label={splitLabel} pressed={client.gameSplit} hidden={!client.gameSplitEnabled} onAction={action => onAction(action, { ip: client.ip, enabled: !client.gameSplit })} />
        <IconButton action="ping" icon="ping" style="info" label="پینگ دستگاه" onAction={action => onAction(action, { ip: client.ip })} />
        <IconButton action="flush" icon="restart" style="warning" label="ریست اتصال‌ها" onAction={action => onAction(action, { ip: client.ip })} />
        <IconButton action="disconnect" icon="power" style="danger" label="قطع Mullvad" onAction={action => onAction(action, { ip: client.ip })} />
      </footer>
      {trafficOpen && <ClientTrafficDialog ip={client.ip} name={client.name} close={() => setTrafficOpen(false)} />}
    </article>
  );
}

function persistToggle(key: string, value: boolean) {
  try {
    localStorage.setItem(key, value ? '1' : '0');
  } catch {
    // Keep the preference for this session if storage is unavailable.
  }
}

export function Devices() {
  const snapshot = useClientSnapshot();
  const [query, setQuery] = useState('');
  const [route, setRoute] = useState('');
  const [showOffline, setShowOffline] = useState(false);
  const [showWired, setShowWired] = useState(() => readPreference('mullvadDash.showWired', true));
  const [grouped, setGrouped] = useState(() => readPreference('mullvadDash.groupByInterface'));
  const [selections, setSelections] = useState<Record<string, string>>(() => Object.fromEntries(snapshot.rows.map((row) => [row.ip, row.assigned])));
  const previousOrder = useRef<string[]>([]);
  const previousAssignments = useRef(new Map(snapshot.rows.map((row) => [row.ip, row.assigned])));
  const [cardStatuses, setCardStatuses] = useState<Record<string, string>>({});

  useEffect(() => {
    setSelections((current) => {
      const next: Record<string, string> = {};
      snapshot.rows.forEach((row) => {
        const previous = previousAssignments.current.get(row.ip);
        const selection = current[row.ip];
        next[row.ip] = selection == null || selection === previous ? row.assigned : selection;
      });
      previousAssignments.current = new Map(snapshot.rows.map((row) => [row.ip, row.assigned]));
      return next;
    });
  }, [snapshot.rows]);

  useEffect(() => {
    const update = (event: Event) => {
      const { ip, value } = (event as CustomEvent<{ ip: string; value: string }>).detail;
      setSelections((current) => ({ ...current, [ip]: value }));
    };
    window.addEventListener('exitflow:client-selection', update);
    return () => window.removeEventListener('exitflow:client-selection', update);
  }, []);

  useEffect(() => {
    const update = (event: Event) => {
      const { ip, status } = (event as CustomEvent<{ ip: string; status: string }>).detail;
      setCardStatuses((current) => ({ ...current, [ip]: status }));
    };
    window.addEventListener('exitflow:client-status', update);
    return () => window.removeEventListener('exitflow:client-status', update);
  }, []);

  const visible = useMemo(() => {
    const tokens = query.toLocaleLowerCase().split(/\s+/).filter(Boolean);
    return snapshot.rows.filter((row) => {
      if (!showWired && row.wired && row.routeType === 'direct') return false;
      if (route && row.routeType !== route) return false;
      if (!showOffline && row.offline) return false;
      const text = row.searchText.toLocaleLowerCase();
      return tokens.every((token) => text.includes(token));
    });
  }, [query, route, showOffline, showWired, snapshot.rows]);

  const ordered = useMemo(() => {
    const available = new Set(visible.map((row) => row.ip));
    const kept = previousOrder.current.filter((ip) => available.has(ip));
    const keptSet = new Set(kept);
    const next = kept.concat(visible.map((row) => row.ip).filter((ip) => !keptSet.has(ip)));
    previousOrder.current = next;
    const byIp = new Map(visible.map((row) => [row.ip, row]));
    return next.map((ip) => byIp.get(ip)).filter((row): row is ClientCardData => Boolean(row));
  }, [visible]);

  const groups = useMemo(() => {
    const byKey = new Map<string, ClientCardData[]>();
    ordered.forEach((row) => {
      const rows = byKey.get(row.routeKey) ?? [];
      rows.push(row);
      byKey.set(row.routeKey, rows);
    });
    if (!byKey.has('')) byKey.set('', []);
    const rank = (key: string) => {
      const row = byKey.get(key)?.[0];
      return !key ? 0 : row?.routePrefix === 'تونل خروجی' ? 1 : 2;
    };
    return [...byKey.entries()].sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b, 'en', { numeric: true, sensitivity: 'base' }));
  }, [ordered]);

  useEffect(() => {
    window.exitflowClients?.onVisibleCount(visible.length);
  }, [visible.length]);

  async function act(action: string, payload: Parameters<ClientPanelBridge['action']>[1]) {
    if (snapshot.busy && action !== 'rename') return;
    const request = action === 'game-split' && payload.ip ? { ...payload, target: selections[payload.ip] } : payload;
    try {
      await window.exitflowClients?.action(action as Parameters<ClientPanelBridge['action']>[0], request);
    } catch (error) {
      if (payload.ip) setCardStatuses(current => ({ ...current, [payload.ip!]: error instanceof Error ? error.message : String(error) }));
    }
  }

  function changeSelection(ip: string, value: string) {
    if (snapshot.busy) return;
    setSelections((current) => ({ ...current, [ip]: value }));
    act('assign', { ip, target: value });
  }

  return (
    <><section className="card">
      <div className="header-flex">
        <div>
          <h2>دستگاه‌های شبکه</h2>
          <p className="muted" style={{ margin: '4px 0 0', fontSize: 12 }}>آیکن ترافیک بازی کنار دکمه‌های کارت است و فقط برای کنسول یا دستگاهی با نام یا توضیح «بازی» دیده می‌شود. با فعال بودنش، فقط سرورهای بازی از اینترفیس انتخاب‌شده می‌روند.</p>
        </div>
        <div className="client-view-tools">
          <label className="switch" title="دستگاه‌ها را بر اساس تونل خروجی گروه‌بندی کن">
            <input type="checkbox" checked={grouped} onChange={(event) => { setGrouped(event.currentTarget.checked); persistToggle('mullvadDash.groupByInterface', event.currentTarget.checked); if (!event.currentTarget.checked) previousOrder.current = []; }} />
            <span className="switch-ui" aria-hidden="true" />
            <span>نمایش گروهی</span>
          </label>
          <span className="muted" role="status">{snapshot.monitoring ? `${visible.length} دستگاه` : ''}</span>
        </div>
      </div>
      <details className="client-filters" open>
        <summary>جست‌وجوی پیشرفته<Icon name="chevron" size={15} className="summary-chevron" /></summary>
        <div className="client-filter-fields">
          <label>جست‌وجو<input type="search" placeholder="نام، IP، MAC یا نام peer" value={query} onChange={(event) => setQuery(event.currentTarget.value)} /></label>
          <label>مسیر اینترنت
            <select value={route} onChange={(event) => setRoute(event.currentTarget.value)}>
              <option value="">همه</option><option value="vpn">Mullvad</option><option value="modem">مودم</option><option value="direct">اینترنت عادی</option>
            </select>
          </label>
          <label className="switch"><input type="checkbox" checked={showOffline} onChange={(event) => setShowOffline(event.currentTarget.checked)} /><span className="switch-ui" aria-hidden="true" /><span>نمایش دستگاه‌های آفلاین</span></label>
          <label className="switch"><input type="checkbox" checked={showWired} onChange={(event) => { setShowWired(event.currentTarget.checked); persistToggle('mullvadDash.showWired', event.currentTarget.checked); }} /><span className="switch-ui" aria-hidden="true" /><span>نمایش دستگاه‌های سیمی</span></label>
        </div>
      </details>
      <div id="clientCards" className={`client-cards${grouped ? ' is-grouped' : ''}`} data-empty={snapshot.monitoring ? 'دستگاهی با این فیلترها پیدا نشد.' : 'ابتدا به روتر متصل شوید.'}>
        {grouped ? groups.map(([key, rows]) => {
          const exemplar = rows[0] ?? snapshot.rows.find((row) => row.routeKey === key);
          return (
            <section key={key} className="client-group" data-group-key={key}>
              <header className="client-group-head">
                <div className="client-group-title"><span className="muted" hidden={!exemplar?.routePrefix}>{exemplar?.routePrefix}</span><h3 dir={key ? 'ltr' : 'rtl'}>{exemplar?.routeLabel ?? 'اینترنت عادی'}</h3></div>
                <div className="client-group-tools"><button type="button" className="compact info" data-action="add-client" disabled={snapshot.busy} onClick={() => act('add-client', { route: key })}>افزودن کلاینت</button><span className="muted">{rows.length} دستگاه</span></div>
              </header>
              <div className="client-group-cards client-cards">
                {rows.map((client) => <DeviceCard key={client.ip} client={client} peers={snapshot.peers} selected={selections[client.ip] ?? client.assigned} busy={snapshot.busy} status={cardStatuses[client.ip] ?? ''} onSelection={(value) => changeSelection(client.ip, value)} onAction={act} />)}
              </div>
            </section>
          );
        }) : ordered.map((client) => (
          <DeviceCard key={client.ip} client={client} peers={snapshot.peers} selected={selections[client.ip] ?? client.assigned} busy={snapshot.busy} status={cardStatuses[client.ip] ?? ''} onSelection={(value) => changeSelection(client.ip, value)} onAction={act} />
        ))}
        {ordered.length === 0 && <div className="empty">{snapshot.monitoring ? 'دستگاهی با این فیلترها پیدا نشد.' : 'ابتدا به روتر متصل شوید.'}</div>}
      </div>
    </section><AddClientModal snapshot={snapshot} /></>
  );
}
