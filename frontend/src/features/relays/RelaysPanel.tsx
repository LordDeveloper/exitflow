import { useEffect, useRef, useState, type MouseEvent, type PointerEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { assertCurrent, message, setDisabled } from './api';
import { cards, cityKey, free, type RelayCard } from './model';
import { bulk, change, deleteNode, install, restart } from './provisioning';
import { smartExit } from './state.js';
import { setEgress } from './egress';
import { RelayDialog, type RelayDialogRequest } from './RelayDialog';
import { Icon } from '../../shared/Icon';
import { downloadInterfaceConfig } from '../interfaces/download';
import { InterfaceQrButton } from '../interfaces/InterfaceQrButton';
import type { Relay, RelayNode, RelaySession, RelaySnapshot } from './types';

const cardControls = 'button,input,select,a,summary,details,label';

const empty: RelaySnapshot = { monitoring: false, busy: false, session: 0, ready: false, nodes: [], uplinks: [], upstream: '' };
function bridge() {
  if (!window.exitflowRelays) throw new Error('بخش رله‌ها هنوز آماده نیست.');
  return window.exitflowRelays;
}
function Flag({ name }: { name: string }) {
  const code = name.split('-')[0]?.replace(/^uk$/, 'gb') || '';
  return /^[a-z]{2}$/.test(code) ? <img className="relay-flag" src={'/flags/' + code + '.png'} alt="" onError={(event) => { event.currentTarget.hidden = true; }} /> : null;
}

export function RelaysPanel() {
  const [snapshot, setSnapshot] = useState(() => window.exitflowRelays?.snapshot() ?? empty);
  const catalog = useQuery({ queryKey: ['mullvad-relays'], queryFn: () => bridge().catalog(), retry: false });
  const [query, setQuery] = useState('');
  const [country, setCountry] = useState('');
  const [city, setCity] = useState('');
  const [filter, setFilter] = useState('');
  const [hide, setHide] = useState(false);
  const [page, setPage] = useState(0);
  const [size, setSize] = useState(30);
  const [selected, setSelected] = useState<Record<string, string>>({});
  const [picked, setPicked] = useState<Record<string, string>>({});
  const [dialog, setDialog] = useState<RelayDialogRequest | null>(null);
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const mounted = useRef(true);
  const clickTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const hold = useRef<{ id: number; x: number; y: number; timer: ReturnType<typeof setTimeout> } | null>(null);
  const heldCard = useRef<HTMLElement | null>(null);
  const sessionId = useRef(snapshot.session);

  useEffect(() => {
    mounted.current = true;
    const update = (event: WindowEventMap['exitflow:relays-update']) => {
      const next = event.detail;
      setSnapshot(next);
      setSelected((current) => Object.fromEntries(Object.entries(current).filter(([name, id]) => next.nodes.some((node) => node.name === name && node.id === id))));
      if (sessionId.current !== next.session || !next.monitoring) {
        sessionId.current = next.session;
        setSelected({}); setDialog(null); setStatus(''); setPicked({});
      }
    };
    const load = () => { void catalog.refetch(); };
    const notify = (event: WindowEventMap['exitflow:relays-status']) => setStatus(event.detail.message);
    window.addEventListener('exitflow:relays-update', update);
    window.addEventListener('exitflow:relays-load', load);
    window.addEventListener('exitflow:relays-status', notify);
    const saved = window.exitflowRelays?.snapshot();
    if (saved) { setSnapshot(saved); sessionId.current = saved.session; }
    return () => {
      mounted.current = false;
      clearTimeout(clickTimer.current);
      clearTimeout(hold.current?.timer);
      window.removeEventListener('exitflow:relays-update', update);
      window.removeEventListener('exitflow:relays-load', load);
      window.removeEventListener('exitflow:relays-status', notify);
    };
  }, [catalog.refetch]);

  useEffect(() => {
    const escape = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !lock.current && !document.querySelector('dialog[open], details[open]')) setSelected({});
    };
    document.addEventListener('keydown', escape);
    return () => document.removeEventListener('keydown', escape);
  }, []);

  async function run(action: (session: RelaySession) => Promise<string | void>, confirm?: string, destructive = false) {
    if (lock.current) return false;
    lock.current = true; setBusy(true);
    let session: RelaySession | null = null;
    let release: (() => void) | undefined;
    let success = false;
    try {
      session = bridge().startSession();
      if (!session) throw new Error('ابتدا به روتر متصل شوید.');
      if (confirm && !await bridge().confirm(confirm, destructive)) return false;
      assertCurrent(session);
      if (!mounted.current) return false;
      release = session.begin();
      setStatus('در حال انجام…');
      const result = await action(session);
      assertCurrent(session);
      if (mounted.current) setStatus(result || 'انجام شد');
      success = true;
    } catch (error) {
      if (mounted.current && (!session || session.isCurrent())) setStatus(message(error));
    } finally {
      if (session?.isCurrent()) {
        try { await session.refresh(); } catch (error) { if (mounted.current) setStatus((current) => current + ' · تازه‌سازی: ' + message(error)); }
      }
      release?.(); lock.current = false;
      if (mounted.current) setBusy(false);
    }
    return success;
  }

  const list = catalog.data ?? [];
  const countryOptions = [...new Set(list.map((relay) => relay.country).filter((value): value is string => Boolean(value)))].sort();
  const effectiveCountry = countryOptions.includes(country) ? country : '';
  const cityOptions = [...new Map(list.filter((relay) => relay.city && (!effectiveCountry || relay.country === effectiveCountry)).map((relay) => [cityKey(relay), relay])).values()].sort((a, b) => (a.city || '').localeCompare(b.city || ''));
  const effectiveCity = cityOptions.some((relay) => cityKey(relay) === city) ? city : '';
  const view = cards(list, snapshot, effectiveCountry, effectiveCity, query, filter, hide);
  const pages = Math.max(1, Math.ceil(view.length / size));
  const currentPage = Math.min(page, pages - 1);
  const disabled = busy || snapshot.busy || !snapshot.monitoring;
  const selection = Object.entries(selected).map(([name, id]) => ({ name, id }));

  function choose(title: string, hint: string, options: Relay[], current: string, apply: (name: string) => Promise<boolean | void>) {
    const opening = snapshot.session;
    setDialog({ title, hint, current, options: options.map((relay) => ({ value: relay.name, text: [relay.city, relay.name, relay.ip].filter(Boolean).join(' · ') })), apply: async (value) => {
      if (bridge().snapshot().session !== opening) throw new Error('اتصال روتر تغییر کرد. دوباره انتخاب کنید.');
      return apply(value);
    } });
  }
  function toggle(node: RelayNode) {
    if (disabled || !node.name.startsWith('mv-wg-')) return;
    setSelected((current) => { const next = { ...current }; if (next[node.name]) delete next[node.name]; else next[node.name] = node.id; return next; });
  }
  function cancelHold() {
    clearTimeout(hold.current?.timer);
    hold.current = null;
  }
  function startHold(event: PointerEvent<HTMLElement>, node: RelayNode | null) {
    heldCard.current = null;
    if (event.pointerType !== 'touch' || !event.isPrimary || disabled || !node?.name.startsWith('mv-wg-')
      || (event.target as Element).closest(cardControls)) return;
    cancelHold();
    const card = event.currentTarget;
    hold.current = {
      id: event.pointerId, x: event.clientX, y: event.clientY,
      timer: setTimeout(() => {
        heldCard.current = card;
        toggle(node);
      }, 500),
    };
  }
  function moveHold(event: PointerEvent<HTMLElement>) {
    const current = hold.current;
    if (current?.id === event.pointerId && Math.hypot(event.clientX - current.x, event.clientY - current.y) > 10) cancelHold();
  }
  function bodyClick(event: MouseEvent<HTMLElement>, node: RelayNode | null, double: boolean) {
    if (!node || (event.target as Element).closest(cardControls)) return;
    clearTimeout(clickTimer.current);
    if (heldCard.current === event.currentTarget) return;
    if (double) { event.preventDefault(); toggle(node); }
    else if (selection.length && event.detail === 1) clickTimer.current = setTimeout(() => toggle(node), 220);
  }
  function batch(operation: 'enable' | 'disable' | 'delete', all = false) {
    return run(async (session) => {
      const result = await bulk(session, operation, all ? null : selection, (text) => { if (mounted.current) setStatus(text); });
      if (!result.failed.length) setSelected({});
      if (result.failed.length) throw new Error(`انجام‌شده: ${result.done} · ناموفق: ${result.failed.join('، ')}`);
      return all ? result.done ? `${result.done} نود Mullvad حذف شد.` : 'پیر Mullvad روی روتر پیدا نشد.' : `انجام‌شده: ${result.done}`;
    }, !all && operation === 'delete' ? `${selection.length} پیر انتخاب‌شده و تخصیص کلاینت‌های آن‌ها حذف شوند؟` : undefined, operation === 'delete');
  }
  function extract(card: RelayCard) {
    void run(async (session) => {
      let done = 0;
      const failures: string[] = [];
      for (const relay of card.free) {
        assertCurrent(session);
        setStatus(`استخراج شهر: ${done + failures.length + 1} از ${card.free.length}`);
        try { await install(session, relay.name); done++; } catch (error) { assertCurrent(session); failures.push(relay.name + ': ' + message(error)); }
      }
      const result = `ساخته‌شده: ${done} نود` + (failures.length ? ' · ناموفق: ' + failures.join('، ') : '');
      if (!done && failures.length) throw new Error(result);
      return result;
    }, `${card.free.length} رلهٔ این شهر هر کدام به صورت یک نود جدا نصب شوند؟`);
  }

  return (
    <section className={`card relay-management${selection.length ? ' is-selecting' : ''}`} aria-busy={busy}>
      <div className="relay-board-head"><div><h2>لیست پیرها</h2><p>مرتب‌سازی بر اساس پینگ · برای انتخاب چندتایی دوبار کلیک کنید. خروجی هر نود را روی کارت خودش می‌توان عوض کرد.</p></div><div className="relay-board-tools">
        <button type="button" className="info compact" disabled={disabled || !snapshot.nodes.some((node) => node.name.startsWith('mv-wg-') && !node.disabled)} onClick={() => { void run(async (session) => {
          const nodes = snapshot.nodes.filter((node) => node.name.startsWith('mv-wg-') && !node.disabled);
          for (const [index, node] of nodes.entries()) { setStatus(`پینگ همگانی: ${index + 1} از ${nodes.length} · ${node.name}`); await session.test(node.name); }
          bridge().toast('پینگ همگانی', `${nodes.length} نود بررسی شد`);
          return `پینگ همگانی تمام شد · ${nodes.length} نود`;
        }); }}>پینگ همگانی</button><span className="relay-board-count">{snapshot.nodes.filter((node) => node.name.startsWith('mv-wg-')).length} پیر</span>
      </div></div>
      <div className="relay-body">
        <div className="relay-toolbar">
          <input type="search" aria-label="جستجوی رله" placeholder="جستجوی کشور، شهر، نام رله یا IP" value={query} onChange={(event) => { setQuery(event.target.value); setPage(0); }} />
          <select aria-label="فیلتر کشور" value={effectiveCountry} onChange={(event) => { setCountry(event.target.value); setCity(''); setPage(0); }}><option value="">همهٔ کشورها</option>{countryOptions.map((value) => <option key={value} value={value}>{snapshot.uplinkLabels?.[value] || value}</option>)}</select>
          <select aria-label="فیلتر شهر" value={effectiveCity} onChange={(event) => { setCity(event.target.value); setPage(0); }}><option value="">همهٔ شهرها</option>{cityOptions.map((relay) => <option key={cityKey(relay)} value={cityKey(relay)}>{relay.city}{effectiveCountry ? '' : ' · ' + relay.country}</option>)}</select>
          <select aria-label="فیلتر وضعیت نصب" value={filter} onChange={(event) => { setFilter(event.target.value); setPage(0); }}><option value="">همهٔ وضعیت‌های نصب</option><option value="installed">نصب‌شده روی روتر</option><option value="available">نصب‌نشده</option></select>
          <button type="button" disabled={disabled} onClick={() => { void run(async (session) => { await session.refresh(); }); }}>تازه‌سازی وضعیت روتر</button>
          <button type="button" className="danger" disabled={disabled} onClick={() => { const opening = snapshot.session; setDialog({ title: 'ریست پیرها', hint: 'همهٔ نودهای Mullvad و تخصیص کلاینت‌های آن‌ها حذف می‌شوند. این عملیات برگشت‌پذیر نیست.', apply: async () => { if (bridge().snapshot().session !== opening) throw new Error('اتصال روتر تغییر کرد.'); return batch('delete', true); } }); }}>ریست پیرها</button>
        </div>
        {selection.length > 0 && <div className="relay-select-bar"><div className="relay-select-bar-actions">{(['delete', 'disable', 'enable'] as const).map((operation) => <button key={operation} type="button" className={operation === 'delete' ? 'danger relay-select-delete' : 'relay-select-ghost'} disabled={disabled} onClick={() => { void batch(operation); }}>{operation === 'delete' ? 'حذف انتخاب‌شده‌ها' : operation === 'disable' ? 'غیرفعال‌کردن' : 'فعال‌کردن'}</button>)}<button type="button" className="relay-select-cancel" disabled={busy} onClick={() => setSelected({})}>انصراف</button></div><strong role="status">{selection.length} پیر انتخاب شده</strong></div>}
        <div className="relay-feedback"><label className="switch"><input type="checkbox" checked={hide} onChange={(event) => { setHide(event.target.checked); setPage(0); }} /><span className="switch-ui" aria-hidden="true" /><span>مخفی‌کردن نودهای خاموش</span></label><span role="status">{catalog.isPending ? 'در حال خواندن فهرست…' : `${list.length} رله در فهرست`}</span><span role="status">{status}</span></div>
        {catalog.error && <p role="alert">{catalog.error.message}<button type="button" onClick={() => { void catalog.refetch(); }}>تلاش دوباره</button></p>}
        <div id="relayCatalogRows">
          {view.slice(currentPage * size, (currentPage + 1) * size).map((card) => {
            const node = card.node;
            const choices = card.city.relays.filter((relay) => free(relay, snapshot.nodes, node?.name));
            const current = card.city.relays.find((relay) => relay.ip && relay.ip === node?.peer?.endpoint && relay.publicKey === node.peer.publicKey);
            const chosen = choices.find((relay) => relay.name === picked[card.city.key]) || choices[0];
            const selectable = node?.name.startsWith('mv-wg-');
            const presence = !node ? 'missing' : node.disabled ? 'off' : 'on';
            const installOne = (name: string) => run((session) => install(session, name));
            const action = (label: string, callback: () => void, inactive = false, style = 'info', icon = 'swap') => <button key={label} type="button" className={`relay-icon ${style}`} data-icon={icon} title={label} aria-label={`${label} ${node?.name || card.city.city}`} disabled={disabled || inactive} onClick={callback}><Icon name={icon} /></button>;
            return <section key={node?.name || card.city.key} className="relay-city" data-installed={Boolean(node)} data-presence={presence} data-selected={Boolean(node && selected[node.name])} aria-selected={node ? Boolean(selected[node.name]) : undefined} data-selectable={selectable || undefined}
              tabIndex={selectable && !disabled ? 0 : undefined}
              onKeyDown={(event) => {
                if (selectable && node && event.target === event.currentTarget && (event.key === ' ' || event.key === 'Enter')) {
                  event.preventDefault();
                  if (!event.repeat) toggle(node);
                }
              }}
              onPointerDown={(event) => startHold(event, node)}
              onPointerMove={moveHold}
              onPointerUp={cancelHold}
              onPointerCancel={cancelHold}
              onContextMenu={(event) => { if (hold.current || heldCard.current === event.currentTarget) event.preventDefault(); }}
              onMouseDown={(event) => { if (event.detail > 1 && !(event.target as HTMLElement).closest('button,input,select,label')) event.preventDefault(); }} onClick={(event) => bodyClick(event, node, false)} onDoubleClick={(event) => bodyClick(event, node, true)}>
              <header className="relay-city-header">{card.city.country && <Flag name={card.city.relays[0]?.name || ''} />}<h3>{[card.city.city, card.city.country].filter(Boolean).join(' · ')}</h3></header>
              <div className="relay-peer" data-presence={presence} data-health={node?.healthState}>
                <div className="relay-peer-title"><strong dir="ltr">{node ? current?.name || node.name : chosen?.name || 'رلهٔ فعال موجود نیست'}</strong><span className="relay-state">{node?.state || (snapshot.ready ? 'نصب نشده' : 'روتر متصل نیست')}</span></div>
                <span className="relay-meta relay-endpoint" dir="ltr">{node ? node.endpoint || current?.ip || node.peer?.endpoint : chosen?.ip}</span>
                {node?.name.startsWith('mv-wg-') && <label className="uplink-modem"><span>خروجی</span><select dir="auto" aria-label={'خروجی ' + node.name} value={node.exit.startsWith(smartExit) ? smartExit : node.exit} disabled={disabled} onChange={(event) => { const value = event.target.value; void run((session) => setEgress(session, node.name, value, node.exit, snapshot.uplinks)); }}><option value="">مسیر پیش‌فرض</option><option value={smartExit}>انتخاب هوشمند</option>{snapshot.uplinks.map((value) => <option key={value} value={value}>{snapshot.uplinkLabels?.[value] || value}</option>)}{node.exit && !node.exit.startsWith(smartExit) && !snapshot.uplinks.includes(node.exit) && <option value={node.exit}>{snapshot.uplinkLabels?.[node.exit] || node.exit} (در دسترس نیست)</option>}</select><small>{node.exitNote}</small></label>}
                {node && <><div className="relay-metrics"><div><span>آخرین هندشیک</span><strong>{node.handshake}</strong></div><div><strong>{node.clients}</strong><span>کلاینت‌ها</span></div><div className="relay-metric-wide"><strong>{node.latency}</strong><span>آخرین پینگ</span></div></div><div className="relay-traffic"><div className="relay-rx"><span><Icon name="down" size={13} className="inline-icon" /> دریافت</span><strong dir="ltr">{node.rxSpeed}</strong><small dir="ltr">{node.rx}</small></div><div className="relay-tx"><span><Icon name="up" size={13} className="inline-icon" /> ارسال</span><strong dir="ltr">{node.txSpeed}</strong><small dir="ltr">{node.tx}</small></div></div></>}
                <footer className="relay-actions">
                   {node && <InterfaceQrButton session={snapshot.session} name={node.name} disabled={disabled} />}
                   {node && action('دانلود', () => { void run(async () => { await downloadInterfaceConfig(snapshot.session, node.name); }); }, false, 'info', 'download')}
                   {node && <>{action(node.disabled ? 'فعال' : 'غیرفعال', () => { void run((session) => setDisabled(session, node.name, !node.disabled)); }, false, 'info', 'power')}{action('تست لحظه‌ای ارتباط', () => { void run(async (session) => { const text = await session.test(node.name); bridge().toast('تست پینگ · ' + node.name, text); return text; }); }, node.disabled, 'info', 'ping')}{action('تست ترافیک', () => { void run(async (session) => { const text = await session.test(node.name, true); bridge().toast('تست ترافیک · ' + node.name, text); return text; }); }, node.disabled, 'info', 'traffic')}{action('MTR و عیب‌یابی', () => bridge().diagnose(node.name), false, 'info', 'trace')}{action('راه‌اندازی مجدد', () => { void run((session) => restart(session, node.name)); }, node.disabled, 'warning', 'restart')}{node.name.startsWith('mv-wg-') && action('حذف', () => { void run((session) => deleteNode(session, node), 'با حذف این رله، تخصیص کلاینت‌های آن پاک می‌شود. ادامه می‌دهید؟', true); }, false, 'danger', 'remove')}</>}
                   {snapshot.ready && choices.length > 0 && (!node || node.peer) && (node ? choices.some((relay) => relay.name !== current?.name) && action('تغییر رله', () => choose('تغییر رله', node.name, choices, current?.name || choices[0]!.name, (name) => name === current?.name ? Promise.resolve() : run((session) => change(session, node, choices.find((relay) => relay.name === name)!))), false, 'info', 'swap') : <>{action('انتخاب رله', () => choose('انتخاب رله', 'رله‌ای که به عنوان نود نصب می‌شود', choices, chosen?.name || '', async (name) => { setPicked((values) => ({ ...values, [card.city.key]: name })); }), false, 'info', 'swap')}{action('نصب رلهٔ انتخاب‌شده', () => { if (chosen) void installOne(chosen.name); }, !chosen, 'success', 'install')}</>)}
                   {card.installMore && action('نصب رلهٔ آزاد', () => { if (card.free.length === 1) void installOne(card.free[0]!.name); else choose('نصب رله', 'رلهٔ آزاد به عنوان نود جدید نصب می‌شود', card.free, card.free[0]!.name, installOne); }, false, 'success', 'install')}
                   {card.extract && action('استخراج شهر', () => extract(card), false, 'success', 'extract')}
                </footer>
              </div>
            </section>;
          })}
        </div>
        {!view.length && !catalog.isPending && <p className="empty">کارتی برای نمایش نیست</p>}
        <nav className="relay-pagination" aria-label="صفحه‌بندی رله‌ها"><button type="button" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>قبلی</button><span>{Array.from({ length: Math.min(5, pages) }, (_, index) => Math.max(0, Math.min(currentPage - 2, pages - 5)) + index).map((value) => <button type="button" key={value} aria-label={`صفحهٔ ${value + 1}`} aria-current={value === currentPage ? 'page' : undefined} onClick={() => setPage(value)}>{value + 1}</button>)}</span><span aria-live="polite">{view.length ? `صفحهٔ ${currentPage + 1} از ${pages} · ${view.length} کارت` : 'کارتی برای نمایش نیست'}</span><label>تعداد در صفحه<select value={size} onChange={(event) => { setSize(Number(event.target.value)); setPage(0); }}>{[8, 16, 30, 60].map((value) => <option key={value} value={value}>{snapshot.uplinkLabels?.[value] || value}</option>)}</select></label><button type="button" disabled={currentPage === pages - 1} onClick={() => setPage(currentPage + 1)}>بعدی</button></nav>
      </div>
      {dialog && <RelayDialog request={dialog} close={() => setDialog(null)} />}
    </section>
  );
}
