import { useEffect, useRef, useState, type FormEvent } from 'react';
import { SstpPanel } from '../sstp/SstpPanel';
import { preferredPath } from '../sstp/SstpEditor';
import { SstpTools } from '../sstp/SstpTools';
import type { SstpEditorData, SstpSession, SstpSnapshot, SstpCard } from '../sstp/types';
import { matchesAgentPeer } from './peer-link.js';
import { DialogPicker } from './DialogPicker';
import { InterfaceIcon } from '../interfaces/InterfaceIcon';
import type { InterfaceCard, InterfacesSnapshot } from '../interfaces/types';
import type { AgentInventory, AgentParent, AgentPeer, AgentServer } from './types';

type NodeRecord = AgentParent & { server: AgentServer; peers: AgentPeer[]; capacity: number; unavailable?: boolean };
const emptySnapshot: InterfacesSnapshot = { session: 0, connected: false, busy: false, pingAllBusy: false, status: '', cards: [], modems: [] };

function isParent(value: AgentInventory['exits'][number]): value is AgentParent {
  return value.kind === 'interface' && (value.protocol === 'wireguard' || value.protocol === 'sstp');
}
function isPeer(value: AgentInventory['exits'][number]): value is AgentPeer {
  return value.kind === 'peer' && (value.protocol === 'wireguard' || value.protocol === 'sstp');
}
function label(node: AgentParent | AgentPeer) {
  return node.label?.trim() || (node.kind === 'peer' ? node.address : `${node.protocol.toUpperCase()} · ${node.id.slice(-4)}`);
}

function peerCard(cards: InterfaceCard[], node: NodeRecord, peer: AgentPeer) {
  return cards.find(card => matchesAgentPeer({
    serverPeerId: card.serverPeerId, serverParentExitId: card.serverParentExitId,
    serverExit: { id: card.serverExitId, serverId: card.serverId, host: card.serverHost, port: card.serverPort },
  }, node.server, node.id, peer.id));
}

function sstpCard(cards: SstpCard[], node: NodeRecord, peer: AgentPeer) {
  return cards.find(card => matchesAgentPeer(card, node.server, node.id, peer.id));
}

async function confirmRemoval(message: string) {
  return await window.exitflowFeedback?.confirm(message, {
    title: 'تأیید حذف', acceptLabel: 'حذف', destructive: true,
  }) ?? false;
}

export function NodeManagement() {
  const bridge = window.exitflowServers;
  const [tab, setTab] = useState<'wireguard' | 'sstp'>('wireguard');
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [inventoryError, setInventoryError] = useState('');
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<NodeRecord | null>(null);
  const [peerEditing, setPeerEditing] = useState<{ node: NodeRecord; peer: AgentPeer } | null>(null);
  const [routerRead, setRouterRead] = useState<'pending' | 'ready' | 'unavailable'>('pending');
  const [managing, setManaging] = useState<NodeRecord | null>(null);
  const refreshRequest = useRef(0);
  const mounted = useRef(true);
  const [sstp, setSstp] = useState<SstpSnapshot>(() => window.exitflowSstp?.getSnapshot() ?? { cards: [], monitoring: false, busy: false });
  const [sstpForm, setSstpForm] = useState<{ data: SstpEditorData; session: SstpSession; node: NodeRecord; peer: AgentPeer } | null>(null);
  const [sstpTool, setSstpTool] = useState<{ id: string; name: string; session: SstpSession } | null>(null);
  const [snapshot, setSnapshot] = useState<InterfacesSnapshot>(() => window.exitflowInterfaces?.snapshot() ?? emptySnapshot);

  async function refresh() {
    const token = ++refreshRequest.current;
    setBusy(true);
    try {
      const result: NodeRecord[] = [];
      const registered = bridge.getServers();
      const inventories = await Promise.all(registered.map(async server => {
        try { return { inventory: await bridge.inventory(server.id), error: '' }; }
        catch (reason) {
          const inventory = await bridge.cachedInventory?.(server.id).catch(() => null);
          return { inventory, error: reason instanceof Error ? reason.message : String(reason) };
        }
      }));
      if (!mounted.current || token !== refreshRequest.current) return;
      const failures: string[] = [];
      const unavailable = new Set<string>();
      for (const [index, response] of inventories.entries()) {
        const server = registered[index]!;
        if (response.error) {
          failures.push(server.label + ': ' + response.error);
          if (!response.inventory) unavailable.add(server.id);
        }
        const inventory = response.inventory;
        if (!inventory) continue;
        const parents = inventory.server_interfaces?.length
          ? inventory.server_interfaces.filter(isParent)
          : inventory.exits.filter(isParent);
        for (const node of parents) {
          const children = inventory.exits.filter(isPeer).filter(peer => peer.parent_id === node.id);
          const slots = inventory.peer_slots?.filter(slot => slot.parent_id === node.id).length ?? children.length;
          result.push({ ...node, server, peers: children, capacity: slots, unavailable: Boolean(response.error) });
        }
      }
      setNodes(current => [...result, ...current.filter(node => unavailable.has(node.server.id))
        .map(node => ({ ...node, unavailable: true }))]);
      setManaging(current => current ? result.find(node => node.id === current.id && node.server.id === current.server.id)
        || (unavailable.has(current.server.id) ? { ...current, unavailable: true } : null) : null);
      setEditing(current => current ? result.find(node => node.id === current.id && node.server.id === current.server.id)
        || (unavailable.has(current.server.id) ? { ...current, unavailable: true } : null) : null);
      setInventoryError(failures.join(' · '));
      return result;
    } catch (error) {
      if (mounted.current && token === refreshRequest.current) setInventoryError(error instanceof Error ? error.message : String(error));
    } finally { if (mounted.current && token === refreshRequest.current) setBusy(false); }
  }

  async function readServers() {
    const token = ++refreshRequest.current;
    setBusy(true);
    try {
      // A successful registry read publishes the server list and starts its inventory refresh.
      await bridge.read();
    } catch (error) {
      if (mounted.current && token === refreshRequest.current) {
        setInventoryError(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (mounted.current && token === refreshRequest.current) setBusy(false);
    }
  }

  useEffect(() => {
    mounted.current = true;
    const update = () => { void refresh(); };
    const onTabChange = (event: Event) => {
      if ((event as CustomEvent<{ tab: string }>).detail.tab === 'nodes') void readServers();
    };
    const interfaces = (event: WindowEventMap['exitflow:interfaces']) => setSnapshot(event.detail);
    const updateSstp = () => setSstp(window.exitflowSstp.getSnapshot());
    window.addEventListener('exitflow:sstp-update', updateSstp);
    window.addEventListener('exitflow:servers-update', update);
    window.addEventListener('exitflow:interfaces', interfaces);
    window.addEventListener('exitflow:tabchange', onTabChange);
    void readServers();
    return () => {
      mounted.current = false;
      refreshRequest.current++;
      window.removeEventListener('exitflow:sstp-update', updateSstp);
      window.removeEventListener('exitflow:servers-update', update);
      window.removeEventListener('exitflow:interfaces', interfaces);
      window.removeEventListener('exitflow:tabchange', onTabChange);
    };
  }, []);

  const managedProtocol = managing?.protocol;
  const routerSession = snapshot.session;
  const routerConnected = snapshot.connected;
  useEffect(() => {
    if (!managedProtocol) return;
    let current = true;
    setRouterRead('pending');
    const read = async () => {
      if (!routerConnected) { setRouterRead('unavailable'); return; }
      try {
        const loaded = managedProtocol === 'sstp' ? await window.exitflowSstp.refresh()
          : await window.exitflowInterfaces.refresh(routerSession);
        if (current) setRouterRead(loaded ? 'ready' : 'unavailable');
      } catch {
        if (current) setRouterRead('unavailable');
      }
    };
    void read();
    return () => { current = false; };
  }, [managedProtocol, routerSession, routerConnected]);

  async function peerAction(node: NodeRecord, peer: AgentPeer, action: PeerAction, value?: string) {
    if (node.unavailable || busy) return;
    if (action === 'edit') { setPeerEditing({ node, peer }); return; }
    const card = peerCard(snapshot.cards, node, peer);
    setBusy(true);
    setStatus('');
    try {
      if (action === 'install') {
        await window.exitflowInterfaces.attachAgentPeer(snapshot.session, node.server.id, node.id, peer.id);
        setStatus('مسیر خروجی Peer روی روتر آماده است.');
      } else if (action === 'restart' || action === 'power') {
        if (!snapshot.connected) throw new Error('ابتدا به CHR وصل شوید تا وضعیت Peer در هر دو سمت هماهنگ شود.');
        const enabled = peer.enabled && !card?.disabled;
        try {
          await window.exitflowInterfaces.manageAgentPeer(snapshot.session, node.server, node.id, peer.id,
            action === 'restart' ? action : enabled ? 'stop' : 'start', card?.name);
        } finally { await refresh(); }
      } else if (action === 'remove' && !card) {
        if (!snapshot.connected) throw new Error('ابتدا برای بررسی مسیر خروجی به روتر متصل شوید.');
        if (await confirmRemoval(`Peer «${label(peer)}» از سرور حذف شود؟ اگر به روتر دیگری وصل است، مسیر آن دیگر کار نمی‌کند.`)) {
          await bridge.request(node.server.id, { action: 'remove', id: peer.id });
          await refresh();
        }
      } else if (card && snapshot.connected) {
        await window.exitflowInterfaces.action(action, snapshot.session, card.name, value);
        if (action === 'remove') await refresh();
      }
    } catch (error) { setStatus(error instanceof Error ? error.message : String(error)); }
    finally { setBusy(false); }
  }

  async function performSstpAction(node: NodeRecord, peer: AgentPeer, action: SstpPeerAction) {
    if (node.unavailable || busy) return;
    if (action === 'edit') { setPeerEditing({ node, peer }); return; }
    const card = sstpCard(sstp.cards, node, peer);
    if (action === 'clients' && card) { window.exitflowSstp.addClient(card.id); setManaging(null); return; }
    setStatus('');
    setBusy(true);
    try {
      if (action === 'attach' || action === 'route' || action === 'ping') {
        const session = window.exitflowSstp.startSession();
        if (action === 'ping' && card) {
          setSstpTool({ id: card.id, name: card.name, session });
        } else {
          const data = await session.editor(action === 'attach' ? '' : card!.id);
          if (session.isCurrent()) setSstpForm({ data, session, node, peer });
        }
      } else if (action === 'mullvad' && card) {
        await window.exitflowSstp.mullvad(card.id);
        setStatus('مسیر پیش‌فرض Mullvad روی این Peer تنظیم شد.');
      } else if (action === 'restart' || action === 'power' || action === 'remove') {
        if (action === 'remove' && !card && !await confirmRemoval(`Peer «${label(peer)}» از سرور حذف شود؟`)) return;
        await window.exitflowSstp.managePeer(node.server, node.id, peer.id,
          action === 'power' ? peer.enabled && !card?.disabled ? 'stop' : 'start' : action);
        await refresh();
      }
    } catch (error) { setStatus(error instanceof Error ? error.message : String(error)); }
    finally { setBusy(false); }
  }

  async function addPeer(node: NodeRecord) {
    if (node.unavailable || node.activation_pending) return;
    setStatus('');
    try {
      await window.exitflowInterfaces.openTunnelCreate(snapshot.session, node.protocol, {
        ...node, agentParent: true, serverId: node.server.id
      });
    } catch (error) { setStatus(error instanceof Error ? error.message : String(error)); }
  }

  async function remove(node: NodeRecord) {
    if (node.unavailable) return;
    if (node.protocol === 'sstp' && node.peers.length) {
      setStatus('پیش از حذف نود SSTP، Peerهای آن را از پنجرهٔ مدیریت حذف کنید.');
      return;
    }
    if (!await confirmRemoval(`نود «${label(node)}» و Peerهای وابسته حذف شوند؟`)) return;
    setBusy(true);
    try {
      if (node.peers.length) {
        if (!snapshot.connected) throw new Error('برای پاک‌سازی خروجی‌های peer، ابتدا به RouterOS وصل شوید.');
        const egresses = node.peers.map(peer => peerCard(snapshot.cards, node, peer));
        if (egresses.some(card => !card)) throw new Error('یک خروجی peer روی RouterOS پیدا نشد؛ برای جلوگیری از منابع یتیم، node حفظ شد.');
        for (const card of egresses) await window.exitflowInterfaces.action('remove', snapshot.session, card!.name);
        const inventory = await bridge.inventory(node.server.id);
        if (inventory.exits.filter(isPeer).some(peer => peer.parent_id === node.id)) {
          throw new Error('حذف خروجی‌های peer کامل نشد؛ node حفظ شد.');
        }
      }
      await bridge.request(node.server.id, { action: 'remove', id: node.id, confirm_dependents: true });
      await refresh();
    } catch (error) { setStatus(error instanceof Error ? error.message : String(error)); }
    finally { setBusy(false); }
  }

  return <section className="card node-management" aria-busy={busy}>
    <div className="relay-board-head"><div><h2>مدیریت نودها</h2><p className="muted">مدیریت نودهای WireGuard و SSTP و Peerهای خروجی آن‌ها.</p></div><button type="button" className="success compact" disabled={busy || !snapshot.connected} onClick={async () => { try { await (tab === 'sstp' ? window.exitflowInterfaces.openTunnelCreate(snapshot.session, 'sstp', undefined, true)
        : window.exitflowInterfaces.action('createTunnel', snapshot.session)); } catch (error) { setStatus(String(error instanceof Error ? error.message : error)); } }}>ایجاد نود {tab === 'sstp' ? 'SSTP' : 'WireGuard'}</button></div>
    <div className="wireguard-subtabs" role="tablist" aria-label="مدیریت نودها"><button type="button" role="tab" aria-selected={tab === 'wireguard'} onClick={() => setTab('wireguard')}>WireGuard</button><button type="button" role="tab" aria-selected={tab === 'sstp'} onClick={() => { setTab('sstp'); void window.exitflowSstp?.refresh(); }}>SSTP</button></div>
    <div role="tabpanel" className="client-cards">{nodes.filter(node => node.protocol === tab).map(node => <article className="client-card node-card" key={node.server.id + ':' + node.id}>
      <header className="client-card-header"><div><strong>{label(node)}</strong><small className="muted" dir="ltr">{node.server.label} · {node.server.host}</small></div><span className={`badge${node.active && !node.unavailable && !node.activation_pending ? '' : ' is-offline'}`}>{node.unavailable ? 'سرور در دسترس نیست؛ آخرین وضعیت' : node.activation_pending ? 'در انتظار تکمیل ساخت' : node.active ? 'فعال' : 'متوقف'}</span></header>
      <div className="relay-meta" dir="ltr">{node.protocol === 'sstp' ? `TCP ${node.port}` : `${node.interface} · UDP ${node.port}`}</div>
      <div className="relay-metrics"><div><strong>{node.peers.length}</strong><span>Peer</span></div><div><strong>{Math.max(0, node.capacity - node.peers.length)}</strong><span>ظرفیت آزاد</span></div><div className="relay-metric-wide"><strong>{node.enabled ? 'Provisioned' : 'Disabled'}</strong><span>وضعیت سرویس</span></div></div>
      <footer className="relay-actions node-actions"><button type="button" className="relay-icon" title={`مدیریت peerهای ${label(node)}`} aria-label={`مدیریت peerهای ${label(node)}`} disabled={busy} onClick={() => setManaging(node)}><InterfaceIcon name="peers" /></button><button type="button" className="relay-icon" title={`ویرایش ${label(node)}`} aria-label={`ویرایش ${label(node)}`} disabled={busy || node.unavailable} onClick={() => setEditing(node)}><InterfaceIcon name="edit" /></button><button type="button" className="relay-icon" data-icon="remove" title={`حذف ${label(node)}`} aria-label={`حذف ${label(node)}`} disabled={busy || node.unavailable} onClick={() => { void remove(node); }}><InterfaceIcon name="remove" /></button></footer>
    </article>)}{!nodes.some(node => node.protocol === tab) && !busy && !inventoryError && <p className="empty">نود {tab.toUpperCase()} وجود ندارد.</p>}</div>
    {tab === 'sstp' && sstp.cards.some(card => !card.serverExit?.parent_id) && <SstpPanel individualOnly />}
    {editing && <NameEditDialog node={editing} serverId={editing.server.id} unavailable={editing.unavailable} close={() => setEditing(null)} saved={() => { setEditing(null); void refresh(); }} />}
    {managing && <PeerEgressDialog node={managing} snapshot={snapshot} routerRead={routerRead} busy={busy || Boolean(managing.unavailable) || routerRead === 'pending'}
      status={status} close={() => setManaging(null)} addPeer={() => void addPeer(managing)}
      sstp={sstp} sstpAction={(kind, peer) => void performSstpAction(managing, peer, kind)}
      action={(kind, peer, value) => void peerAction(managing, peer, kind, value)} />}
    {peerEditing && <NameEditDialog node={peerEditing.peer} serverId={peerEditing.node.server.id}
      close={() => setPeerEditing(null)} saved={() => { setPeerEditing(null); void refresh(); }} />}
    {sstpForm && <SstpAttachDialog data={sstpForm.data} busy={busy} status={status} close={() => setSstpForm(null)}
      save={async path => {
        if (!sstpForm.session.isCurrent()) { setStatus('اتصال CHR تغییر کرده است.'); return; }
        setBusy(true);
        try {
          await window.exitflowSstp.managePeer(sstpForm.node.server, sstpForm.node.id, sstpForm.peer.id,
            sstpForm.data.id ? 'route' : 'attach', path);
          setSstpForm(null);
        } catch (error) { setStatus(error instanceof Error ? error.message : String(error)); }
        finally { setBusy(false); }
      }} />}
    {sstpTool && <SstpTools {...sstpTool} open close={() => setSstpTool(null)} />}
    {inventoryError && <p role="alert">{inventoryError} <button type="button" className="compact"
      disabled={busy} onClick={() => void readServers()}>تلاش دوباره برای دریافت نودها</button></p>}
    <p role="status">{status}</p>
  </section>;
}

const routerActions = [
  ['route', 'انتخاب مسیر Mullvad'], ['ping', 'پینگ'], ['publicIp', 'بررسی IP خروجی'], ['traffic', 'تست ترافیک'],
] as const;
type PeerAction = (typeof routerActions)[number][0] | 'install' | 'modem' | 'edit' | 'power' | 'restart' | 'remove';

type SstpPeerAction = 'mullvad' | 'route' | 'ping' | 'clients' | 'attach' | 'edit' | 'power' | 'restart' | 'remove';

function PeerEgressDialog({ node, snapshot, routerRead, busy, status, close, addPeer, action, sstp, sstpAction }: {
  node: NodeRecord; snapshot: InterfacesSnapshot; routerRead: 'pending' | 'ready' | 'unavailable'; busy: boolean; status: string; close(): void; addPeer(): void;
  action(action: PeerAction, peer: AgentPeer, value?: string): void;
  sstp: SstpSnapshot;
  sstpAction(action: SstpPeerAction, peer: AgentPeer): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);
  const linkMessage = routerRead === 'pending' ? 'در حال بررسی اتصال روی CHR…'
    : routerRead === 'ready' ? 'به این روتر متصل نشده است.'
      : snapshot.connected ? 'وضعیت اتصال Peer از CHR دریافت نشد.' : 'ابتدا به CHR متصل شوید.';
  return <dialog ref={dialog} className="interface-tool-dialog node-peer-dialog" aria-labelledby="nodePeersTitle"
    onCancel={event => { event.preventDefault(); close(); }}>
    <header><h2 id="nodePeersTitle">Peerهای {label(node)}</h2></header>
    <div className="interface-edit-body"><div className="client-cards">
      {node.peers.map(peer => {
        if (peer.protocol === 'sstp') {
          const card = sstpCard(sstp.cards, node, peer);
          const actions: [SstpPeerAction, string, boolean][] = [
            ['edit', 'ویرایش Peer', false], ['power', peer.enabled && !card?.disabled ? 'توقف' : 'شروع', !snapshot.connected || (!card && routerRead !== 'ready')],
            ['restart', 'ریستارت', !snapshot.connected || !peer.active || (!card && routerRead !== 'ready')], ['remove', 'حذف', !snapshot.connected || (!card && routerRead !== 'ready')],
          ];
          if (card) actions.unshift(['route', 'ویرایش مسیر CHR', !snapshot.connected], ['mullvad', 'انتخاب مسیر Mullvad', !snapshot.connected || card.disabled], ['ping', 'پینگ و عیب‌یابی', !snapshot.connected],
            ['clients', 'افزودن دستگاه', !snapshot.connected || card.disabled]);
          else actions.unshift(['attach', 'اتصال به CHR', routerRead !== 'ready' || !peer.active]);
          return <article className="client-card" key={peer.id}>
            <header className="client-card-header"><div><strong>{label(peer)}</strong><small dir="ltr">{peer.address} · TCP {peer.endpoint_port}</small></div>
              <span className="badge">{card?.state || (peer.active ? 'آمادهٔ اتصال' : 'متوقف')}</span></header>
            <div className="relay-metrics"><div><strong dir="ltr">{card?.local || peer.remote}</strong><span>IPv4 تونل CHR</span></div>
              <div><strong dir="ltr">{card?.probe || '—'}</strong><span>آخرین پینگ</span></div>
              <div className="relay-metric-wide"><strong dir="ltr">{card?.traffic || '—'}</strong><span>ترافیک SSTP</span></div></div>
            {!card && <p className="muted">{linkMessage}</p>}
            <footer className="relay-actions">{actions.map(([kind, title, disabled]) =>
              <button type="button" className="relay-icon" key={kind} title={title} aria-label={`${title} ${label(peer)}`}
                data-icon={kind === 'attach' ? 'install' : kind === 'clients' ? 'peers' : kind === 'mullvad' ? 'route' : kind}
                disabled={busy || sstp.busy || disabled} onClick={() => sstpAction(kind, peer)}>
                <InterfaceIcon name={kind === 'attach' ? 'install' : kind === 'clients' ? 'peers' : kind === 'mullvad' ? 'route' : kind} /></button>)}</footer>
          </article>;
        }
        const card = peerCard(snapshot.cards, node, peer);
        const actions: [PeerAction, string, boolean][] = [
          ['edit', 'ویرایش Peer', false],
          ['power', peer.enabled && !card?.disabled ? 'توقف' : 'شروع', !snapshot.connected || (!card && routerRead !== 'ready')],
          ['restart', 'ریستارت', !snapshot.connected || !peer.active || (!card && routerRead !== 'ready')],
          ['remove', 'حذف', !snapshot.connected || (!card && routerRead !== 'ready')],
        ];
        if (!card) actions.unshift(['install', 'اتصال به روتر', routerRead !== 'ready' || !peer.active]);
        if (card) actions.unshift(...routerActions.map(([kind, title]): [PeerAction, string, boolean] =>
          [kind, title, !snapshot.connected || card.disabled || (peer.allowed_mode === 'node' && kind !== 'ping')]));
        return <article className={`client-card${card?.offline ? ' is-offline' : ''}`} key={peer.id}>
          <header className="client-card-header"><div><strong>{label(peer)}</strong><small className="muted" dir="ltr">{peer.address} · {card?.name || peer.interface}</small></div><span className="badge">{peer.activation_pending ? 'در انتظار تکمیل' : card?.state || (peer.active ? 'فعال' : 'متوقف')}</span></header>
          <div className="relay-metrics"><div><strong title={card?.pingTitle}>{card?.ping || '—'}</strong><span>آخرین پینگ</span></div><div><strong dir="ltr">{card?.publicIp || '—'}</strong><span>IP خروجی</span></div><div className="relay-metric-wide"><strong>{card?.handshake || '—'}</strong><span>آخرین هندشیک</span></div></div>
          {peer.remote && <div className="relay-meta">آدرس تونلی CHR <bdi>{peer.remote}/32</bdi></div>}
          {card?.test && <div className="relay-meta">{card.test}</div>}
          {!card && <p className="muted">{linkMessage}</p>}
          {card && <div className="uplink-modem">مودم خروجی CHR
            <DialogPicker label={`مودم خروجی ${label(peer)}`} value={card.modem}
              disabled={busy || !snapshot.connected || snapshot.busy} onChange={value => action('modem', peer, value)}
              options={[
                { value: '', label: 'مودم پیش‌فرض' }, { value: 'smart', label: 'انتخاب هوشمند' },
                ...snapshot.modems,
                ...(card.modem && card.modem !== 'smart' && !snapshot.modems.some(modem => modem.value === card.modem)
                  ? [{ value: card.modem, label: card.modem + ' (در دسترس نیست)' }] : []),
              ]} /><small>{card.modemNote}</small>
          </div>}
          <footer className="relay-actions">{actions.map(([kind, title, disabled]) =>
            <button type="button" key={kind} className="relay-icon" data-icon={kind} title={title}
              aria-label={`${title} ${label(peer)}`} disabled={busy || disabled}
              aria-pressed={kind === 'route' ? card?.selected : kind === 'power' ? peer.enabled && !card?.disabled : undefined}
              onClick={() => action(kind, peer)}><InterfaceIcon name={kind} /></button>)}</footer>
        </article>;
      })}
      {!node.peers.length && <p className="empty">هنوز Peerای برای این نود ساخته نشده است.</p>}
    </div></div>
    <footer className="interface-edit-footer"><p role="status">{status}</p><div className="interface-edit-actions"><button type="button" className="success" disabled={busy || !snapshot.connected || node.activation_pending || node.capacity <= node.peers.length} onClick={addPeer}>افزودن Peer و خروجی</button><button type="button" onClick={close}>بستن</button></div></footer>
  </dialog>;
}

function NameEditDialog({ node, serverId, unavailable, close, saved }: {
  node: AgentParent | AgentPeer; serverId: string; unavailable?: boolean; close(): void; saved(): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const submitting = useRef(false);
  const [value, setValue] = useState(label(node));
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [inheritDefaults, setInheritDefaults] = useState(false);
  const [allowedMode, setAllowedMode] = useState(node.kind === 'peer' ? node.allowed_mode ?? 'internet' : 'internet');
  const subject = node.kind === 'peer' ? 'Peer' : 'نود';
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting.current || unavailable || !value.trim()) return;
    submitting.current = true;
    setBusy(true);
    setStatus('');
    const changes: Record<string, unknown> = { label: value.trim() };
    const data = new FormData(event.currentTarget);
    if (node.kind === 'interface') {
      const endpoint = String(data.get('endpoint') ?? '').trim();
      const port = String(data.get('endpoint_port') ?? '');
      const keepalive = Number(data.get('keepalive'));
      if (endpoint !== node.endpoint) changes.endpoint = endpoint;
      if (port !== String(node.endpoint_port ?? '')) changes.endpoint_port = port ? Number(port) : null;
      if (keepalive !== (node.keepalive ?? (node.protocol === 'sstp' ? 60 : 25))) changes.keepalive = keepalive;
    } else if (inheritDefaults) {
      changes.inherit_defaults = true;
    } else {
      const endpoint = String(data.get('peer_endpoint') ?? '').trim();
      const port = String(data.get('peer_endpoint_port') ?? '');
      if (endpoint !== node.endpoint) changes.endpoint = endpoint || null;
      if (port !== String(node.endpoint_port ?? '')) changes.endpoint_port = port ? Number(port) : null;
    }
    if (node.kind === 'peer' && allowedMode !== (node.allowed_mode ?? 'internet')) changes.allowed_mode = allowedMode;
    try { await window.exitflowServers.request(serverId, { action: 'update', id: node.id, ...changes }); saved(); }
    catch (error) { setStatus(error instanceof Error ? error.message : String(error)); }
    finally { submitting.current = false; setBusy(false); }
  }
  return <dialog ref={dialog} className="interface-tool-dialog" aria-labelledby="nodeEditTitle"
    onCancel={event => { event.preventDefault(); if (!submitting.current) close(); }}>
    <form onSubmit={submit}><header><h2 id="nodeEditTitle">ویرایش {subject}</h2></header>
      <div className="interface-edit-body"><label>نام نمایشی {subject}<input autoFocus required maxLength={60}
        value={value} disabled={busy || unavailable} onChange={event => setValue(event.target.value)} /></label>
        {node.kind === 'interface' && <>
          <label>Endpoint پیش‌فرض CHR<input name="endpoint" dir="ltr" maxLength={253} defaultValue={node.endpoint} required={node.protocol === 'wireguard'} /></label>
          <label>پورت پیش‌فرض Endpoint<input name="endpoint_port" dir="ltr" type="number" min={1} max={65535}
            defaultValue={node.endpoint_port} placeholder={String(node.port)} /></label>
          <label>Persistent Keepalive پیش‌فرض (ثانیه)<input name="keepalive" dir="ltr" type="number" min={node.protocol === 'sstp' ? 5 : 0} max={node.protocol === 'sstp' ? 3600 : 65535}
            defaultValue={node.keepalive ?? (node.protocol === 'sstp' ? 60 : 25)} required /></label>
          <p className="muted">این پیش‌فرض‌ها هنگام ساخت، شروع یا ریستارت روی Peerهایی که از نود ارث می‌برند اعمال می‌شوند.</p>
        </>}
        {node.kind === 'peer' && <>
          <div>مقصدهای مجاز CHR
            <DialogPicker name="allowed_mode" label="مقصدهای مجاز CHR" value={allowedMode}
              disabled={busy || Boolean(unavailable)} onChange={value => {
                if (value === 'node' || value === 'internet') setAllowedMode(value);
              }} options={[
                { value: 'node', label: 'فقط آدرس تونلی نود (/32)' },
                { value: 'internet', label: 'کل اینترنت IPv4' },
              ]} />
            <small>تغییر مقصدها در شروع یا ریستارت بعدی روی CHR اعمال می‌شود.</small>
          </div>
          <label>Endpoint اختصاصی Peer<input name="peer_endpoint" dir="ltr" maxLength={253}
            defaultValue={node.endpoint} disabled={busy || unavailable || inheritDefaults} /></label>
          <label>پورت اختصاصی Endpoint<input name="peer_endpoint_port" dir="ltr" type="number" min={1} max={65535}
            defaultValue={node.endpoint_port} disabled={busy || unavailable || inheritDefaults} /></label>
          <p className="muted">برای ارث‌بری از نود، فیلد موردنظر را خالی کنید. تنظیمات در شروع یا ریستارت بعدی روی CHR اعمال می‌شوند.</p>
          <label className="tunnel-check"><input type="checkbox" name="inherit_defaults" disabled={busy || unavailable}
            checked={inheritDefaults} onChange={event => setInheritDefaults(event.target.checked)} />
            اعمال Endpoint، پورت و Keepalive پیش‌فرض نود در شروع یا ریستارت بعدی
          </label>
        </>}
        <p role="status">{unavailable ? 'سرور در دسترس نیست.' : status}</p>
      </div>
      <footer className="interface-edit-footer"><div className="interface-edit-actions">
        <button type="submit" className="success" disabled={busy || unavailable || !value.trim()}>ذخیره</button>
        <button type="button" disabled={busy} onClick={close}>بستن</button>
      </div></footer>
    </form>
  </dialog>;
}

function SstpAttachDialog({ data, busy, status, close, save }: {
  data: SstpEditorData; busy: boolean; status: string; close(): void;
  save(path: { uplink: string; gateway: string }): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const preferred = preferredPath(data.choices);
  const [uplink, setUplink] = useState(String(data.values.uplink || preferred?.uplink || ''));
  const [gateway, setGateway] = useState(String(data.values.gateway || preferred?.gateway || ''));
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);
  return <dialog ref={dialog} className="interface-tool-dialog" aria-labelledby="sstpAttachTitle"
    onCancel={event => { event.preventDefault(); if (!busy) close(); }}>
    <form onSubmit={event => { event.preventDefault(); save({ uplink, gateway }); }}>
      <header><h2 id="sstpAttachTitle">{data.id ? 'ویرایش مسیر CHR' : 'اتصال Peer SSTP به CHR'}</h2></header>
      <div className="interface-edit-body">
        <div>اینترنت خروجی
          <DialogPicker label="اینترنت خروجی SSTP" placeholder="انتخاب مسیر" disabled={busy} value={uplink} searchable
            options={data.uplinks.map(name => ({ value: name, label: name }))} onChange={value => {
              setUplink(value);
              setGateway(preferredPath(data.choices, value)?.gateway || '');
            }} />
        </div>
        <label>Gateway<input required dir="ltr" disabled={busy} value={gateway} onChange={event => setGateway(event.target.value)} /></label>
        <p role="status">{status}</p>
      </div>
      <footer className="interface-edit-footer"><div className="interface-edit-actions">
        <button type="submit" className="success" disabled={busy || !uplink}>{data.id ? 'ذخیره' : 'اتصال'}</button>
        <button type="button" disabled={busy} onClick={close}>انصراف</button>
      </div></footer>
    </form>
  </dialog>;
}
