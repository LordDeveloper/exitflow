import { InterfaceEndpointMetrics } from '../interfaces/InterfaceEndpointMetrics';
import { RestartWireguardButton } from '../interfaces/RestartWireguardButton';
import { usePeerSelection } from './usePeerSelection';
import { HostTcpOptimizationFields, NetworkOptimizationFields, optimizationProfileLabel } from './NetworkOptimizationFields';
import { networkOptimization } from './network-optimization.js';
import { reportError } from '../../shared/feedback/report-error';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { matchesAgentPeer } from './peer-link.js';
import { DialogPicker } from './DialogPicker';
import { ExistingNodesDialog } from './ExistingNodesDialog';
import { NodeRemovalDialog, type NodeRemovalProgress } from './NodeRemovalDialog';
import { previousDashboardNodes } from './node-membership.js';
import { Icon } from '../../shared/Icon';
import { downloadInterfaceConfig } from '../interfaces/download';
import { InterfaceDnsButton, InterfaceDnsCard, InterfaceDnsUsage } from '../interfaces/InterfaceDns';
import { InterfaceQrButton } from '../interfaces/InterfaceQrButton';
import type { InterfaceCard, InterfacesSnapshot } from '../interfaces/types';
import type { AgentInventory, AgentParent, AgentPeer, AgentServer } from './types';

type NodeRecord = AgentParent & { server: AgentServer; peers: AgentPeer[]; capacity: number; unavailable?: boolean };
const emptySnapshot: InterfacesSnapshot = { session: 0, connected: false, busy: false, pingAllBusy: false, status: '', cards: [], modems: [] };

const batchOptions = [
  { value: 'remove', label: 'حذف' },
  { value: 'ping', label: 'پینگ گرفتن' },
  { value: 'traffic', label: 'تست ترافیک' },
  { value: 'publicIp', label: 'دریافت آیپی خروجی' },
] as const;
type PeerBatchAction = (typeof batchOptions)[number]['value'];
const peerKey = (node: NodeRecord, peer: AgentPeer) => [node.server.id, node.id, peer.id].join(':');

function isParent(value: AgentInventory['exits'][number]): value is AgentParent {
  return value.kind === 'interface' && value.protocol === 'wireguard';
}
function isPeer(value: AgentInventory['exits'][number]): value is AgentPeer {
  return value.kind === 'peer' && value.protocol === 'wireguard';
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

function dashboardNode(node: NodeRecord, cards: InterfaceCard[]) {
  return { ...node, peers: node.peers.filter(peer => peer.dashboard_owned || peerCard(cards, node, peer)) };
}

function pingTargets(node: NodeRecord, cards: InterfaceCard[]) {
  return node.peers.flatMap(peer => {
    const card = peerCard(cards, node, peer);
    if (!card || card.disabled || !peer.enabled || peer.activation_pending
      || (peer.allowed_mode === 'node' && !node.local)) return [];
    return [{ name: card.name, target: peer.allowed_mode === 'node' ? node.local : undefined }];
  });
}

async function confirmRemoval(message: string) {
  return await window.exitflowFeedback?.confirm(message, {
    title: 'تأیید حذف', acceptLabel: 'حذف', destructive: true,
  }) ?? false;
}

const emptyPeerFilters = { search: '', status: '', server: '', modem: '', usage: '' };

export function NodeManagement({ view = 'nodes' }: { view?: 'nodes' | 'interfaces' | 'hidden' } = {}) {
  const bridge = window.exitflowServers;
  const [inventoryNodes, setNodes] = useState<NodeRecord[]>([]);
  const [filters, setFilters] = useState(emptyPeerFilters);
  const [inventoryError, setInventoryError] = useState('');
  const [status, setStatus] = useState('');
  const [selectedPeers, setSelectedPeers] = useState<Set<string>>(() => new Set());
  const [batchAction, setBatchAction] = useState<PeerBatchAction | ''>('');
  const batchRunning = useRef(false);
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<NodeRecord | null>(null);
  const [peerEditing, setPeerEditing] = useState<{ node: NodeRecord; peer: AgentPeer } | null>(null);
  const [routerRead, setRouterRead] = useState<'pending' | 'ready' | 'unavailable'>('pending');
  const [managedNode, setManaging] = useState<NodeRecord | null>(null);
  const [choosingNodes, setChoosingNodes] = useState(false);
  const removalRunning = useRef(false);
  const [removalTarget, setRemovalTarget] = useState<NodeRecord | null>(null);
  const [removalProgress, setRemovalProgress] = useState<NodeRemovalProgress | null>(null);
  const refreshRequest = useRef(0);
  const mounted = useRef(true);
  const [snapshot, setSnapshot] = useState<InterfacesSnapshot>(() => window.exitflowInterfaces?.snapshot() ?? emptySnapshot);

  const nodes = inventoryNodes.filter(node => bridge.hasNode(node.server.id, node.id)).map(node => dashboardNode(node, snapshot.cards));
  const managing = managedNode && dashboardNode(managedNode, snapshot.cards);
  const availableNodes = inventoryNodes.filter(node => !node.unavailable && !node.activation_pending && !bridge.hasNode(node.server.id, node.id));

  useEffect(() => {
    try {
      bridge.recoverNodes(previousDashboardNodes(inventoryNodes,
        snapshot.connected && routerRead === 'ready' ? snapshot.cards : []));
    } catch (error) { reportError('بازیابی نودهای قبلی انجام نشد', error); }
  }, [bridge, inventoryNodes, snapshot.connected, snapshot.cards, routerRead]);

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
      if (failures.length) reportError('دریافت وضعیت نودها', failures.join(' · '));
      return result;
    } catch (error) {
      if (mounted.current && token === refreshRequest.current) {
        setInventoryError(String(error));
        reportError('دریافت وضعیت نودها', error);
      }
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
        setInventoryError(String(error));
        reportError('دریافت سرورها', error);
      }
    } finally {
      if (mounted.current && token === refreshRequest.current) setBusy(false);
    }
  }

  useEffect(() => {
    mounted.current = true;
    const update = () => { void refresh(); };
    const onTabChange = (event: Event) => {
      const { tab } = (event as CustomEvent<{ tab: string }>).detail;
      if (tab === 'nodes' || tab === 'nodeInterfaces') void readServers();
    };
    const interfaces = (event: WindowEventMap['exitflow:interfaces']) => setSnapshot(event.detail);
    window.addEventListener('exitflow:servers-update', update);
    window.addEventListener('exitflow:interfaces', interfaces);
    window.addEventListener('exitflow:tabchange', onTabChange);
    void readServers();
    return () => {
      mounted.current = false;
      refreshRequest.current++;
      window.removeEventListener('exitflow:servers-update', update);
      window.removeEventListener('exitflow:interfaces', interfaces);
      window.removeEventListener('exitflow:tabchange', onTabChange);
    };
  }, []);

  const refreshLatest = useRef(refresh);
  refreshLatest.current = refresh;
  const busyLatest = useRef(busy);
  busyLatest.current = busy;
  useEffect(() => {
    if (view === 'hidden') return;
    const timer = window.setInterval(() => {
      if (!busyLatest.current && !removalRunning.current && !batchRunning.current) void refreshLatest.current();
    }, 15000);
    return () => window.clearInterval(timer);
  }, [view]);

  const managingId = managing?.id;
  const routerSession = snapshot.session;
  const routerConnected = snapshot.connected;
  useEffect(() => {
    setSelectedPeers(new Set());
    setBatchAction('');
  }, [routerSession, view]);

  useEffect(() => {
    if (view === 'hidden') return;
    let current = true;
    setRouterRead('pending');
    const read = async () => {
      if (!routerConnected) { setRouterRead('unavailable'); return; }
      try {
        const loaded = await window.exitflowInterfaces.refresh(routerSession);
        if (current) setRouterRead(loaded ? 'ready' : 'unavailable');
      } catch {
        if (current) setRouterRead('unavailable');
      }
    };
    void read();
    return () => { current = false; };
  }, [managingId, routerSession, routerConnected, view]);

  function applyRemoval(node: NodeRecord, peerId?: string) {
    const matches = (current: NodeRecord) => current.server.id === node.server.id && current.id === node.id;
    const update = (current: NodeRecord) => ({ ...current, peers: current.peers.filter(peer => peer.id !== peerId) });
    const updateOpen = (current: NodeRecord | null) => current && matches(current)
      ? peerId ? update(current) : null : current;
    setNodes(current => peerId
      ? current.map(item => matches(item) ? update(item) : item)
      : current.filter(item => !matches(item)));
    setManaging(updateOpen);
    setEditing(updateOpen);
  }

  async function peerAction(node: NodeRecord, peer: AgentPeer, action: PeerAction, value?: string) {
    if (node.unavailable || busy) return;
    if (action === 'edit') { setPeerEditing({ node, peer }); return; }
    const card = peerCard(snapshot.cards, node, peer);
    setBusy(true);
    setStatus('');
    try {
      if (action === 'install') {
        await window.exitflowInterfaces.attachAgentPeer(snapshot.session, node.server.id, node.id, peer.id);
        window.exitflowFeedback?.toast('Peer متصل شد', 'مسیر خروجی Peer روی روتر آماده است.');
      } else if (action === 'download') {
        if (!card || !snapshot.connected) throw new Error('Connect this WireGuard interface to the router before downloading its configuration.');
        await downloadInterfaceConfig(snapshot.session, card.name);
      } else if (action === 'restart' || action === 'power') {
        if (!snapshot.connected) throw new Error('ابتدا به CHR وصل شوید تا وضعیت Peer در هر دو سمت هماهنگ شود.');
        const enabled = peer.enabled && !card?.disabled;
        try {
          await window.exitflowInterfaces.manageAgentPeer(snapshot.session, node.server, node.id, peer.id,
            action === 'restart' ? (peer.active ? 'restart' : 'start') : enabled ? 'stop' : 'start', card?.name);
        } finally { await refresh(); }
      } else if (action === 'remove' && !card) {
        if (!snapshot.connected) throw new Error('ابتدا برای بررسی مسیر خروجی به روتر متصل شوید.');
        if (await confirmRemoval(`Peer «${label(peer)}» از سرور حذف شود؟ اگر به روتر دیگری وصل است، مسیر آن دیگر کار نمی‌کند.`)) {
          await bridge.request(node.server.id, { action: 'remove', id: peer.id });
          applyRemoval(node, peer.id);
        }
      } else if (action === 'ping' && peer.allowed_mode === 'node' && card && node.local && snapshot.connected) {
        await window.exitflowInterfaces.pingNodePeers(snapshot.session, [{ name: card.name, target: node.local }], () => {}, false);
      } else if (card && snapshot.connected) {
        const completed = await window.exitflowInterfaces.action(action, snapshot.session, card.name, value);
        if (action === 'remove' && completed === true) applyRemoval(node, peer.id);
      }
    } catch (error) { reportError('عملیات نود یا Peer انجام نشد', error); }
    finally { setBusy(false); }
  }

  const allPeers = inventoryNodes.map(node => dashboardNode(node, snapshot.cards)).flatMap(node => node.peers.map(peer => ({ node, peer, key: peerKey(node, peer) })));
  const filterTokens = filters.search.trim().toLocaleLowerCase().split(/\s+/).filter(Boolean);
  const peerDetails = view === 'interfaces' ? allPeers.map(item => ({ ...item, card: peerCard(snapshot.cards, item.node, item.peer) })) : [];
  const serverOptions = new Map(peerDetails.map(({ node }) => [String(node.server.id), node.server.label]));
  const modemOptions = [...new Set(peerDetails.map(({ card }) => card?.modemName).filter(Boolean))].sort();
  const visiblePeers = peerDetails.filter(({ node, peer, card }) => {
    const status = !peer.enabled || card?.disabled ? 'disabled'
      : node.unavailable || routerRead !== 'ready' ? 'unknown'
      : !card ? 'unlinked' : card.online ? 'online' : 'offline';
    const inUse = Boolean(card?.clientCount || card?.mullvadCount);
    const searchable = [label(peer), label(node), node.server.label, node.server.host, peer.id, peer.address,
      peer.remote, card?.name, card?.publicIp, card?.modemName, card?.endpoint].join(' ').toLocaleLowerCase();
    return filterTokens.every(token => searchable.includes(token))
      && (!filters.server || filters.server === String(node.server.id))
      && (!filters.modem || filters.modem === card?.modemName)
      && (!filters.status || filters.status === status)
      && (!filters.usage || (filters.usage === 'used' ? inUse : Boolean(card) && !inUse));
  });
  const filtersActive = Object.values(filters).some(Boolean);
  function updateFilters(next: typeof emptyPeerFilters) {
    setFilters(next);
    setSelectedPeers(new Set());
    setBatchAction('');
  }
  const selection = visiblePeers.filter(item => selectedPeers.has(item.key) && !item.node.unavailable);
  const batchDisabled = busy || snapshot.busy || snapshot.pingAllBusy || !snapshot.connected || routerRead !== 'ready';
  const selecting = selection.length > 0;
  function togglePeer(key: string) {
    if (batchRunning.current) return;
    setSelectedPeers(current => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  async function runPeerBatch() {
    if (!batchAction || !selecting || batchDisabled || batchRunning.current) return;
    const interfaces = window.exitflowInterfaces;
    const generation = snapshot.session;
    batchRunning.current = true;
    setBusy(true);
    setStatus('');
    let done = 0;
    const skipped: string[] = [];
    function removed(item: (typeof selection)[number]) {
      applyRemoval(item.node, item.peer.id);
      setSelectedPeers(current => {
        const next = new Set(current);
        next.delete(item.key);
        return next;
      });
      done++;
    }
    function currentRouter() {
      const current = interfaces.snapshot();
      if (!current.connected || current.session !== generation) throw new Error('اتصال به روتر تغییر کرد.');
      return current;
    }
    try {
      if (batchAction === 'remove') {
        const hasUnlinked = selection.some(({ node, peer }) => !peerCard(snapshot.cards, node, peer));
        const message = `${selection.length} Peer انتخاب‌شده حذف شوند؟ کلاینت‌های متصل روی این روتر به اینترنت عادی منتقل می‌شوند.`
          + (hasUnlinked ? ' اگر Peer روی روتر دیگری استفاده می‌شود، اتصال آن روتر قطع می‌شود.' : '');
        if (!await confirmRemoval(message)) return;
        if (!await interfaces.refresh(generation)) throw new Error('وضعیت خروجی‌های Peer از RouterOS دریافت نشد.');
        const current = currentRouter();
        const linked = new Map<string, (typeof selection)[number]>();
        const unlinked = [];
        for (const item of selection) {
          const card = peerCard(current.cards, item.node, item.peer);
          if (card) linked.set(card.name, item);
          else unlinked.push(item);
        }
        if (linked.size) await interfaces.removeNodePeerExits(generation, [...linked.keys()], name => {
          const item = linked.get(name);
          if (item) removed(item);
        });
        for (const item of unlinked) {
          currentRouter();
          await bridge.request(item.node.server.id, { action: 'remove', id: item.peer.id });
          removed(item);
        }
      } else {
        for (const { node, peer } of selection) {
          const card = peerCard(currentRouter().cards, node, peer);
          if (!card || card.disabled || !peer.enabled || peer.activation_pending
              || (peer.allowed_mode === 'node' && (batchAction !== 'ping' || !node.local))) {
            skipped.push(label(peer));
            continue;
          }
          try {
            if (batchAction === 'ping' && peer.allowed_mode === 'node') {
              await interfaces.pingNodePeers(generation, [{ name: card.name, target: node.local }], () => {}, false);
            } else {
              await interfaces.action(batchAction, generation, card.name);
            }
            done++;
          } catch (error) {
            reportError(label(peer), error);
            skipped.push(label(peer));
          }
        }
      }
      window.exitflowFeedback?.toast(batchOptions.find(option => option.value === batchAction)!.label,
        `${done} Peer پردازش شد${skipped.length ? ' · انجام نشد: ' + skipped.join('، ') : ''}`, Boolean(skipped.length));
    } catch (error) {
      reportError('عملیات گروهی Peer', done > 0 ? `${done} Peer پردازش شد · ${error instanceof Error ? error.message : String(error)}` : error);
    } finally {
      batchRunning.current = false;
      setBusy(false);
    }
  }

  async function pingAllPeers(node: NodeRecord) {
    if (busy || node.unavailable || !snapshot.connected) return;
    const peers = pingTargets(node, snapshot.cards);
    if (!peers.length) return;
    setBusy(true);
    try {
      await window.exitflowInterfaces.pingNodePeers(snapshot.session, peers, (done, total) =>
        setStatus(done === total ? '' : `پینگ همگانی · ${done + 1} از ${total}`));
      window.exitflowFeedback?.toast('پینگ همگانی پایان یافت', `${peers.length} Peer بررسی شد.`);
    } catch (error) {
      setStatus('');
      reportError('پینگ همگانی انجام نشد', error);
    } finally { setBusy(false); }
  }

  async function addPeer(node: NodeRecord, bulkPeers = false, customAddress = false) {
    if (node.unavailable || node.activation_pending) return;
    setStatus('');
    try {
      await window.exitflowInterfaces.openTunnelCreate(snapshot.session, node.protocol, {
        ...node, agentParent: true, serverId: node.server.id, bulkPeers, customAddress
      });
    } catch (error) { reportError('عملیات نود یا Peer انجام نشد', error); }
  }

  async function nodeAction(node: NodeRecord, action: 'start' | 'stop' | 'restart') {
    if (busy || node.unavailable || removalRunning.current) return;
    if (action !== 'start' && !await window.exitflowFeedback?.confirm(
      `نود «${label(node)}» ${action === 'stop' ? 'متوقف' : 'ریستارت'} شود؟ اتصال Peerهای این نود موقتاً قطع می‌شود.`,
      { title: action === 'stop' ? 'توقف نود' : 'ریستارت نود', acceptLabel: action === 'stop' ? 'توقف' : 'ریستارت', destructive: action === 'stop' }
    )) return;
    setBusy(true);
    try {
      await bridge.request(node.server.id, { action, id: node.id });
    } catch (error) { reportError('تغییر وضعیت نود انجام نشد', error); }
    finally { await refresh(); }
  }

  async function remove(node: NodeRecord, retry = false) {
    if (node.unavailable || removalRunning.current || busy) return;
    if (!retry && !await confirmRemoval(`نود «${label(node)}» از این داشبورد حذف شود؟ Peerهای همین داشبورد در سرور و روتر پاک می‌شوند؛ نود سرور و Peerهای داشبوردهای دیگر حفظ می‌شوند.`)) return;
    if (removalRunning.current) return;
    removalRunning.current = true;
    setRemovalTarget(node);
    setRemovalProgress({ name: label(node), stage: 'prepare', state: 'running', serverDone: 0, serverTotal: 0,
      routerDone: 0, routerTotal: 0, detail: 'در حال بررسی اتصال روتر و Peerهای وابسته…', startedAt: Date.now() });
    const progress = (changes: Partial<NodeRemovalProgress>) => setRemovalProgress(current => current && ({ ...current, ...changes }));
    setBusy(true);
    try {
      if (!snapshot.connected) throw new Error('برای پاک‌سازی خروجی‌های Peer، ابتدا به RouterOS وصل شوید.');
      const interfaces = window.exitflowInterfaces;
      if (!await interfaces.refresh(snapshot.session)) throw new Error('وضعیت خروجی‌های Peer از RouterOS دریافت نشد.');
      const current = interfaces.snapshot();
      if (!current.connected || current.session !== snapshot.session) throw new Error('اتصال به روتر تغییر کرد.');
      const linkedCards = current.cards.filter(card => card.serverParentExitId === node.id && matchesAgentPeer({
        serverPeerId: card.serverPeerId, serverParentExitId: card.serverParentExitId,
        serverExit: { id: card.serverExitId, serverId: card.serverId, host: card.serverHost, port: card.serverPort },
      }, node.server, node.id, card.serverPeerId || card.serverExitId));
      if (node.peers.length || linkedCards.length) {
        const linked = new Map<string, string>();
        const unlinked: AgentPeer[] = [];
        for (const peer of node.peers) {
          const card = peerCard(current.cards, node, peer);
          if (card) linked.set(card.name, peer.id);
          else if (peer.dashboard_owned) unlinked.push(peer);
          else throw new Error('اینترفیس Peer قدیمی روی این روتر پیدا نشد.');
        }
        const owned = node.peers.filter(peer => peer.dashboard_owned);
        for (const card of linkedCards) linked.set(card.name, card.serverPeerId || card.serverExitId || '');
        progress({ stage: 'server', serverTotal: owned.length, routerTotal: linked.size,
          detail: owned.length ? `در حال حذف گروهی ${owned.length} Peer از سرور…` : 'Peer جدیدی برای حذف از سرور وجود ندارد.' });
        const removedIds = new Set<string>();
        for (let offset = 0; offset < owned.length; offset += 32) {
          const chunk = owned.slice(offset, offset + 32).map(peer => peer.id);
          const result = await bridge.request(node.server.id, { action: 'bulk-remove', ids: chunk }) as { removed_ids?: string[] } | undefined;
          const acknowledged = result?.removed_ids;
          if (!Array.isArray(acknowledged) || chunk.some(id => !acknowledged.includes(id))) {
            throw new Error('سرور حذف تمام Peerهای این گروه را تأیید نکرد. برای بررسی وضعیت دوباره تلاش کنید.');
          }
          for (const id of chunk) removedIds.add(id);
          progress({ serverDone: removedIds.size });
        }
        progress({ stage: 'router', detail: 'در حال انتقال کلاینت‌ها و پاک‌سازی خروجی‌های روتر…' });
        if (linked.size || retry) {
          let completed = 0;
          await interfaces.removeNodePeerExits(current.session, [...linked.keys()], name => {
            applyRemoval(node, linked.get(name)!);
            progress({ routerDone: ++completed, detail: `خروجی ${name} حذف شد · ${completed} از ${linked.size}` });
          }, { serverRemoved: [...linked].filter(([, id]) => removedIds.has(id)).map(([name]) => name) });
        }
        for (const peer of unlinked) applyRemoval(node, peer.id);
      }
      progress({ stage: 'finish', detail: 'در حال به‌روزرسانی فهرست نودها…' });
      const final = interfaces.snapshot();
      if (!final.connected || final.session !== snapshot.session) throw new Error('اتصال به روتر تغییر کرد.');
      bridge.forgetNode(node.server.id, node.id);
      applyRemoval(node);
      progress({ state: 'done', detail: 'نود از فهرست این داشبورد حذف شد.' });
    } catch (error) {
      progress({ state: 'failed', error: error instanceof Error ? error.message : String(error), detail: 'حذف کامل نشد؛ نود برای تلاش مجدد در فهرست باقی مانده است.' });
    } finally { removalRunning.current = false; setBusy(false); }
  }

  const feedback = <>
    {inventoryError && <p><button type="button" className="compact" data-retry-nodes
      disabled={busy} onClick={() => void readServers()}>تلاش دوباره برای دریافت نودها</button></p>}
    <p role="status">{status}</p>
  </>;
  return <>
    <div id="tabNodes" className="tab-panel" role="tabpanel" hidden={view !== 'nodes'}>
      {view === 'nodes' && <section className="card node-management" aria-busy={busy}>
          <div className="relay-board-head"><h2>مدیریت نودهای WireGuard</h2>
            <button type="button" className="success compact" disabled={busy || !snapshot.connected} onClick={async () => {
              try {
                if (availableNodes.length) {
                  setChoosingNodes(true);
                  return;
                }
                await window.exitflowInterfaces.action('createTunnel', snapshot.session);
              }
              catch (error) { reportError('ساخت نود انجام نشد', error); }
            }}>ایجاد نود WireGuard</button>
          </div>
          <div className="client-cards">{nodes.map(node => <article className="client-card node-card" data-presence={(node.service_active === undefined ? node.enabled : node.active) ? 'on' : 'off'} key={node.server.id + ':' + node.id}>
            <header className="client-card-header"><div><strong>{label(node)}</strong><small className="muted" dir="ltr">{node.server.label} · {node.server.host}</small></div><span className={`badge${node.active && !node.unavailable && !node.activation_pending ? '' : ' is-offline'}`}>{node.unavailable ? 'سرور در دسترس نیست؛ آخرین وضعیت' : node.activation_pending ? 'در انتظار تکمیل ساخت' : node.active ? 'فعال' : 'متوقف'}</span></header>
            <div className="relay-meta" dir="ltr">{node.interface} · UDP {node.port}</div>
            <div className="relay-metrics">
              <div><strong>{node.peers.length}</strong><span>Peer</span></div>
              <div><strong>{Math.max(0, node.capacity - node.peers.length)}</strong><span>ظرفیت آزاد</span></div>
              <div className="relay-metric-wide"><strong>{node.service_active === undefined
                ? (node.enabled ? 'فعال در راه‌اندازی' : 'غیرفعال در راه‌اندازی')
                : (node.service_active ? 'در حال اجرا' : 'متوقف')}</strong><span>سرویس systemd</span></div>
              {node.auto_recovery !== undefined && <div><strong>{node.node_suspended ? 'توقف دستی' : node.auto_recovery ? 'فعال' : 'غیرفعال'}</strong><span>بازیابی خودکار</span></div>}
              {node.wg_optimization && <>
                <div className="relay-metric-wide"><strong>{optimizationProfileLabel(node.optimization_profile)}</strong><span>پروفایل بهینه‌سازی</span></div>
                <div><strong>{node.mss_enabled ? (node.mss_value ?? 1240) : 'خاموش'}</strong><span>TCP MSS</span></div>
                <div><strong>{node.block_quic ? 'مسدود' : 'مجاز'}</strong><span>QUIC</span></div>
              </>}
              {typeof node.tcp_bbr === 'boolean' && typeof node.tcp_mtu_probing === 'number' && <>
                <div><strong>{node.tcp_bbr ? 'روشن' : 'خاموش'}</strong><span>BBR سرور</span></div>
                <div><strong>{node.tcp_mtu_probing === 2 ? 'همیشه' : node.tcp_mtu_probing === 1 ? 'خودکار' : 'خاموش'}</strong><span>کشف MTU سرور</span></div>
              </>}
            </div>
            {node.last_error && <div className="node-last-error"><strong><Icon name="alert" size={14} />آخرین خطای نود</strong>
              <p dir="auto">{node.last_error}</p>{node.last_error_at && <time dateTime={new Date(node.last_error_at * 1000).toISOString()}>
                {new Date(node.last_error_at * 1000).toLocaleString('fa-IR')}</time>}</div>}
            <footer className="relay-actions node-actions"><button type="button" className="relay-icon" title={`مدیریت peerهای ${label(node)}`} aria-label={`مدیریت peerهای ${label(node)}`} disabled={busy} onClick={() => setManaging(inventoryNodes.find(row => row.server.id === node.server.id && row.id === node.id) ?? node)}><Icon name="peers" /></button><button type="button" className="relay-icon" title={`ویرایش ${label(node)}`} aria-label={`ویرایش ${label(node)}`} disabled={busy || node.unavailable} onClick={() => setEditing(node)}><Icon name="edit" /></button><button type="button" className="relay-icon" data-icon={node.node_suspended || !node.enabled ? 'start' : 'power'}
              title={node.node_suspended || !node.enabled ? 'شروع نود' : 'توقف نود'} aria-label={`${node.node_suspended || !node.enabled ? 'شروع' : 'توقف'} نود ${label(node)}`}
              disabled={busy || node.unavailable || node.activation_pending} onClick={() => void nodeAction(node, node.node_suspended || !node.enabled ? 'start' : 'stop')}>
              <Icon name={node.node_suspended || !node.enabled ? 'start' : 'power'} /></button>
            <button type="button" className="relay-icon" data-icon="restart" title="ریستارت نود" aria-label={`ریستارت نود ${label(node)}`}
              disabled={busy || node.unavailable || node.activation_pending} onClick={() => void nodeAction(node, 'restart')}><Icon name="restart" /></button><button type="button" className="relay-icon" data-icon="remove" title={`حذف ${label(node)}`} aria-label={`حذف ${label(node)}`} disabled={busy || node.unavailable} onClick={() => { void remove(node); }}><Icon name="remove" /></button></footer>
          </article>)}{!nodes.length && !busy && !inventoryError && <p className="empty">نود WireGuard وجود ندارد.</p>}</div>
          {feedback}
      </section>}
    </div>
    <div id="tabNodeInterfaces" className="tab-panel" role="tabpanel" hidden={view !== 'interfaces'}>
      {view === 'interfaces' && <section className="card node-management" aria-busy={busy || routerRead === 'pending'}>
        <div className="relay-board-head"><h2>اینترفیس‌های وایرگارد</h2><RestartWireguardButton snapshot={snapshot} disabled={busy} /></div>
        <details className="client-filters" open>
          <summary>جست‌وجو و فیلتر اینترفیس‌ها</summary>
          <fieldset className="client-filter-fields" disabled={busy} style={{ border: 0, padding: 0, margin: 0 }}>
            <label>جست‌وجوی اینترفیس<input type="search" value={filters.search} placeholder="نام، نود، IP یا شناسه"
              onChange={event => updateFilters({ ...filters, search: event.currentTarget.value })} /></label>
            <label>وضعیت اتصال<select value={filters.status} onChange={event => updateFilters({ ...filters, status: event.currentTarget.value })}>
              <option value="">همه</option><option value="online">آنلاین</option><option value="offline">بدون هندشیک</option>
              <option value="disabled">غیرفعال</option><option value="unlinked">اتصال‌نیافته به روتر</option><option value="unknown">نامشخص</option>
            </select></label>
            <label>سرور<select value={filters.server} onChange={event => updateFilters({ ...filters, server: event.currentTarget.value })}>
              <option value="">همهٔ سرورها</option>{[...serverOptions].map(([id, name]) => <option key={id} value={id}>{name}</option>)}
            </select></label>
            <label>مودم خروجی<select value={filters.modem} onChange={event => updateFilters({ ...filters, modem: event.currentTarget.value })}>
              <option value="">همهٔ مودم‌ها</option>{modemOptions.map(name => <option key={name} value={name}>{name}</option>)}
            </select></label>
            <label>استفاده<select value={filters.usage} onChange={event => updateFilters({ ...filters, usage: event.currentTarget.value })}>
              <option value="">همه</option><option value="used">دارای کلاینت یا Mullvad</option><option value="unused">بدون کلاینت و Mullvad</option>
            </select></label>
            {filtersActive && <button type="button" className="ghost" onClick={() => updateFilters(emptyPeerFilters)}>پاک کردن فیلترها</button>}
          </fieldset>
          <p role="status">{visiblePeers.length} از {allPeers.length} اینترفیس</p>
        </details>
        {selecting && <div className="peer-batch-tools">
          <span className="badge" role="status">{selection.length} Peer انتخاب شده</span>
          <DialogPicker label="عملیات گروهی Peer" placeholder="انتخاب عملیات" options={[...batchOptions]}
            value={batchAction} disabled={batchDisabled} onChange={value => {
              const option = batchOptions.find(item => item.value === value);
              if (option) setBatchAction(option.value);
            }} />
          <button type="button" className={batchAction === 'remove' ? 'danger' : 'success'}
            disabled={batchDisabled || !batchAction} onClick={() => void runPeerBatch()}>اجرا</button>
          <button type="button" className="ghost" disabled={busy} onClick={() => { setSelectedPeers(new Set()); setBatchAction(''); }}>لغو انتخاب</button>
        </div>}
        <div className="client-cards">
          {visiblePeers.map(({ node, peer, key }) =>
            <PeerCard key={key} node={node} peer={peer} snapshot={snapshot}
              routerRead={routerRead} showNode busy={busy || Boolean(node.unavailable) || routerRead === 'pending'}
              selected={selectedPeers.has(key)} selecting={selecting}
              toggle={batchDisabled || node.unavailable ? undefined : () => togglePeer(key)}
              action={(kind, target, value) => void peerAction(node, target, kind, value)} />)}
        </div>
        {!busy && allPeers.length > 0 && !visiblePeers.length && <p className="empty">اینترفیسی با این فیلترها پیدا نشد.</p>}
        {!busy && !inventoryError && !allPeers.length && <p className="empty">Peer وایرگارد وجود ندارد.</p>}
        {feedback}
      </section>}
    </div>
    {removalProgress && <NodeRemovalDialog progress={removalProgress}
      close={() => { setRemovalProgress(null); setRemovalTarget(null); }}
      retry={() => { if (removalTarget) void remove(removalTarget, true); }} />}
    {choosingNodes && <ExistingNodesDialog nodes={availableNodes.map(node => dashboardNode(node, snapshot.cards))}
      disabled={busy || snapshot.busy || !snapshot.connected} close={() => setChoosingNodes(false)}
      add={selected => {
        try {
          for (const node of selected) bridge.addNode(node.server.id, node.id);
          setChoosingNodes(false);
        } catch (error) { reportError('افزودن نودها انجام نشد', error); }
      }}
      createNew={() => {
        setChoosingNodes(false);
        void window.exitflowInterfaces.action('createTunnel', snapshot.session).catch(error => reportError('ساخت نود انجام نشد', error));
      }} />}
    {editing && <NameEditDialog node={editing} server={editing.server} session={snapshot.session} unavailable={editing.unavailable} close={() => setEditing(null)} saved={() => { setEditing(null); void refresh(); }} />}
    {managing && <PeerEgressDialog node={managing} snapshot={snapshot} routerRead={routerRead} busy={busy || Boolean(managing.unavailable) || routerRead === 'pending'}
      status={status} close={() => setManaging(null)} addPeer={() => void addPeer(managing)} addAllPeers={() => void addPeer(managing, true)} addCustomPeer={() => void addPeer(managing, false, true)} pingAll={() => void pingAllPeers(managing)}
      action={(kind, peer, value) => void peerAction(managing, peer, kind, value)} />}
    {peerEditing && <NameEditDialog node={peerEditing.peer} server={peerEditing.node.server} session={snapshot.session}
      close={() => setPeerEditing(null)} saved={() => { setPeerEditing(null); void refresh(); }} />}
  </>;
}

const routerActions = [
  ['route', 'انتخاب مسیر Mullvad'], ['ping', 'پینگ'], ['publicIp', 'بررسی IP خروجی'], ['traffic', 'تست ترافیک'],
] as const;
type PeerAction = (typeof routerActions)[number][0] | 'install' | 'modem' | 'download' | 'edit' | 'power' | 'restart' | 'remove';


function PeerEgressDialog({ node, snapshot, routerRead, busy, status, close, addPeer, addAllPeers, addCustomPeer, pingAll, action }: {
  node: NodeRecord; snapshot: InterfacesSnapshot; routerRead: 'pending' | 'ready' | 'unavailable'; busy: boolean; status: string; close(): void; addPeer(): void; addAllPeers(): void; addCustomPeer(): void; pingAll(): void;
  action(action: PeerAction, peer: AgentPeer, value?: string): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);
  const canCreate = !busy && !snapshot.busy && snapshot.connected && !node.activation_pending;
  const canAdd = canCreate && node.capacity > node.peers.length;
  return <dialog ref={dialog} className="interface-tool-dialog node-peer-dialog" aria-labelledby="nodePeersTitle"
    onCancel={event => { event.preventDefault(); close(); }}>
    <header className="peer-manager-header">
      <h2 id="nodePeersTitle">Peerهای {label(node)}</h2>
      <button type="button" className="compact" disabled={busy || snapshot.busy || !snapshot.connected
        || !pingTargets(node, snapshot.cards).length} onClick={pingAll}>پینگ همگانی</button>
    </header>
    <div className="interface-edit-body"><div className="client-cards">
      {node.peers.map(peer => <PeerCard key={peer.id} node={node} peer={peer} snapshot={snapshot}
        routerRead={routerRead} busy={busy} action={action} />)}
      {!node.peers.length && <p className="empty">هنوز Peerای برای این نود ساخته نشده است.</p>}
    </div></div>
    <footer className="interface-edit-footer"><p role="status">{status}</p><div className="interface-edit-actions"><button type="button" className="success" disabled={!canAdd} onClick={addPeer}>افزودن Peer و خروجی</button><button type="button" disabled={!canCreate} onClick={addCustomPeer}>افزودن Peer با IP سفارشی</button><button type="button" disabled={!canAdd} onClick={addAllPeers}>افزودن تمام ظرفیت</button><button type="button" onClick={close}>بستن</button></div></footer>
  </dialog>;
}

function linkMessage(routerRead: 'pending' | 'ready' | 'unavailable', connected: boolean) {
  return routerRead === 'pending' ? 'در حال بررسی اتصال روی CHR…'
    : routerRead === 'ready' ? 'به این روتر متصل نشده است.'
      : connected ? 'وضعیت اتصال Peer از CHR دریافت نشد.' : 'ابتدا به CHR متصل شوید.';
}

function PeerCard({ node, peer, snapshot, routerRead, busy, showNode = false, selecting = false, selected, toggle, action }: {
  node: NodeRecord; peer: AgentPeer; snapshot: InterfacesSnapshot;
  routerRead: 'pending' | 'ready' | 'unavailable'; busy: boolean; showNode?: boolean; selecting?: boolean; selected?: boolean; toggle?: () => void;
  action(action: PeerAction, peer: AgentPeer, value?: string): void;
}) {
  const gestures = usePeerSelection(toggle, selecting);
  const card = peerCard(snapshot.cards, node, peer);
  const actions: [PeerAction, string, boolean][] = [
    ['download', 'دانلود', !card || !snapshot.connected],
    ['edit', 'ویرایش Peer', false],
    ['power', peer.enabled && !card?.disabled ? 'غیرفعال‌کردن Peer' : 'فعال‌کردن Peer', !snapshot.connected || (!card && routerRead !== 'ready')],
    ['restart', 'ریستارت', !snapshot.connected || (!card && routerRead !== 'ready')],
    ['remove', 'حذف', !snapshot.connected || (!card && routerRead !== 'ready')],
  ];
  if (!card) actions.unshift(['install', 'اتصال به روتر', routerRead !== 'ready' || !peer.active]);
  if (card) actions.unshift(...routerActions.map(([kind, title]): [PeerAction, string, boolean] =>
    [kind, title, !snapshot.connected || card.disabled || (peer.allowed_mode === 'node' && (kind !== 'ping' || !node.local))]));
  return <article className={`client-card node-peer-card${card?.offline ? ' is-offline' : ''}`}
    data-presence={!card ? 'missing' : !peer.enabled || card.disabled ? 'off' : 'on'}
    data-selected={selected} data-selectable={Boolean(toggle)} {...gestures}>
    <header className="client-card-header">
      <div><strong>{label(peer)}</strong><small className="muted" dir="ltr">{card?.name || peer.interface}</small></div>
      <div className="card-header-badges">
        <InterfaceDnsUsage card={card} />
        <span className="badge" title={!card ? linkMessage(routerRead, snapshot.connected) : undefined} data-peer-state={card?.online ? 'online' : undefined}>
          {peer.activation_pending ? 'در انتظار تکمیل' : card?.online ? 'آنلاین' : card?.state
            || (snapshot.connected ? 'خروجی متصل نیست' : 'وضعیت CHR نامشخص')}
        </span>
        {showNode && <span className="badge peer-node-badge" title={node.server.label}>نود · {label(node)}</span>}
      </div>
    </header>
    <div className="relay-metrics">
      <div><strong>{card?.clientCount ?? 0}</strong><span>کلاینت‌ها</span></div>
      <div><strong>{card?.mullvadCount ?? 0}</strong><span>اینترفیس‌های Mullvad</span></div>
    </div>
    <div className="relay-metrics">
      <div><strong dir="ltr">{card?.publicIp && card.publicIp !== '—' ? card.publicIp : peer.address || '—'}</strong><span>IP خروجی</span></div>
      <div><strong dir="ltr">{peer.remote || '—'}</strong><span>آدرس آیپی</span></div>
      <div><strong>{card?.ping || '—'}</strong><span>آخرین پینگ</span></div>
      <div><strong>{card?.handshake || '—'}</strong><span>آخرین هندشیک</span></div>
      <InterfaceEndpointMetrics endpoint={card?.configuredEndpoint || card?.endpoint} fallbackHost={peer.endpoint} fallbackPort={peer.endpoint_port} />
      <div className="relay-metric-wide"><strong dir="auto">{card?.modemName || '—'}</strong><span>مودم متصل</span></div>
    </div>
    {card && peer.allowed_mode !== 'node' && <InterfaceDnsCard card={card} />}
    {card && <PeerModem name={label(peer)} modem={card.modem} snapshot={snapshot}
      disabled={busy} change={value => action('modem', peer, value)} />}
    <footer className="relay-actions">
      {card?.dnsConfigurable && peer.allowed_mode !== 'node' && <InterfaceDnsButton session={snapshot.session} name={card.name} disabled={busy || snapshot.busy || !snapshot.connected} />}
      <InterfaceQrButton session={snapshot.session} name={card?.name || peer.interface} disabled={busy || !card || !snapshot.connected} />{actions.map(([kind, title, disabled]) =>
      <button type="button" key={kind} className="relay-icon" data-icon={kind === 'power' && (!peer.enabled || card?.disabled) ? 'start' : kind} title={title}
        aria-label={`${title} ${label(peer)}`} disabled={busy || disabled}
        aria-pressed={kind === 'route' ? card?.selected : kind === 'power' ? peer.enabled && !card?.disabled : undefined}
        onClick={() => action(kind, peer)}><Icon name={kind === 'power' && (!peer.enabled || card?.disabled) ? 'start' : kind} /></button>)}</footer>
  </article>;
}


function NameEditDialog({ node, server, session, unavailable, close, saved }: {
  node: AgentParent | AgentPeer; server: AgentServer; session: number; unavailable?: boolean; close(): void; saved(): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const submitting = useRef(false);
  const routerSession = useRef(session);
  const [value, setValue] = useState(label(node));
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
    let savedOnAgent = false;
    try {
      const changes: Record<string, unknown> = { label: value.trim() };
      const data = new FormData(event.currentTarget);
      if (node.kind === 'interface') {
        const endpoint = String(data.get('endpoint') ?? '').trim();
        const port = String(data.get('endpoint_port') ?? '');
        const keepalive = Number(data.get('keepalive'));
        if (endpoint !== node.endpoint) changes.endpoint = endpoint;
        if (port !== String(node.endpoint_port ?? '')) changes.endpoint_port = port ? Number(port) : null;
        if (keepalive !== (node.keepalive ?? 1)) changes.keepalive = keepalive;
        if (node.protocol === 'wireguard' && node.wg_optimization) {
          const settings = networkOptimization(Object.fromEntries(data));
          if (settings.mss_enabled !== (node.mss_enabled ?? false)) changes.mss_enabled = settings.mss_enabled;
          if (settings.mss_value !== (node.mss_value ?? 1240)) changes.mss_value = settings.mss_value;
          if (settings.block_quic !== (node.block_quic ?? false)) changes.block_quic = settings.block_quic;
          const profile = data.get('optimization_profile');
          if (profile && node.optimization_profile !== undefined && profile !== node.optimization_profile) {
            changes.optimization_profile = profile;
          }
        }
      } else if (inheritDefaults) {
        changes.inherit_defaults = true;
      } else {
        const endpoint = String(data.get('peer_endpoint') ?? '').trim();
        const port = String(data.get('peer_endpoint_port') ?? '');
        if (endpoint !== node.endpoint) changes.endpoint = endpoint || null;
        if (port !== String(node.endpoint_port ?? '')) changes.endpoint_port = port ? Number(port) : null;
      }
      if (node.kind === 'peer' && allowedMode !== (node.allowed_mode ?? 'internet')) changes.allowed_mode = allowedMode;
      const syncWireguard = node.protocol === 'wireguard'
        && ['endpoint', 'endpoint_port', 'keepalive', 'inherit_defaults'].some(key => key in changes);
      if (syncWireguard) {
        const router = window.exitflowInterfaces.snapshot();
        if (!router.connected || router.session !== routerSession.current) {
          throw new Error('برای اعمال تنظیمات نود روی Peerها، به همان CHR متصل شوید و فرم را دوباره باز کنید.');
        }
      }
      const hostChanges: Record<string, unknown> = {};
      if (node.kind === 'interface' && data.has('tcp_bbr') && data.has('tcp_mtu_probing')) {
        const bbr = data.get('tcp_bbr') === 'true';
        const mtuProbing = Number(data.get('tcp_mtu_probing'));
        if (bbr !== node.tcp_bbr) hostChanges.tcp_bbr = bbr;
        if (mtuProbing !== node.tcp_mtu_probing) hostChanges.tcp_mtu_probing = mtuProbing;
      }
      const changedHost = Object.keys(hostChanges).length > 0;
      if (!changedHost || changes.label !== label(node) || Object.keys(changes).length > 1) {
        await window.exitflowServers.request(server.id, { action: 'update', id: node.id, ...changes });
        savedOnAgent = true;
      }
      if (syncWireguard) {
        await window.exitflowInterfaces.syncNodeWireguard(routerSession.current, server,
          node.kind === 'peer' ? node.parent_id : node.id, node.kind === 'peer' ? node.id : undefined);
      }
      if (changedHost) {
        try {
          await window.exitflowServers.request(server.id, { action: 'update', id: node.id, ...hostChanges });
        } catch (error) {
          reportError(savedOnAgent ? 'تنظیمات نود ذخیره شد؛ تنظیم TCP سرور انجام نشد' : 'تنظیم TCP سرور انجام نشد', error);
          return;
        }
      }
      saved();
    }
    catch (error) { reportError(savedOnAgent ? 'تنظیمات روی سرور ذخیره شد؛ همگام‌سازی CHR کامل نشد' : 'عملیات نود یا Peer انجام نشد', error); }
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
          <label>Persistent Keepalive پیش‌فرض (ثانیه)<input name="keepalive" dir="ltr" type="number" min={0} max={65535}
            defaultValue={node.keepalive ?? 1} required /></label>
          <p className="muted">این پیش‌فرض‌ها هنگام ساخت، شروع یا ریستارت روی Peerهایی که از نود ارث می‌برند اعمال می‌شوند.</p>
          {node.protocol === 'wireguard' && <>
            <NetworkOptimizationFields showProfiles={node.optimization_profile !== undefined} settings={node} disabled={busy || Boolean(unavailable) || !node.wg_optimization} />
            {node.optimization_profile === undefined && <p className="muted">برای ذخیرهٔ پروفایل، Agent سرور را به‌روزرسانی کنید.</p>}
            {typeof node.tcp_bbr === 'boolean' && typeof node.tcp_mtu_probing === 'number'
              ? <HostTcpOptimizationFields bbr={node.tcp_bbr} mtuProbing={node.tcp_mtu_probing} disabled={busy || Boolean(unavailable)} />
              : <p className="muted">برای دسترسی به تنظیمات TCP سرور، ایجنت را به‌روزرسانی کنید.</p>}
          </>}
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
        {unavailable && <p className="muted">سرور در دسترس نیست.</p>}
      </div>
      <footer className="interface-edit-footer"><div className="interface-edit-actions">
        <button type="submit" className="success" disabled={busy || unavailable || !value.trim()}>ذخیره</button>
        <button type="button" disabled={busy} onClick={close}>بستن</button>
      </div></footer>
    </form>
  </dialog>;
}

function PeerModem({ name, modem, snapshot, disabled, change }: {
  name: string; modem: string; snapshot: InterfacesSnapshot;
  disabled: boolean; change(value: string): void;
}) {
  return <div className="uplink-modem">مودم خروجی
    <DialogPicker label={`مودم خروجی ${name}`} value={modem} searchable
      disabled={disabled || !snapshot.connected || snapshot.busy} onChange={change}
      options={[
        { value: '', label: 'مودم پیش‌فرض' }, { value: 'smart', label: 'انتخاب هوشمند' },
        ...snapshot.modems,
        ...(modem && modem !== 'smart' && !snapshot.modems.some(item => item.value === modem)
          ? [{ value: modem, label: modem + ' (در دسترس نیست)' }] : []),
      ]} />
  </div>;
}
