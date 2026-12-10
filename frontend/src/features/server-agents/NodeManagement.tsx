import { useEffect, useRef, useState, type FormEvent } from 'react';
import { InterfaceIcon } from '../interfaces/InterfaceIcon';
import type { InterfacesSnapshot } from '../interfaces/types';
import type { AgentInventory, AgentParent, AgentPeer, AgentServer } from './types';

type NodeRecord = AgentParent & { server: AgentServer; peers: AgentPeer[]; capacity: number; unavailable?: boolean };
const emptySnapshot: InterfacesSnapshot = { session: 0, connected: false, busy: false, pingAllBusy: false, status: '', cards: [], modems: [] };

function isParent(value: AgentInventory['exits'][number]): value is AgentParent {
  return value.kind === 'interface' && value.protocol === 'wireguard';
}
function isPeer(value: AgentInventory['exits'][number]): value is AgentPeer {
  return value.kind === 'peer' && value.protocol === 'wireguard';
}
function label(node: AgentParent) {
  return node.label?.trim() || `WireGuard node ${node.id.slice(-4)}`;
}

export function NodeManagement() {
  const bridge = window.exitflowServers;
  const [tab, setTab] = useState<'wireguard' | 'sstp'>('wireguard');
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<NodeRecord | null>(null);
  const [managing, setManaging] = useState<NodeRecord | null>(null);
  const refreshRequest = useRef(0);
  const mounted = useRef(true);
  const [snapshot, setSnapshot] = useState<InterfacesSnapshot>(() => window.exitflowInterfaces?.snapshot() ?? emptySnapshot);

  async function refresh() {
    const token = ++refreshRequest.current;
    setBusy(true);
    try {
      const result: NodeRecord[] = [];
      const registered = bridge.getServers();
      const inventories = await Promise.allSettled(registered.map(server => bridge.inventory(server.id)));
      if (!mounted.current || token !== refreshRequest.current) return;
      const failures: string[] = [];
      const unavailable = new Set<string>();
      for (const [index, response] of inventories.entries()) {
        const server = registered[index]!;
        if (response.status === 'rejected') {
          unavailable.add(server.id);
          failures.push(server.label + ': ' + (response.reason instanceof Error ? response.reason.message : String(response.reason)));
          continue;
        }
        const inventory = response.value;
        const parents = inventory.server_interfaces?.length
          ? inventory.server_interfaces.filter(isParent)
          : inventory.exits.filter(isParent);
        for (const node of parents) {
          const children = inventory.exits.filter(isPeer).filter(peer => peer.parent_id === node.id);
          const slots = inventory.peer_slots?.filter(slot => slot.parent_id === node.id).length ?? children.length;
          result.push({ ...node, server, peers: children, capacity: slots });
        }
      }
      setNodes(current => [...result, ...current.filter(node => unavailable.has(node.server.id))
        .map(node => ({ ...node, unavailable: true }))]);
      setManaging(current => current ? result.find(node => node.id === current.id && node.server.id === current.server.id)
        || (unavailable.has(current.server.id) ? { ...current, unavailable: true } : null) : null);
      setEditing(current => current ? result.find(node => node.id === current.id && node.server.id === current.server.id)
        || (unavailable.has(current.server.id) ? { ...current, unavailable: true } : null) : null);
      setStatus(failures.join(' · '));
      return result;
    } catch (error) {
      if (mounted.current && token === refreshRequest.current) setStatus(error instanceof Error ? error.message : String(error));
    } finally { if (mounted.current && token === refreshRequest.current) setBusy(false); }
  }

  useEffect(() => {
    mounted.current = true;
    const update = () => { void refresh(); };
    const interfaces = (event: WindowEventMap['exitflow:interfaces']) => setSnapshot(event.detail);
    window.addEventListener('exitflow:servers-update', update);
    window.addEventListener('exitflow:interfaces', interfaces);
    void bridge.read().catch(error => { if (mounted.current) setStatus(error instanceof Error ? error.message : String(error)); });
    return () => {
      mounted.current = false;
      refreshRequest.current++;
      window.removeEventListener('exitflow:servers-update', update);
      window.removeEventListener('exitflow:interfaces', interfaces);
    };
  }, []);

  async function peerAction(action: 'route' | 'ping' | 'publicIp' | 'traffic' | 'remove', name: string) {
    if (!snapshot.connected) { setStatus('ابتدا به روتر وصل شوید.'); return; }
    setBusy(true);
    try {
      await window.exitflowInterfaces.action(action, snapshot.session, name);
      if (action === 'remove') await refresh();
    } catch (error) { setStatus(error instanceof Error ? error.message : String(error)); }
    finally { setBusy(false); }
  }

  function addPeer(node: NodeRecord) {
    if (node.unavailable || node.activation_pending) return;
    void window.exitflowInterfaces.openTunnelCreate(snapshot.session, 'wireguard', {
      ...node, agentParent: true, serverId: node.server.id
    }).catch(error => setStatus(error instanceof Error ? error.message : String(error)));
  }

  async function remove(node: NodeRecord) {
    if (node.unavailable) return;
    if (!window.confirm(`Node «${label(node)}» و peerهای وابسته حذف شوند؟`)) return;
    setBusy(true);
    try {
      if (node.peers.length) {
        if (!snapshot.connected) throw new Error('برای پاک‌سازی خروجی‌های peer، ابتدا به RouterOS وصل شوید.');
        const egresses = node.peers.map(peer => snapshot.cards.find(card => card.serverPeerId === peer.id
          && (!card.serverParentExitId || card.serverParentExitId === node.id)));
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
    <div className="relay-board-head"><div><h2>Node Management</h2><p className="muted">مدیریت nodeهای WireGuard سرور و peerهای خروجی آن‌ها.</p></div><button type="button" className="compact" disabled={busy} onClick={() => { void refresh(); }}>به‌روزرسانی</button><button type="button" className="success compact" disabled={busy || !snapshot.connected} onClick={() => { void window.exitflowInterfaces.action('createTunnel', snapshot.session); }}>ایجاد WireGuard node</button></div>
    <div className="wireguard-subtabs" role="tablist" aria-label="Node Management"><button type="button" role="tab" aria-selected={tab === 'wireguard'} onClick={() => setTab('wireguard')}>WireGuard</button><button type="button" role="tab" aria-selected={tab === 'sstp'} onClick={() => setTab('sstp')}>SSTP</button></div>
    {tab === 'sstp' ? <div className="empty" role="tabpanel"><h3>SSTP</h3><p>مدیریت SSTP در نسخهٔ آینده در دسترس خواهد بود.</p></div> : <div role="tabpanel" className="client-cards">{nodes.map(node => <article className="client-card node-card" key={node.server.id + ':' + node.id}>
      <header className="client-card-header"><div><strong>{label(node)}</strong><small className="muted" dir="ltr">{node.server.label} · {node.server.host}</small></div><span className={`badge${node.active && !node.unavailable && !node.activation_pending ? '' : ' is-offline'}`}>{node.unavailable ? 'سرور در دسترس نیست؛ آخرین وضعیت' : node.activation_pending ? 'در انتظار تکمیل ساخت' : node.active ? 'فعال' : 'متوقف'}</span></header>
      <div className="relay-meta" dir="ltr">{node.interface} · UDP {node.port}</div>
      <div className="relay-metrics"><div><strong>{node.peers.length}</strong><span>Peer</span></div><div><strong>{Math.max(0, node.capacity - node.peers.length)}</strong><span>ظرفیت آزاد</span></div><div className="relay-metric-wide"><strong>{node.enabled ? 'Provisioned' : 'Disabled'}</strong><span>وضعیت سرویس</span></div></div>
      <footer className="relay-actions node-actions"><button type="button" className="relay-icon" title={`مدیریت peerهای ${label(node)}`} aria-label={`مدیریت peerهای ${label(node)}`} disabled={busy} onClick={() => setManaging(node)}><InterfaceIcon name="peers" /></button><button type="button" className="relay-icon" title={`ویرایش ${label(node)}`} aria-label={`ویرایش ${label(node)}`} disabled={busy || node.unavailable} onClick={() => setEditing(node)}><InterfaceIcon name="edit" /></button><button type="button" className="relay-icon" data-icon="remove" title={`حذف ${label(node)}`} aria-label={`حذف ${label(node)}`} disabled={busy || node.unavailable} onClick={() => { void remove(node); }}><InterfaceIcon name="remove" /></button></footer>
    </article>)}{!nodes.length && <p className="empty">WireGuard nodeای وجود ندارد.</p>}</div>}
    {editing && <NodeEditDialog node={editing} close={() => setEditing(null)} saved={() => { setEditing(null); void refresh(); }} />}
    {managing && <PeerEgressDialog node={managing} snapshot={snapshot} busy={busy || Boolean(managing.unavailable)} close={() => setManaging(null)} addPeer={() => addPeer(managing)} action={peerAction} />}
    <p role="status">{status}</p>
  </section>;
}

function PeerEgressDialog({ node, snapshot, busy, close, addPeer, action }: {
  node: NodeRecord; snapshot: InterfacesSnapshot; busy: boolean; close(): void; addPeer(): void;
  action(action: 'route' | 'ping' | 'publicIp' | 'traffic' | 'remove', name: string): void;
}) {
  return <dialog open className="interface-tool-dialog node-peer-dialog" aria-labelledby="nodePeersTitle">
    <header><div><h2 id="nodePeersTitle">Peers · {label(node)}</h2><p className="muted">هر خروجی مستقل روی اینترفیس WireGuard اختصاصی خود اجرا می‌شود.</p></div></header>
    <div className="interface-edit-body"><div className="client-cards node-peer-cards">
      {node.peers.map(peer => {
        const card = snapshot.cards.find(item => (item.serverPeerId === peer.id || item.serverExitId === peer.id)
          && (!item.serverParentExitId || item.serverParentExitId === node.id));
        return <article className={`client-card${card?.offline ? ' is-offline' : ''}`} key={peer.id}>
          <header className="client-card-header"><div><strong>{peer.label || peer.address}</strong><small className="muted" dir="ltr">{peer.address} · {peer.interface}</small></div><span className="badge">{card?.state || (peer.active ? 'فعال' : 'متوقف')}</span></header>
          <div className="relay-metrics"><div><strong title={card?.pingTitle}>{card?.ping || '—'}</strong><span>آخرین پینگ</span></div><div><strong dir="ltr">{card?.publicIp || '—'}</strong><span>IP خروجی</span></div><div className="relay-metric-wide"><strong>{card?.handshake || '—'}</strong><span>آخرین هندشیک</span></div></div>
          {card?.test && <div className="relay-meta">{card.test}</div>}
          {card ? <footer className="relay-actions">{(['route', 'ping', 'publicIp', 'traffic'] as const).map(kind => <button type="button" key={kind} className="relay-icon" title={kind} aria-label={`${kind} ${peer.label || peer.address}`} disabled={busy || !snapshot.connected} onClick={() => action(kind, card.name)}><InterfaceIcon name={kind} /></button>)}<button type="button" className="relay-icon" data-icon="remove" title="Delete peer egress" aria-label={`Delete ${peer.label || peer.address}`} disabled={busy || !snapshot.connected} onClick={() => action('remove', card.name)}><InterfaceIcon name="remove" /></button></footer>
            : <p className="empty">این peer هنوز به این روتر متصل نشده است.</p>}
        </article>;
      })}
      {!node.peers.length && <p className="empty">هنوز peerای برای این node ساخته نشده است.</p>}
    </div></div>
    <footer className="interface-edit-footer"><div className="interface-edit-actions"><button type="button" className="success" disabled={busy || !snapshot.connected || node.activation_pending} onClick={addPeer}>افزودن peer و خروجی</button><button type="button" onClick={close}>بستن</button></div></footer>
  </dialog>;
}

function NodeEditDialog({ node, close, saved }: { node: NodeRecord; close(): void; saved(): void }) {
  const [value, setValue] = useState(label(node));
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || node.unavailable) return;
    setBusy(true);
    try { await window.exitflowServers.request(node.server.id, { action: 'update', id: node.id, label: value.trim() }); saved(); }
    catch (error) { setStatus(error instanceof Error ? error.message : String(error)); }
    finally { setBusy(false); }
  }
  return <dialog open className="interface-tool-dialog" aria-labelledby="nodeEditTitle"><form onSubmit={submit}><header><h2 id="nodeEditTitle">ویرایش نام node</h2></header><div className="interface-edit-body"><label>نام نمایشی node<input autoFocus required maxLength={60} value={value} onChange={event => setValue(event.target.value)} /></label><p role="status">{node.unavailable ? 'Server is unavailable. Refresh before saving.' : status}</p></div><footer className="interface-edit-footer"><div className="interface-edit-actions"><button type="submit" className="success" disabled={busy || node.unavailable}>ذخیره</button><button type="button" disabled={busy} onClick={close}>بستن</button></div></footer></form></dialog>;
}
