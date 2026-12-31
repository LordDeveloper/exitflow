import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Icon } from '../../shared/Icon';
import type { AgentParent, AgentPeer, AgentServer } from './types';

export type ExistingNode = AgentParent & { server: AgentServer; peers: AgentPeer[]; capacity: number };
const keyOf = (node: ExistingNode) => `${node.server.id}:${node.id}`;
const nameOf = (node: ExistingNode) => node.label?.trim() || `WireGuard · ${node.id.slice(-4)}`;
const number = (value: number) => value.toLocaleString('fa-IR');

export function ExistingNodesDialog({ nodes, disabled, close, add, createNew }: {
  nodes: ExistingNode[]; disabled: boolean; close(): void; add(nodes: ExistingNode[]): void; createNew(): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);

  const tokens = query.trim().toLocaleLowerCase().split(/\s+/).filter(Boolean);
  const visible = nodes.filter(node => {
    const text = [nameOf(node), node.id, node.interface, node.endpoint, node.port, node.server.label, node.server.host]
      .join(' ').toLocaleLowerCase();
    return tokens.every(token => text.includes(token));
  });
  const selection = nodes.filter(node => selected.has(keyOf(node)));
  const allVisibleSelected = visible.length > 0 && visible.every(node => selected.has(keyOf(node)));
  const groups = new Map<string, { server: AgentServer; nodes: ExistingNode[] }>();
  for (const node of visible) {
    if (!groups.has(node.server.id)) groups.set(node.server.id, { server: node.server, nodes: [] });
    groups.get(node.server.id)!.nodes.push(node);
  }
  function toggle(key: string) {
    setSelected(current => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }
  function toggleVisible() {
    setSelected(current => {
      const next = new Set(current);
      for (const node of visible) {
        if (allVisibleSelected) next.delete(keyOf(node));
        else next.add(keyOf(node));
      }
      return next;
    });
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!disabled && selection.length) add(selection);
  }

  return <dialog ref={dialog} className="interface-tool-dialog existing-nodes-dialog" aria-labelledby="existingNodesTitle"
    aria-describedby="existingNodesHint" onCancel={event => { event.preventDefault(); close(); }}>
    <form onSubmit={submit}>
      <header className="existing-nodes-heading">
        <span className="existing-nodes-icon"><Icon name="dns" size={22} /></span>
        <div><h2 id="existingNodesTitle">انتخاب نودهای قبلی</h2>
          <p id="existingNodesHint">یک یا چند نود را برای افزودن به این داشبورد انتخاب کنید.</p></div>
        <button type="button" className="relay-icon" aria-label="بستن انتخاب نودها" onClick={close}><Icon name="close" /></button>
      </header>
      <div className="existing-nodes-toolbar">
        <label className="existing-nodes-search"><Icon name="search" />
          <input type="search" aria-label="جست‌وجوی نودهای قبلی" placeholder="جست‌وجوی نام نود، سرور یا IP…"
            autoFocus value={query} onChange={event => setQuery(event.currentTarget.value)}
            onKeyDown={event => { if (event.key === 'Enter') event.preventDefault(); }} /></label>
        <div className="existing-nodes-tools"><span className="muted">{number(visible.length)} نود در {number(groups.size)} سرور</span>
          <button type="button" className="ghost compact" disabled={disabled || !visible.length} onClick={toggleVisible}>
            {allVisibleSelected ? 'لغو انتخاب نتایج' : query.trim() ? 'انتخاب نتایج' : 'انتخاب همه'}</button>
        </div>
      </div>
      <div className="interface-edit-body existing-nodes-body">
        {[...groups.values()].map(({ server, nodes: group }) => <section key={server.id} className="existing-node-group" aria-label={`نودهای ${server.label}`}>
          <div className="existing-node-server"><Icon name="dns" size={16} /><strong dir="auto">{server.label}</strong>
            <bdi>{server.host}</bdi><span className="badge">{number(group.length)} نود</span></div>
          <div className="existing-nodes-grid">{group.map(node => <label key={keyOf(node)} className="existing-node-option" data-selected={selected.has(keyOf(node))}>
            <input type="checkbox" aria-label={`انتخاب ${nameOf(node)} از ${server.label}`} checked={selected.has(keyOf(node))}
              disabled={disabled} onChange={() => toggle(keyOf(node))} />
            <span className="existing-node-content">
              <span className="existing-node-title"><strong dir="auto">{nameOf(node)}</strong>
                <span className="existing-node-state" data-active={node.active}><span />{node.active ? 'فعال' : 'متوقف'}</span></span>
              <bdi className="existing-node-endpoint">{node.endpoint || server.host}:{node.endpoint_port || node.port}</bdi>
              <span className="existing-node-details"><bdi>{node.interface}</bdi><span>UDP {node.port}</span></span>
              <span className="existing-node-capacity"><span>{number(node.peers.length)} Peer</span>
                <span>{number(Math.max(0, node.capacity - node.peers.length))} ظرفیت آزاد</span></span>
            </span>
          </label>)}</div>
        </section>)}
        {!visible.length && <div className="existing-nodes-empty"><Icon name="search" size={28} />
          <strong>{nodes.length ? 'نودی با این جست‌وجو پیدا نشد.' : 'نود دیگری برای افزودن وجود ندارد.'}</strong>
          {query && <button type="button" className="ghost compact" onClick={() => setQuery('')}>پاک‌کردن جست‌وجو</button>}
        </div>}
      </div>
      <footer className="interface-edit-footer existing-nodes-footer">
        <p role="status">{selection.length ? `${number(selection.length)} نود انتخاب شده` : 'نودهای موردنظر را انتخاب کنید.'}</p>
        <div className="interface-edit-actions">
          <button type="submit" className="success" disabled={disabled || !selection.length}>
            <Icon name="check" size={16} />{selection.length ? `افزودن ${number(selection.length)} نود` : 'افزودن نودهای انتخاب‌شده'}</button>
          <button type="button" className="ghost" disabled={disabled} onClick={createNew}>ساخت نود جدید</button>
        </div>
      </footer>
    </form>
  </dialog>;
}
