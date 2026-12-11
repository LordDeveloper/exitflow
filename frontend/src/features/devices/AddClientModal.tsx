import { Icon } from '../../shared/Icon';
import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import type { AddClientRequest, ClientPanelSnapshot } from './types';

function AddClientForm({ request, snapshot, onClose }: {
  request: AddClientRequest;
  snapshot: ClientPanelSnapshot;
  onClose: () => void;
}) {
  const [query, setQuery] = useState('');
  const [selection, setSelection] = useState('');
  const [pending, setPending] = useState(false);
  const [status, setStatus] = useState('');
  const searchRef = useRef<HTMLInputElement>(null);
  const active = useRef(true);
  const inFlight = useRef(false);
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  const candidates = snapshot.rows.filter((row) => {
    if (row.routeKey === request.target) return false;
    const text = [row.name, row.host, row.ip, row.mac, row.routeLabel, row.routeKey].join(' ').toLowerCase();
    return tokens.every((token) => text.includes(token));
  });
  const selected = candidates.some((row) => row.ip === selection) ? selection : candidates[0]?.ip ?? '';

  useEffect(() => {
    active.current = true;
    searchRef.current?.focus();
    return () => { active.current = false; };
  }, []);

  useEffect(() => {
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', closeOnEscape);
    return () => document.removeEventListener('keydown', closeOnEscape);
  }, [onClose]);

  useEffect(() => {
    setSelection(selected);
  }, [selected]);

  async function apply() {
    if (!selected || inFlight.current || snapshot.busy || !snapshot.monitoring) return;
    const bridge = window.exitflowClients;
    if (!bridge) return;
    inFlight.current = true;
    setPending(true);
    setStatus('در حال افزودن…');
    try {
      const result = await bridge.addClient(selected, request.session);
      if (!active.current) return;
      if (result === 'applied' || result === 'stale') onClose();
      else setStatus('');
    } catch (error) {
      if (active.current) setStatus(error instanceof Error ? error.message : String(error));
    } finally {
      inFlight.current = false;
      if (active.current) setPending(false);
    }
  }

  return createPortal(
    <div className="modal-backdrop" id="addClientModal" role="dialog" aria-modal="true" aria-labelledby="addClientTitle" onClick={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div className="modal-card">
        <div className="modal-head">
          <h3 id="addClientTitle">افزودن کلاینت به {request.label}</h3>
          <button type="button" className="ghost compact" onClick={onClose}>بستن <Icon name="close" size={14} className="inline-icon" /></button>
        </div>
        <div className="modal-body">
          <p className="muted">دستگاهی را انتخاب کنید تا مسیر اینترنتش به «{request.label}» تغییر کند.</p>
          <label className="field" htmlFor="addClientSearch">جست‌وجو
            <input ref={searchRef} id="addClientSearch" type="search" placeholder="نام، IP یا مسیر فعلی" value={query} onChange={(event) => setQuery(event.currentTarget.value)} />
          </label>
          <label className="field" htmlFor="addClientSelect">دستگاه
            <select id="addClientSelect" size={6} value={selected} onChange={(event) => setSelection(event.currentTarget.value)} onDoubleClick={() => void apply()} onKeyDown={(event) => {
              if (event.key === 'Enter') {
                event.preventDefault();
                void apply();
              }
            }}>
              {candidates.length ? candidates.map((row) => <option key={row.ip} value={row.ip}>{row.name} · {row.ip} · {row.routeLabel}</option>) : <option value="" disabled>{snapshot.rows.length ? 'دستگاهی با این جست‌وجو پیدا نشد' : 'دستگاهی برای افزودن نیست'}</option>}
            </select>
          </label>
          <p role="status">{status}</p>
        </div>
        <div className="relay-change-actions">
          <button type="button" className="info" disabled={!selected || pending || snapshot.busy || !snapshot.monitoring} aria-busy={pending} onClick={() => void apply()}>افزودن</button>
          <button type="button" className="ghost" onClick={onClose}>انصراف</button>
        </div>
      </div>
    </div>,
    document.body,
  );
}

export function AddClientModal({ snapshot }: { snapshot: ClientPanelSnapshot }) {
  const [request, setRequest] = useState<AddClientRequest | null>(null);

  useEffect(() => {
    const open = (event: Event) => setRequest((event as CustomEvent<AddClientRequest>).detail);
    const close = () => setRequest(null);
    window.addEventListener('exitflow:add-client-open', open);
    window.addEventListener('exitflow:add-client-close', close);
    return () => {
      window.removeEventListener('exitflow:add-client-open', open);
      window.removeEventListener('exitflow:add-client-close', close);
    };
  }, []);

  if (!request || !snapshot.monitoring) return null;
  return <AddClientForm key={request.session} request={request} snapshot={snapshot} onClose={() => setRequest(null)} />;
}
