import { Icon } from '../../shared/Icon';
import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import type { ReactNode } from 'react';
import { useMutation } from '@tanstack/react-query';
import { assertCurrent, clientPing, integer, message, target, time } from './api';
import { diagnose, trace } from './diagnose';
import { repair as repairRules } from './repair';
import type { Check, Hop, TraceMode } from './diagnose';
import type { DiagnosticPeer, DiagnosticRequest, DiagnosticSession } from './types';

function PingDialog({ request, session, onClose }: { request: Extract<DiagnosticRequest, { kind: 'client' }>; session: DiagnosticSession; onClose: () => void }) {
  const [mode, setMode] = useState('to-client');
  const [destination, setDestination] = useState('1.1.1.1');
  const [count, setCount] = useState('4');
  const [pending, setPending] = useState(false);
  const [status, setStatus] = useState('');
  const [error, setError] = useState(false);
  const [result, setResult] = useState<Awaited<ReturnType<typeof clientPing>> | null>(null);
  const operation = useRef<AbortController | null>(null);
  const pingMutation = useMutation({
    mutationFn: (options: { signal: AbortSignal; mode: string; address: string; packets: number }) => clientPing(session, options.signal, request.ip, options.mode, options.address, options.packets),
    retry: false,
  });

  async function run() {
    if (operation.current) return;
    const controller = new AbortController();
    operation.current = controller;
    setPending(true);
    setError(false);
    setResult(null);
    try {
      if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(request.ip)) throw new Error('Invalid client IPv4 address.');
      target(request.ip);
      const packets = integer(count, 1, 20);
      const address = mode === 'from-client' ? target(destination) : request.ip;
      setStatus(`در حال ارسال ${packets} بسته به ${address}...`);
      const response = await pingMutation.mutateAsync({ signal: controller.signal, mode, address, packets });
      assertCurrent(session, controller.signal);
      setResult(response);
      setStatus(`${response.description} · دریافت شده: ${response.summary.received} از ${response.summary.sent} بسته · میانگین: ${response.summary.avg}${response.summary.received ? '' : ' · Timeout'}`);
    } catch (failure) {
      if (!controller.signal.aborted) { setError(true); setStatus(message(failure)); }
    } finally {
      if (operation.current === controller) { operation.current = null; setPending(false); }
    }
  }
  useEffect(() => {
    let disposed = false;
    queueMicrotask(() => { if (!disposed) void run(); });
    return () => { disposed = true; operation.current?.abort(); operation.current = null; };
    // Each opening mounts a fresh form and starts its first direct ping.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return <Modal id="clientPingModal" titleId="clientPingTitle" title={`پینگ کلاینت: ${request.host} (${request.ip})`} close={onClose} compact>
    <form onSubmit={(event) => { event.preventDefault(); void run(); }}>
      <fieldset disabled={pending} style={{ border: 0, padding: 0, margin: 0 }}><div className="grid" style={{ alignItems: 'end' }}>
        <label className="field" htmlFor="clientPingMode">نوع تست<select id="clientPingMode" value={mode} onChange={(event) => setMode(event.target.value)}><option value="to-client">پینگ مستقیم از روتر به خود کلاینت (بررسی آنلاین بودن)</option><option value="from-client">پینگ از طرف کلاینت به اینترنت (بررسی مسیر و VPN کلاینت)</option></select></label>
        <label className="field" htmlFor="clientPingTarget">مقصد پینگ<input id="clientPingTarget" dir="ltr" value={mode === 'to-client' ? request.ip : destination} disabled={mode === 'to-client'} onChange={(event) => setDestination(event.target.value)} /></label>
        <label className="field" htmlFor="clientPingCount">تعداد بسته<input id="clientPingCount" type="number" min={1} max={20} step={1} value={count} onChange={(event) => setCount(event.target.value)} /></label>
        <button type="submit" aria-busy={pending}>شروع پینگ</button>
      </div></fieldset>
    </form>
    <div className="diag-summary" role={error ? 'alert' : 'status'}>{status}</div>
    <div className="table-wrap" style={{ maxHeight: '32vh', border: '1px solid var(--border)' }}><table className="mtr-table"><thead><tr>{['Seq', 'Host', 'Size', 'TTL', 'Time', 'Status'].map((heading) => <th key={heading}>{heading}</th>)}</tr></thead><tbody>
      {result?.rows.filter((row) => row.seq != null || row.time != null || row.status != null).map((row, index) => {
        const status = String(row.status || (row.time ? 'replied' : 'timeout'));
        return <tr key={index}><td>{String(row.seq ?? index)}</td><td>{String(row.host || result.destination)}</td><td>{String(row.size ?? '-')}</td><td>{String(row.ttl ?? '-')}</td><td>{time(row.time)}</td><td className={/timeout|unreachable/i.test(status) ? 'mtr-loss-high' : 'mtr-loss-ok'}>{status}</td></tr>;
      })}
      {!result && <tr><td colSpan={6} className="empty">{pending ? 'در حال اجرا...' : 'هنوز نتیجه‌ای دریافت نشده است.'}</td></tr>}
    </tbody></table></div>
  </Modal>;
}

function DiagnosticDialog({ requestedPeer, session, peers, onClose }: { requestedPeer: string; session: DiagnosticSession; peers: DiagnosticPeer[]; onClose: () => void }) {
  const initial = peers.find((peer) => peer.name === requestedPeer) ?? peers[0];
  const [peerName, setPeerName] = useState(initial?.name ?? '');
  const [mode, setMode] = useState<TraceMode>(initial?.unhealthy ? 'endpoint-udp' : 'tunnel-icmp');
  const [destination, setDestination] = useState(initial?.unhealthy ? initial.endpoint || '1.1.1.1' : '1.1.1.1');
  const [port, setPort] = useState(initial?.port || '51820');
  const [count, setCount] = useState('3');
  const [pending, setPending] = useState(false);
  const [status, setStatus] = useState('');
  const [error, setError] = useState(false);
  const [checks, setChecks] = useState<Check[]>([]);
  const [hops, setHops] = useState<Hop[]>([]);
  const [traceStatus, setTraceStatus] = useState('');
  const [fixable, setFixable] = useState(false);
  const operation = useRef<AbortController | null>(null);
  const automaticTarget = useRef(Boolean(initial?.unhealthy));
  const inspection = useMutation({ mutationFn: (options: { signal: AbortSignal; peer: DiagnosticPeer }) => diagnose(session, options.signal, options.peer), retry: false });

  function select(nextPeer: string, nextMode: TraceMode) {
    setPeerName(nextPeer);
    setMode(nextMode);
    const peer = peers.find((item) => item.name === nextPeer);
    if (nextMode === 'tunnel-icmp') {
      if (automaticTarget.current) setDestination('1.1.1.1');
      automaticTarget.current = false;
    } else if (peer?.endpoint) {
      setDestination(peer.endpoint);
      automaticTarget.current = true;
    }
    if (nextMode !== 'tunnel-icmp' && peer?.port) setPort(peer.port);
    setFixable(false);
    setChecks([]);
    setHops([]);
    setStatus('');
    setTraceStatus('');
  }

  async function run(repair = false) {
    if (operation.current) return;
    if (repair && !window.confirm(`اصلاح خودکار قوانین مسیریابی برای ${peerName}؟ این عملیات قوانین روتر را تغییر می‌دهد.`)) return;
    const controller = new AbortController();
    operation.current = controller;
    setPending(true);
    setError(false);
    setFixable(false);
    setChecks([]);
    setHops([]);
    setTraceStatus('');
    let repairNotes: string[] = [];
    try {
      const peer = window.exitflowDiagnostics?.peers().find((item) => item.name === peerName);
      if (!peer) throw new Error('Select an available WireGuard interface.');
      const address = target(destination);
      const packets = integer(count, 1, 10);
      const udpPort = mode === 'endpoint-udp' ? integer(port, 1, 65535) : 51820;
      assertCurrent(session, controller.signal);
      if (repair) {
        setStatus('در حال اصلاح قوانین...');
        const release = session.beginMutation();
        try { repairNotes = await repairRules(session, controller.signal, peer); }
        finally { release(); }
        assertCurrent(session, controller.signal);
      }
      setStatus(`در حال بررسی پیکربندی و مسیر ${peerName} به ${address}...`);
      const report = await inspection.mutateAsync({ signal: controller.signal, peer });
      assertCurrent(session, controller.signal);
      setChecks(report.checks);
      setFixable(report.fixable);
      setStatus('در حال اجرای تست MTR...');
      const reached = await trace(session, controller.signal, { peer: peerName, target: address, mode, count: packets, port: udpPort }, (nextHops, nextStatus) => {
        assertCurrent(session, controller.signal);
        setHops(nextHops); setTraceStatus(nextStatus);
      });
      const reasons = report.checks.filter((check) => check.level !== 'ok').map((check) => `${check.title}: ${check.detail}`).join(' | ');
      const summary = mode === 'endpoint-udp' && !reached ? `مقصد ${address}:${udpPort} به تست UDP پاسخ نداد. زمان آخرین handshake و RX را بررسی کنید.` : !reasons && reached ? `مسیر ${peerName} کاملاً سالم است و مقصد ${address} در دسترس است.` : `نتیجه عیب‌یابی ${peerName}: ${reasons || 'بسته‌های MTR به مقصد نهایی نرسیدند.'}${report.fixable ? ' می‌توانید با اصلاح خودکار قوانین مشکل ترتیب و قوانین را برطرف کنید.' : ''}`;
      setStatus([summary, ...repairNotes].join(' | '));
    } catch (failure) {
      if (!controller.signal.aborted) { setError(true); setStatus(`${message(failure)}${repair ? ' Some router changes may already have been applied; rerun diagnostics before retrying repair.' : ''}`); }
    } finally {
      if (operation.current === controller) { operation.current = null; setPending(false); }
    }
  }
  useEffect(() => {
    let disposed = false;
    queueMicrotask(() => { if (!disposed) void run(); });
    return () => { disposed = true; operation.current?.abort(); operation.current = null; };
    // The form is remounted for each open event.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return <Modal id="diagModal" titleId="diagModalTitle" title="عیب‌یابی مسیر و تست MTR" close={onClose}>
    <form onSubmit={(event) => { event.preventDefault(); void run(); }}><fieldset disabled={pending} style={{ border: 0, padding: 0, margin: 0 }}><div className="grid" style={{ alignItems: 'end' }}>
      <label className="field" htmlFor="diagPeerSelect">اینترفیس / Peer<select id="diagPeerSelect" dir="ltr" value={peerName} onChange={(event) => select(event.target.value, mode)}>{peers.map((peer) => <option key={peer.name} value={peer.name}>{peer.label}</option>)}</select></label>
      <label className="field" htmlFor="diagModeSelect">نوع مسیر / پروتکل MTR<select id="diagModeSelect" value={mode} onChange={(event) => select(peerName, event.target.value as TraceMode)}><option value="tunnel-icmp">داخل تونل WireGuard (ICMP)</option><option value="endpoint-icmp">به سمت Endpoint مولواد (ICMP)</option><option value="endpoint-udp">به سمت Endpoint مولواد (UDP پورت WireGuard)</option></select></label>
      <label className="field" htmlFor="diagTargetInput">مقصد MTR (IP / Host)<input id="diagTargetInput" dir="ltr" value={destination} onChange={(event) => { setDestination(event.target.value); automaticTarget.current = false; }} /></label>
      <label className="field" htmlFor="diagPortInput">پورت UDP<input id="diagPortInput" dir="ltr" type="number" min={1} max={65535} step={1} disabled={mode !== 'endpoint-udp'} value={port} onChange={(event) => setPort(event.target.value)} /></label>
      <label className="field" htmlFor="diagCountInput">تعداد بسته هر Hop<input id="diagCountInput" type="number" min={1} max={10} step={1} value={count} onChange={(event) => setCount(event.target.value)} /></label>
      <button type="submit" aria-busy={pending}>اجرای عیب‌یابی و MTR</button>
      {fixable && <button type="button" className="warning compact" onClick={() => void run(true)}>اصلاح خودکار قوانین</button>}
    </div></fieldset></form>
    <div className="diag-summary" role={error ? 'alert' : 'status'}>{status}</div>
    <div className="diag-checks">{checks.map((check) => <div className={`diag-check-item ${check.level}`} key={check.title}><span><Icon name={check.level === 'ok' ? 'check' : 'alert'} size={15} /></span><div><strong>{check.title}</strong><div className="muted">{check.detail}</div></div></div>)}</div>
    <div className="muted" role="status">{traceStatus}</div>
    <div className="table-wrap" style={{ maxHeight: '36vh', border: '1px solid var(--border)' }}><table className="mtr-table"><thead><tr>{['Hop', 'IP / Host', 'Loss %', 'Sent', 'Last', 'Avg', 'Best', 'Worst'].map((heading) => <th key={heading}>{heading}</th>)}</tr></thead><tbody>
      {hops.map((hop) => <tr key={hop.hop}><td>{hop.hop}</td><td>{hop.addr}</td><td className={hop.loss ? 'mtr-loss-high' : 'mtr-loss-ok'}>{hop.loss}%</td><td>{hop.sent}</td><td>{hop.last}</td><td>{hop.avg}</td><td>{hop.best}</td><td>{hop.worst}</td></tr>)}
      {!hops.length && <tr><td colSpan={8} className="empty">{pending ? 'در حال اسکن مسیر...' : 'هنوز نتیجه‌ای دریافت نشده است.'}</td></tr>}
    </tbody></table></div>
  </Modal>;
}

function Modal({ id, titleId, title, close, compact = false, children }: { id: string; titleId: string; title: string; close: () => void; compact?: boolean; children: ReactNode }) {
  const closeButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeButton.current?.focus();
    const keydown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') close();
      if (event.key !== 'Tab') return;
      const dialog = closeButton.current?.closest('.modal-card');
      const controls = [...(dialog?.querySelectorAll<HTMLElement>('button, input, select, [tabindex="0"]') ?? [])].filter((element) => !element.matches(':disabled') && !element.hidden);
      const first = controls[0];
      const last = controls.at(-1);
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus(); }
    };
    document.addEventListener('keydown', keydown);
    return () => { document.removeEventListener('keydown', keydown); previous?.focus(); };
  }, [close]);
  return createPortal(<div className="modal-backdrop" id={id} role="dialog" aria-modal="true" aria-labelledby={titleId} onClick={(event) => { if (event.target === event.currentTarget) close(); }}><div className="modal-card" style={compact ? { width: 'min(620px, 95vw)' } : undefined}><div className="modal-head"><h3 id={titleId}>{title}</h3><button ref={closeButton} type="button" className="ghost compact" onClick={close}>بستن <Icon name="close" size={14} className="inline-icon" /></button></div><div className="modal-body">{children}</div></div></div>, document.body);
}

export function DiagnosticsModals() {
  const [opened, setOpened] = useState<{ request: DiagnosticRequest; session: DiagnosticSession; peers: DiagnosticPeer[]; key: number } | null>(null);
  const sequence = useRef(0);
  useEffect(() => {
    const open = (request: DiagnosticRequest) => {
      const bridge = window.exitflowDiagnostics;
      const session = bridge?.startSession();
      if (!bridge || !session) { setOpened(null); return; }
      bridge.pending = null;
      setOpened({ request, session, peers: bridge.peers(), key: ++sequence.current });
    };
    const listener = (event: WindowEventMap['exitflow:diagnostics-open']) => open(event.detail);
    window.addEventListener('exitflow:diagnostics-open', listener);
    if (window.exitflowDiagnostics?.pending) open(window.exitflowDiagnostics.pending);
    return () => window.removeEventListener('exitflow:diagnostics-open', listener);
  }, []);
  if (!opened) return null;
  const close = () => setOpened(null);
  return opened.request.kind === 'client' ? <PingDialog key={opened.key} request={opened.request} session={opened.session} onClose={close} /> : <DiagnosticDialog key={opened.key} requestedPeer={opened.request.peer} session={opened.session} peers={opened.peers} onClose={close} />;
}
