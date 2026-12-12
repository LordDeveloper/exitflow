import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from '../../shared/Icon';
import type { ModemCardData, ModemDiagnosticMode, ModemDiagnosticOptions } from './types';

const titles = { ping: 'پینگ با تعداد', trace: 'MTR', diagnose: 'عیب‌یابی مودم' };

export function ModemDiagnosticModal({ modem, mode, generation, close }: {
  modem: ModemCardData;
  mode: ModemDiagnosticMode;
  generation: number;
  close: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const request = useRef<AbortController | null>(null);
  const [target, setTarget] = useState('8.8.8.8');
  const [count, setCount] = useState('10');
  const [protocol, setProtocol] = useState<ModemDiagnosticOptions['protocol']>('icmp');
  const [port, setPort] = useState('33434');
  const [busy, setBusy] = useState(false);
  const [lines, setLines] = useState<string[]>([]);
  useEffect(() => {
    dialog.current?.showModal();
    return () => request.current?.abort();
  }, []);

  function closeDialog() {
    request.current?.abort();
    dialog.current?.close();
    close();
  }

  function start() {
    const network = window.exitflowNetwork;
    if (!network || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setLines([]);
    setBusy(true);
    function report(line: string) {
      if (!controller.signal.aborted) setLines(previous => [...previous.slice(-149), line]);
    }
    void network.diagnostic(generation, modem.key, {
      mode, target: target.trim(), count: Number(count), protocol, port: Number(port)
    }, report, controller.signal).catch(error => report(error.message)).finally(() => {
      if (request.current !== controller) return;
      request.current = null;
      if (dialog.current) setBusy(false);
    });
  }

  return createPortal(<dialog ref={dialog} className="modal-card modem-diagnostic-dialog"
    aria-labelledby="modemDiagnosticTitle" onCancel={event => { event.preventDefault(); closeDialog(); }}>
    <div className="modal-head"><h3 id="modemDiagnosticTitle">{titles[mode]} · {modem.name}</h3>
      <button className="ghost compact" onClick={closeDialog} aria-label="بستن"><Icon name="close" /></button></div>
    <form onSubmit={event => { event.preventDefault(); start(); }}>
      <div className="modal-body">
        <label className="field">IPv4 مقصد<input required dir="ltr" value={target} disabled={busy} onChange={event => setTarget(event.target.value)} /></label>
        {mode === 'ping' && <label className="field">تعداد بسته‌ها (۰ یعنی نامحدود)<input required type="number" min="0" max="10000" value={count} disabled={busy} onChange={event => setCount(event.target.value)} /></label>}
        {mode === 'trace' && <>
          <label className="field">پروتکل<select value={protocol} disabled={busy} onChange={event => setProtocol(event.target.value as ModemDiagnosticOptions['protocol'])}><option value="icmp">ICMP</option><option value="udp">UDP</option></select></label>
          {protocol === 'udp' && <label className="field">پورت UDP<input required type="number" min="1" max="65535" value={port} disabled={busy} onChange={event => setPort(event.target.value)} /></label>}
        </>}
        {lines.length > 0 && <div role="log" className="modem-diagnostic-log">{lines.map((line, index) => <div key={index} dir="auto">{line}</div>)}</div>}
        {busy && <p role="status">{request.current?.signal.aborted ? 'در حال توقف…' : 'در حال اجرا…'}</p>}
      </div>
      <div className="relay-change-actions">
        <button type="submit" disabled={busy}>شروع</button>
        {busy && <button type="button" className="ghost" onClick={() => request.current?.abort()}>توقف</button>}
      </div>
    </form>
  </dialog>, document.body);
}
