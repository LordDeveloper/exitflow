import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from '../../shared/Icon';
import type { ModemCardData } from './types';

export function ModemDiagnosticModal({ modem, generation, close }: {
  modem: ModemCardData;
  generation: number;
  close: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const request = useRef<AbortController | null>(null);
  const [target, setTarget] = useState('8.8.8.8');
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
      target: target.trim()
    }, report, controller.signal).catch(error => report(error.message)).finally(() => {
      if (request.current !== controller) return;
      request.current = null;
      if (dialog.current) setBusy(false);
    });
  }

  return createPortal(<dialog ref={dialog} className="modal-card modem-diagnostic-dialog"
    aria-labelledby="modemDiagnosticTitle" onCancel={event => { event.preventDefault(); closeDialog(); }}>
    <div className="modal-head"><h3 id="modemDiagnosticTitle">عیب‌یابی مودم · {modem.name}</h3>
      <button className="ghost compact" onClick={closeDialog} aria-label="بستن"><Icon name="close" /></button></div>
    <form onSubmit={event => { event.preventDefault(); start(); }}>
      <div className="modal-body">
        <label className="field">IPv4 مقصد<input required dir="ltr" value={target} disabled={busy} onChange={event => setTarget(event.target.value)} /></label>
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
