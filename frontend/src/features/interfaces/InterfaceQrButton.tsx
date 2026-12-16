import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import qrcode from 'qrcode-generator';
import { Icon } from '../../shared/Icon';

export function InterfaceQrButton({ session, name, disabled }: { session: number; name: string; disabled: boolean }) {
  const [open, setOpen] = useState(false);
  return <>
    <button type="button" className="relay-icon" data-icon="qr" title="QR Code" aria-label={`QR Code ${name}`}
      disabled={disabled} onClick={() => setOpen(true)}><Icon name="qr" /></button>
    {open && <InterfaceQrDialog key={`${session}:${name}`} session={session} name={name} close={() => setOpen(false)} />}
  </>;
}

function InterfaceQrDialog({ session, name, close }: { session: number; name: string; close(): void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [code, setCode] = useState<{ size: number; path: string } | null>(null);
  const [error, setError] = useState('');
  const onClose = useRef(close);
  onClose.current = close;
  useEffect(() => {
    let active = true;
    const previous = document.activeElement;
    const node = dialog.current;
    node?.showModal();
    const changed = (event: WindowEventMap['exitflow:interfaces']) => {
      if (event.detail.session !== session || !event.detail.connected) onClose.current();
    };
    const tabChanged = () => onClose.current();
    window.addEventListener('exitflow:interfaces', changed);
    window.addEventListener('exitflow:tabchange', tabChanged);
    void window.exitflowInterfaces.exportConfig(session, name).then(config => {
      if (!active) return;
      const qr = qrcode(0, 'L');
      qr.addData(config.content, 'Byte');
      try { qr.make(); }
      catch { throw new Error('This configuration is too large for one QR code. Download the .conf file instead.'); }
      const size = qr.getModuleCount();
      const path: string[] = [];
      for (let row = 0; row < size; row++) {
        for (let col = 0; col < size; col++) {
          if (qr.isDark(row, col)) path.push(`M${col + 4},${row + 4}h1v1h-1z`);
        }
      }
      setCode({ size: size + 8, path: path.join('') });
    }).catch((failure: unknown) => {
      if (active) setError(failure instanceof Error ? failure.message : String(failure));
    });
    return () => {
      active = false;
      window.removeEventListener('exitflow:interfaces', changed);
      window.removeEventListener('exitflow:tabchange', tabChanged);
      node?.close();
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus();
    };
  }, [session, name]);
  return createPortal(<dialog ref={dialog} className="interface-tool-dialog interface-qr-dialog" aria-labelledby={titleId}
    onCancel={event => { event.preventDefault(); close(); }}
    onPointerDown={event => event.stopPropagation()}
    onClick={event => { event.stopPropagation(); if (event.target === event.currentTarget) close(); }}>
    <header><div><h2 id={titleId}>QR Code وایرگارد</h2><p dir="ltr">{name}</p></div>
      <button type="button" className="ghost compact" onClick={close}>بستن <Icon name="close" size={14} className="inline-icon" /></button></header>
    <div className="interface-qr-body" aria-busy={!code && !error}>
      {error ? <p role="alert" dir="auto">{error}</p> : code ? <>
        <svg role="img" aria-label={`QR Code ${name}`} viewBox={`0 0 ${code.size} ${code.size}`} shapeRendering="crispEdges">
          <rect width={code.size} height={code.size} fill="#fff" />
          <path d={code.path} fill="#000" />
        </svg>
        <p className="muted">در برنامهٔ WireGuard گزینهٔ اسکن QR Code را انتخاب کنید.</p>
      </> : <p role="status">در حال ساخت QR Code…</p>}
    </div>
  </dialog>, document.body);
}
