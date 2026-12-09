import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

export interface RelayDialogRequest {
  title: string;
  hint: string;
  current?: string;
  options?: { value: string; text: string }[];
  apply: (value: string) => Promise<boolean | void>;
}

export function RelayDialog({ request, close }: { request: RelayDialogRequest; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [value, setValue] = useState(request.current || request.options?.[0]?.value || '');
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const mounted = useRef(true);
  const [error, setError] = useState('');
  useEffect(() => {
    mounted.current = true;
    const previous = document.activeElement;
    const node = dialog.current;
    node?.showModal();
    node?.querySelector<HTMLInputElement>('input:checked, input')?.focus();
    return () => { mounted.current = false; node?.close(); if (previous instanceof HTMLElement) previous.focus(); };
  }, []);
  return createPortal(
    <dialog ref={dialog} id={request.options ? 'relayChangeModal' : 'peerResetDialog'} className="interface-tool-dialog" aria-labelledby="reactRelayDialogTitle" onCancel={(event) => { event.preventDefault(); if (!lock.current) close(); }} onClick={(event) => { if (event.target === event.currentTarget && !lock.current) close(); }}>
      <form onSubmit={(event) => {
        event.preventDefault();
        if (lock.current || (!request.options && value !== 'CONFIRM')) return;
        lock.current = true;
        setBusy(true);
        void request.apply(value).then((result) => { if (mounted.current && result !== false) close(); }).catch((failure: unknown) => { if (mounted.current) setError(failure instanceof Error ? failure.message : String(failure)); }).finally(() => { lock.current = false; if (mounted.current) setBusy(false); });
      }}>
        <h3 id="reactRelayDialogTitle">{request.title}</h3>
        <p className="muted">{request.hint}</p>
        {request.options ? <div className="relay-change-list" role="radiogroup" aria-labelledby="reactRelayDialogTitle">
          {request.options.map((option) => <label key={option.value} className="relay-change-option"><input type="radio" name="relayChangeChoice" value={option.value} checked={value === option.value} disabled={busy} onChange={() => setValue(option.value)} /><span>{option.text}</span></label>)}
        </div> : <label>برای تأیید، CONFIRM را وارد کنید<input dir="ltr" autoComplete="off" value={value} disabled={busy} onChange={(event) => setValue(event.target.value)} /></label>}
        <p role="alert">{error}</p>
        <div className="relay-change-actions"><button type="submit" className={request.options ? 'info' : 'danger'} disabled={busy || (!request.options && value !== 'CONFIRM')}>اعمال</button><button type="button" className="ghost" disabled={busy} onClick={close}>انصراف</button></div>
      </form>
    </dialog>, document.body,
  );
}
