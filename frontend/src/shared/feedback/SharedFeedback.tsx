import { useEffect, useRef, useSyncExternalStore } from 'react';
import { createPortal } from 'react-dom';
import { feedback } from './store.js';
import { attachConnectionSound } from './connection-sound';
import type { Confirmation } from './types';

function ConfirmDialog({ confirmation }: { confirmation: Confirmation }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const id = confirmation.id;
  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (!element.open) previousFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    element.returnValue = '';
    try { element.showModal(); cancel.current?.focus(); }
    catch { feedback.settle(id, false); }
    return () => {
      // An unmounted dialog must never leave a service caller waiting.
      queueMicrotask(() => {
        if (element.isConnected) return;
        feedback.settle(id, false);
        if (previousFocus.current?.isConnected && !document.querySelector('dialog[open]')) previousFocus.current.focus();
      });
    };
  }, [id]);
  return <dialog ref={dialog} id="panelConfirmDialog" aria-labelledby="panelConfirmTitle" aria-describedby="panelConfirmMessage" onCancel={(event) => { event.preventDefault(); feedback.settle(id, false); }} onClose={() => feedback.settle(id, false)}>
    <form method="dialog" onSubmit={(event) => {
      event.preventDefault();
      const submitter = (event.nativeEvent as SubmitEvent).submitter;
      feedback.settle(id, submitter instanceof HTMLButtonElement && submitter.value === 'accept');
    }}>
      <h2 id="panelConfirmTitle">{confirmation.title}</h2>
      <p id="panelConfirmMessage">{confirmation.message}</p>
      <div id="panelConfirmDetails" hidden={!confirmation.items.length}><p>{confirmation.detailLabel}</p><ul>{confirmation.items.map((value, index) => <li key={index} dir="auto">{value}</li>)}</ul></div>
      <footer className="relay-actions"><button ref={cancel} type="submit" value="cancel" autoFocus>{confirmation.cancelLabel}</button><button type="submit" value="accept" className={confirmation.destructive ? 'danger' : undefined}>{confirmation.acceptLabel}</button></footer>
    </form>
  </dialog>;
}

export function SharedFeedback() {
  const snapshot = useSyncExternalStore(feedback.subscribe, feedback.getSnapshot, feedback.getSnapshot);
  const toasts = useRef<HTMLDivElement>(null);
  useEffect(() => feedback.attach(), []);
  useEffect(attachConnectionSound, []);
  useEffect(() => {
    const element = toasts.current!;
    const hide = () => { if (element.matches(':popover-open')) element.hidePopover(); };
    if (!snapshot.toasts.length) { hide(); return; }
    // Reinsert above newly opened modal dialogs in the browser's top layer.
    const show = () => { hide(); element.showPopover(); };
    show();
    const observer = new MutationObserver(records => {
      if (records.some(record => record.target instanceof HTMLDialogElement)) show();
    });
    observer.observe(document.body, { subtree: true, attributes: true, attributeFilter: ['open'] });
    return () => observer.disconnect();
  }, [snapshot.toasts]);
  return createPortal(<>
    <div ref={toasts} popover="manual" id="relayToasts" className="relay-toasts" role="status" aria-live="polite" aria-atomic="false">{snapshot.toasts.map((toast) => <div key={toast.id} className="relay-toast" dir="rtl" data-failed={String(toast.failed)}><strong>{toast.heading}</strong>{toast.message && <span dir="auto">{toast.message}</span>}</div>)}</div>
    {snapshot.confirmation && <ConfirmDialog key={snapshot.confirmation.id} confirmation={snapshot.confirmation} />}
  </>, document.body);
}
