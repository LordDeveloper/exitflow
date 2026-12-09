/** @returns {import('./types').FeedbackService} */
export function createFeedbackStore() {
  /** @type {import('./types').FeedbackSnapshot} */
  let snapshot = { confirmation: null, toasts: [] };
  /** @type {Set<() => void>} */
  const listeners = new Set();
  /** @type {Map<number, ReturnType<typeof setTimeout>>} */
  const timers = new Map();
  /** @type {((accepted: boolean) => void) | null} */
  let resolveConfirmation = null;
  let sequence = 0;
  let attachments = 0;
  const publish = () => { for (const listener of listeners) listener(); };
  /** @param {number} id */
  function dismiss(id) {
    clearTimeout(timers.get(id));
    timers.delete(id);
    snapshot = { ...snapshot, toasts: snapshot.toasts.filter((toast) => toast.id !== id) };
    publish();
  }
  /** @type {import('./types').FeedbackService} */
  const service = {
    subscribe(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    getSnapshot: () => snapshot,
    confirm(message, options = {}) {
      if (snapshot.confirmation) return Promise.resolve(false);
      const confirmation = {
        id: ++sequence, message: String(message ?? ''), title: options.title || 'تأیید عملیات',
        items: (options.items || []).map(String), detailLabel: options.detailLabel || '',
        cancelLabel: options.cancelLabel || 'انصراف', acceptLabel: options.acceptLabel || 'تأیید', destructive: Boolean(options.destructive),
      };
      return new Promise((resolve) => {
        resolveConfirmation = resolve;
        snapshot = { ...snapshot, confirmation };
        publish();
      });
    },
    settle(id, accepted) {
      if (snapshot.confirmation?.id !== id) return;
      const resolve = resolveConfirmation;
      resolveConfirmation = null;
      snapshot = { ...snapshot, confirmation: null };
      publish();
      resolve?.(accepted);
    },
    toast(heading, message = '', failed = false, stay = 5000) {
      const toast = { id: ++sequence, heading: String(heading ?? ''), message: String(message || ''), failed: Boolean(failed) };
      const removed = snapshot.toasts.length >= 4 ? snapshot.toasts[0] : null;
      if (removed) { clearTimeout(timers.get(removed.id)); timers.delete(removed.id); }
      snapshot = { ...snapshot, toasts: [...snapshot.toasts.slice(-3), toast] };
      timers.set(toast.id, setTimeout(() => dismiss(toast.id), stay));
      publish();
    },
    clear() {
      for (const timer of timers.values()) clearTimeout(timer);
      timers.clear();
      const resolve = resolveConfirmation;
      resolveConfirmation = null;
      snapshot = { confirmation: null, toasts: [] };
      publish();
      resolve?.(false);
    },
    attach() {
      attachments += 1;
      return () => {
        attachments -= 1;
        // React StrictMode immediately reattaches effects during its lifecycle check.
        queueMicrotask(() => { if (!attachments) service.clear(); });
      };
    },
  };
  return service;
}

export const feedback = createFeedbackStore();
if (typeof window !== 'undefined') window.exitflowFeedback = feedback;
