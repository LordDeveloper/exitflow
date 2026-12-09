export interface PanelLoadState { loading: boolean; error: string }
const empty: PanelLoadState = { loading: false, error: '' };
const loaded = new Set<string>();
const pending = new Map<string, Promise<unknown>>();
const actions = new Map<string, () => unknown | Promise<unknown>>();
const listeners = new Set<() => void>();
let snapshot: Record<string, PanelLoadState> = {};

function publish(id: string, state: PanelLoadState) {
  snapshot = { ...snapshot, [id]: state };
  listeners.forEach(listener => listener());
}

export const panelLoading = {
  subscribe(listener: () => void) {
    listeners.add(listener);
    return () => { listeners.delete(listener); };
  },
  getSnapshot: () => snapshot,
  getState: (id: string) => snapshot[id] ?? empty,
  load(id: string, action: () => unknown | Promise<unknown>): Promise<unknown> {
    actions.set(id, action);
    if (pending.has(id)) return pending.get(id)!;
    if (loaded.has(id)) return Promise.resolve().then(action);
    publish(id, { loading: true, error: '' });
    const request = Promise.resolve().then(action).then(result => {
      if (pending.get(id) === request && result !== false) loaded.add(id);
      return result;
    }).catch((error: unknown) => {
      if (pending.get(id) === request) publish(id, { loading: false, error: error instanceof Error ? error.message : String(error) });
      throw error;
    }).finally(() => {
      if (pending.get(id) !== request) return;
      pending.delete(id);
      publish(id, { ...panelLoading.getState(id), loading: false });
    });
    pending.set(id, request);
    return request;
  },
  retry(id: string) {
    const action = actions.get(id);
    if (action) void panelLoading.load(id, action).catch(() => {});
  },
  reset() {
    loaded.clear();
    pending.clear();
    actions.clear();
    snapshot = {};
    listeners.forEach(listener => listener());
  },
};
