import { useSyncExternalStore, type ReactNode } from 'react';
import { panelLoading } from './panel-loading';

export function PanelContent({ panel, children }: { panel: string; children: ReactNode }) {
  const snapshot = useSyncExternalStore(panelLoading.subscribe, panelLoading.getSnapshot);
  const state = snapshot[panel];
  return <>
    <div hidden={state?.loading}>{children}</div>
    {state?.loading && <div className="section-skeleton" role="status" aria-label="در حال بارگذاری">
      <div className="skeleton-heading skeleton-block" />
      <div className="client-cards">{Array.from({ length: 4 }, (_, card) => <div key={card} className="client-card skeleton-card">
        {Array.from({ length: 4 }, (_, block) => <div key={block} className="skeleton-block" />)}
      </div>)}</div>
    </div>}
    {state?.error && <p role="alert">{state.error} <button type="button" onClick={() => panelLoading.retry(panel)}>تلاش دوباره</button></p>}
  </>;
}
