import type { TabId } from '../../app/types';

export interface NavigationSnapshot {
  tab: TabId;
  monitoring: boolean;
  live: boolean;
  clients: number;
  wireguard: number;
  updatedAt: number | null;
}

declare global {
  interface Window {
    exitflowNavigation?: {
      getSnapshot: () => NavigationSnapshot;
      selectTab: (tab: TabId) => void;
      toggleLive: () => void;
    };
  }
  interface WindowEventMap {
    'exitflow:navigation': CustomEvent<NavigationSnapshot>;
  }
}
