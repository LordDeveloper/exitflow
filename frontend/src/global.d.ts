import type { TabId } from './app/types';
import type { ClientPanelBridge, ClientPanelBusyEvent, ClientPanelSelectionEvent, ClientPanelSnapshotEvent } from './features/devices/types';

declare global {
  interface Window {
    exitflowDesktop?: boolean;
    exitflowDesktopVersion?: string;
    exitflowClients?: ClientPanelBridge;
  }

  interface WindowEventMap {
    'exitflow:tabchange': CustomEvent<{ tab: TabId }>;
    'exitflow:clients-update': ClientPanelSnapshotEvent;
    'exitflow:client-busy': ClientPanelBusyEvent;
    'exitflow:client-selection': ClientPanelSelectionEvent;
    'exitflow:client-status': CustomEvent<{ ip: string; status: string }>;
    'exitflow:close-client-pickers': CustomEvent<{ ip?: string }>;
  }
}

export {};
