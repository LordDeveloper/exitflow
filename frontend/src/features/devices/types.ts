export interface ClientBadge {
  label: string;
  kind: 'direct' | 'dns' | 'vpn' | 'warning';
  address?: string;
}

export interface ClientPeer {
  name: string;
  label: string;
  meta: string;
  disabled: boolean;
  unavailable: boolean;
  flag: string;
  searchText: string;
}

export interface ClientCardData {
  ip: string;
  host: string;
  name: string;
  mac: string;
  leaseId: string;
  dynamic: boolean;
  here: boolean;
  offline: boolean;
  kind: string;
  modem: string;
  peerModem?: string;
  assigned: string;
  assignedLabel: string;
  assignedMeta: string;
  assignedDisabled: boolean;
  routeKey: string;
  routeLabel: string;
  routePrefix: string;
  routeType: 'direct' | 'vpn' | 'modem';
  wired: boolean;
  searchText: string;
  iranBypass?: boolean;
  iranBypassActive?: boolean;
  iranBypassAvailable?: boolean;
  gameSplit: boolean;
  gameSplitEnabled: boolean;
  badge: ClientBadge;
  downloadSpeed: string;
  uploadSpeed: string;
  download: string;
  upload: string;
  connections: number;
}

export interface ClientPanelSnapshot {
  monitoring: boolean;
  busy: boolean;
  rows: ClientCardData[];
  peers: ClientPeer[];
}

export type ClientTrafficRow = Record<string, string | number | boolean | undefined>;

export interface ClientPanelBridge {
  startTraffic?: (ip: string) => (() => Promise<ClientTrafficRow[]>) | null;
  getSnapshot: () => ClientPanelSnapshot;
  onVisibleCount: (count: number) => void;
  setSelection: (ip: string, value: string) => void;
  addClient: (ip: string, session: number) => Promise<'applied' | 'cancelled' | 'stale'>;
  action: (
    action: 'assign' | 'iran-bypass' | 'game-split' | 'ping' | 'flush' | 'disconnect' | 'rename' | 'add-client',
    payload: { ip?: string; target?: string; enabled?: boolean; route?: string },
  ) => Promise<void>;
}

export interface AddClientRequest {
  session: number;
  target: string;
  label: string;
}

export type ClientPanelSelectionEvent = CustomEvent<{ ip: string; value: string }>;
export type ClientPanelSnapshotEvent = CustomEvent<ClientPanelSnapshot>;
export type ClientPanelBusyEvent = CustomEvent<{ busy: boolean }>;
