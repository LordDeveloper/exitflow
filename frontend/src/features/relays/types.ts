export type RouterRow = Record<string, string>;
export interface Relay {
  name: string;
  city?: string;
  country?: string;
  ip?: string;
  publicKey?: string;
  active?: boolean;
}
export interface RelayNode {
  id: string;
  name: string;
  disabled: boolean;
  peer: { id: string; endpoint: string; publicKey: string } | null;
  availability: number;
  ping: number | null;
  state: string;
  healthState: string;
  handshake: string;
  endpoint: string;
  clients: string;
  latency: string;
  rxSpeed: string;
  txSpeed: string;
  rx: string;
  tx: string;
  exit: string;
  exitNote: string;
}
export interface RelaySnapshot {
  monitoring: boolean;
  busy: boolean;
  session: number;
  ready: boolean;
  nodes: RelayNode[];
  uplinks: string[];
  uplinkLabels?: Record<string, string>;
  upstream: string;
}
export interface ProvisionedRelay {
  relay: Relay;
  address: string;
  key: string;
  credentialId: number;
  credentialName: string;
  network: string;
}
export interface RelaySession {
  isCurrent: () => boolean;
  request: (path: string, method?: string, body?: Record<string, unknown>, timeout?: number) => Promise<unknown>;
  provision: (name: string) => Promise<ProvisionedRelay>;
  begin: () => () => void;
  refresh: () => Promise<void>;
  test: (name: string, traffic?: boolean, endpoint?: string) => Promise<string>;
  upstream: string;
  policyAddress: (name: string) => string;
  exitTable: (uplink: string) => string;
}
export interface RelaysBridge {
  snapshot: () => RelaySnapshot;
  catalog: () => Promise<Relay[]>;
  startSession: () => RelaySession | null;
  confirm: (message: string, destructive?: boolean) => Promise<boolean>;
  diagnose: (name: string) => void;
  toast: (heading: string, message: string, failed?: boolean) => void;
}
declare global {
  interface Window { exitflowRelays?: RelaysBridge }
  interface WindowEventMap {
    'exitflow:relays-update': CustomEvent<RelaySnapshot>;
    'exitflow:relays-load': CustomEvent;
    'exitflow:relays-status': CustomEvent<{ message: string }>;
  }
}
