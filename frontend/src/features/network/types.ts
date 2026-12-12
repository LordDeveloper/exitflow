export interface LanInput {
  iface: string;
  address: string;
  count: number;
  egress: string;
  dns: string[];
}

export interface ModemCardData {
  key: string;
  name: string;
  port: string;
  gateway: string;
  address: string;
  subnet: string;
  seen: boolean;
  down: boolean;
  enabled: boolean;
  selected: boolean;
  dhcpEgress: boolean;
  download: string;
  upload: string;
  rateNote: string;
  trafficStatus: 'online' | 'upload-only' | 'idle' | 'unreachable' | 'sampling';
  clients: { ip: string; name: string }[];
  interfaces: string[];
}

export interface NetworkSnapshot {
  session: number;
  connected: boolean;
  busy: boolean;
  status: string;
  modemStatus: string;
  addStatus: string;
  empty: string;
  lan: LanInput & { exists: boolean };
  modems: ModemCardData[];
}

export type NetworkAction = 'refresh' | 'modem-refresh' | 'reset' | 'gateway-access' | 'save' | 'add' | 'rename' | 'toggle' | 'ping' | 'route' | 'repair' | 'remove';
export interface RenameInput { key: string; name: string }

export type ModemDiagnosticMode = 'ping' | 'trace' | 'diagnose';
export interface ModemDiagnosticOptions {
  mode: ModemDiagnosticMode;
  target: string;
  count: number;
  protocol: 'icmp' | 'udp';
  port: number;
}

export interface NetworkBridge {
  diagnostic: (generation: number, key: string, options: ModemDiagnosticOptions, report: (line: string) => void, signal: AbortSignal) => Promise<void>;
  getSnapshot: () => NetworkSnapshot;
  preview: (address: string, count: number, egress: string) => { range: string; hint: string };
  action: (action: NetworkAction, session: number, input?: LanInput | RenameInput | string) => Promise<boolean>;
}

declare global {
  interface Window { exitflowNetwork?: NetworkBridge }
  interface WindowEventMap {
    'exitflow:network': CustomEvent<NetworkSnapshot>;
  }
}
