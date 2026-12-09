export type RouterRow = Record<string, string | number | boolean | null | undefined>;
export interface DiagnosticPeer {
  name: string;
  label: string;
  endpoint: string;
  port: string;
  unhealthy: boolean;
  upstream: string;
  defaultUpstream: string;
  isExit: boolean;
}
export interface DiagnosticSession {
  isCurrent: () => boolean;
  request: (path: string, body?: Record<string, string | number>, timeout?: number, method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE') => Promise<unknown>;
  clientRoute: (ip: string) => { peer: string; sstp: boolean };
  localInterface: (rows: RouterRow[], ip: string) => string;
  handshake: (rows: RouterRow[]) => { ok: boolean; text: string; endpoint: string };
  beginMutation: () => () => void;
}
export type DiagnosticRequest =
  | { kind: 'client'; ip: string; host: string }
  | { kind: 'diagnostics'; peer: string };
export interface DiagnosticsBridge {
  startSession: () => DiagnosticSession | null;
  peers: () => DiagnosticPeer[];
  pending: DiagnosticRequest | null;
}
declare global {
  interface Window {
    exitflowDiagnostics?: DiagnosticsBridge;
    openClientPingModal?: (ip: string, host?: string) => void;
    openDiagModal?: (peer?: string) => void;
  }
  interface WindowEventMap {
    'exitflow:diagnostics-open': CustomEvent<DiagnosticRequest>;
  }
}
