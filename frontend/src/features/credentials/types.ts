export interface Credential {
  id: number;
  name: string;
  address: string;
  dns: string;
}

export interface CredentialSnapshot {
  credentials: Credential[];
  usage: Record<string, number>;
  peerLimit: number;
}

export type CredentialAction =
  | { action: 'delete'; id: number }
  | { action: 'create'; raw: string; name?: string }
  | { action: 'update'; id: number; raw: string; name?: string };

export interface CredentialResult {
  updated: number;
  failures: string[];
}

export interface CredentialsBridge {
  getCount: () => number;
  load: () => Promise<CredentialSnapshot>;
  save: (payload: CredentialAction) => Promise<CredentialResult>;
  confirm: (message: string, destructive: boolean) => Promise<boolean>;
}

declare global {
  interface Window {
    exitflowCredentials?: CredentialsBridge;
  }
  interface WindowEventMap {
    'exitflow:credentials-refresh': CustomEvent;
    'exitflow:credentials-count': CustomEvent<{ count: number }>;
  }
}
