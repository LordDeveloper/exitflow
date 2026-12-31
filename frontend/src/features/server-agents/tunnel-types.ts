import type { AgentServer } from './types';
import type { PathChoice } from '../sstp/types';

export interface BulkPeerProgress {
  address: string;
  interface: string;
  state: 'pending' | 'running' | 'done' | 'failed';
  message: string;
}

export interface TunnelController {
  bulk?: boolean;
  bulkStatus?: () => BulkPeerProgress[];
  createAll?: (progress: (items: BulkPeerProgress[]) => void) => Promise<BulkPeerProgress[]>;
  protocol: 'wireguard' | 'sstp';
  serverNode?: boolean;
  customAddress?: boolean;
  targetName: string;
  targetId?: string;
  targetKind?: 'interface' | 'peer' | 'agent-interface';
  servers: AgentServer[];
  selected: string;
  isCurrent: () => boolean;
  getState: () => { locked: boolean; nodeId: string };
  addresses: (server: string) => Promise<{ addresses: TunnelAddress[]; hint: string; total: number; available: number; used: number; defaults?: { endpoint: string; port: number; keepalive: number } }>;
  paths: () => Promise<{ uplinks: string[]; choices: PathChoice[] }>;
  create: (values: Record<string, string>, progress: (message: string) => void) => Promise<boolean>;
  close: () => void;
  abandon: () => void;
}
export interface TunnelAddress { address: string; interface: string; interfaces: string[]; needsEndpoint: boolean }

declare global {
  interface WindowEventMap { 'exitflow:tunnel-open': CustomEvent<TunnelController> }
}
