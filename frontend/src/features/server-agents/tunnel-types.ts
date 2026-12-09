import type { AgentServer } from './types';
import type { PathChoice } from '../sstp/types';

export interface TunnelController {
  protocol: 'wireguard' | 'sstp';
  targetName: string;
  servers: AgentServer[];
  selected: string;
  isCurrent: () => boolean;
  getState: () => { locked: boolean; nodeId: string };
  addresses: (server: string) => Promise<{ addresses: TunnelAddress[]; hint: string }>;
  paths: () => Promise<{ uplinks: string[]; choices: PathChoice[] }>;
  create: (values: Record<string, string>, progress: (message: string) => void) => Promise<boolean>;
  close: () => void;
  abandon: () => void;
}
export interface TunnelAddress { address: string; interface: string; needsEndpoint: boolean }

declare global {
  interface WindowEventMap { 'exitflow:tunnel-open': CustomEvent<TunnelController> }
}
