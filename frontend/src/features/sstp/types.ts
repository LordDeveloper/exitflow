import type { AgentServer } from '../server-agents/types';

export type SstpAction = 'connect' | 'disconnect' | 'restart' | 'repair' | 'delete';
export type SstpTool = 'probe' | 'diagnose' | 'benchmark';
export interface PathChoice { uplink: string; gateway: string; distance: number }
export interface SstpEditorData {
  id: string;
  values: Record<string, string | boolean>;
  choices: PathChoice[];
  version: string;
  sni: boolean;
  uplinks: string[];
  cas: string[];
}
export interface SstpCard {
  id: string; serverExit?: { id: string; parent_id?: string; host?: string; port?: number; serverId?: string | number }; name: string; disabled: boolean; state: string;
  local?: string; modem: string; publicIp?: string; connection: string; traffic: string; probe: string; detail: string;
}
export interface SstpSnapshot { monitoring: boolean; busy: boolean; cards: SstpCard[] }
export interface SstpSession {
  isCurrent: () => boolean;
  acquire: () => Promise<boolean>;
  release: () => void;
  editor: (id: string) => Promise<SstpEditorData>;
  save: (id: string, data: FormData) => Promise<boolean>;
  action: (id: string, action: SstpAction) => Promise<void>;
  tool: (id: string, mode: SstpTool, data: FormData, progress: (result: string) => void) => Promise<string>;
}
declare global {
  interface Window {
    exitflowSstp: {
      getSnapshot: () => SstpSnapshot;
      refresh: () => Promise<boolean>;
      create: () => Promise<void>;
      managePeer: (server: AgentServer, parentId: string, peerId: string,
        action: 'attach' | 'route' | 'start' | 'stop' | 'restart' | 'remove', path?: { modem: string }) => Promise<void>;
      testPeer: (id: string, action: 'ping' | 'publicIp' | 'traffic') => Promise<string>;
      mullvad: (id: string) => Promise<void>;
      clients: () => void;
      addClient: (id: string) => void;
      wireguards: () => string[];
      startSession: () => SstpSession;
    };
  }
  interface WindowEventMap {
    'exitflow:sstp-update': Event;
    'exitflow:sstp-reset': Event;
    'exitflow:sstp-status': CustomEvent<{ message: string; editor: boolean }>;
  }
}
