export interface AgentServer {
  id: string;
  label: string;
  host: string;
  port: number;
}

export interface AgentStatus {
  connection: 'connected' | 'offline' | 'unreachable';
  version?: string | null;
  can_update?: boolean;
  detail?: string;
}

export interface AgentSummary { host: string; count: number }
export type AgentServerUpdate = { label: string } & ({ host: string; port: number } | { link: string });
export interface AgentParent { node_suspended?: boolean; auto_recovery?: boolean; last_error?: string; last_error_at?: number; service_active?: boolean; optimization_profile?: 'balanced' | 'xbox' | 'speed' | 'lowMtu' | 'custom' | null; tcp_bbr?: boolean; tcp_mtu_probing?: number; has_other_dashboard_peers?: boolean; local?: string; id: string; label: string; address: string; interface: string; endpoint: string; port: number; endpoint_port?: number; keepalive?: number; mss_enabled?: boolean; mss_value?: number; block_quic?: boolean; wg_optimization?: boolean; active: boolean; enabled: boolean; activation_pending?: boolean; kind: 'interface'; protocol: 'wireguard' | 'sstp' }
export interface AgentPeer { dashboard_owned?: boolean; id: string; parent_id: string; label: string; address: string; interface: string; remote: string; endpoint: string; endpoint_port: number; keepalive?: number; allowed_mode?: 'node' | 'internet'; active: boolean; enabled: boolean; activation_pending?: boolean; kind: 'peer'; protocol: 'wireguard' | 'sstp' }
export interface AgentInventory { host: string; exits: (AgentParent | AgentPeer | Record<string, unknown>)[]; server_interfaces?: AgentParent[]; peer_slots?: { parent_id: string; address: string; available: boolean }[] }

declare global {
  interface Window {
    exitflowServers: {
      hasNode(serverId: string, id: string): boolean;
      recoverNodes(candidates: { serverId: string; id: string }[]): void;
      addNode(serverId: string, id: string): void;
      forgetNode(serverId: string, id: string): void;
      getServers: () => AgentServer[];
      getSelected: () => string;
      select: (id: string) => void;
      read: () => Promise<void>;
      register: (label: string, link: string) => Promise<AgentSummary>;
      update: (id: string, changes: AgentServerUpdate) => Promise<AgentSummary>;
      status: (id: string) => Promise<AgentStatus>;
      updateAgent: (id: string) => Promise<void>;
      refresh: (id: string) => Promise<AgentSummary>;
      inventory: (id: string) => Promise<AgentInventory>;
      cachedInventory: (id: string) => Promise<AgentInventory | null>;
      request: (id: string, request: Record<string, unknown>) => Promise<unknown>;
      openPeer: (serverId: string, parent: AgentParent) => void;
      forget: (id: string) => Promise<void>;
    };
  }
  interface WindowEventMap { 'exitflow:servers-update': Event }
}
