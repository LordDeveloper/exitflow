import type { AgentServer } from '../server-agents/types';

export type RouterRow = Record<string, string>;
export interface InterfaceCard {
  id: string; name: string; isNew: boolean; disabled: boolean; offline: boolean;
  online?: boolean; clientCount?: number; mullvadCount?: number;
  selected: boolean; state: string; mtu: string; port: string;
  ping: string; pingTitle: string; pingRunning: boolean; publicIp: string;
  handshake: string; endpoint: string; configuredEndpoint?: string; rxSpeed: string; txSpeed: string;
  rx: string; tx: string; test: string; trafficRunning: boolean;
  modem: string; modemName?: string; modemNote: string; dns: { ips?: string[]; ip?: string; state?: string; detail?: string }; dnsActiveIps?: string[]; dnsConfigurable?: boolean;
  serverId?: string; serverHost?: string; serverPort?: number;
  serverExitId?: string; serverPeerId?: string; serverParentExitId?: string;
  serverNode?: boolean; nodeOnlyPeer?: boolean;
}
export interface InterfacesSnapshot {
  session: number; connected: boolean; busy: boolean; pingAllBusy: boolean; status: string;
  cards: InterfaceCard[]; modems: { value: string; label: string }[];
}
export interface InterfaceDraft {
  token: number; target: RouterRow | null; name: string; mtu: string; port: string;
  disabled: boolean; addresses: string; peers: RouterRow[];
}
export interface PeerDraft { token: number; name: string; peers: RouterRow[] }
export interface ToolDraft { token: number; name: string; mtu: string; kind: 'continuous' | 'mtu' | 'game' }
export interface ManualPeer { id?: string; values: Record<string, string | boolean> }
export interface InterfaceSave {
  token: number; name: string; mode: 'manual' | 'file'; file?: File;
  values: Record<string, string | boolean>; peers: ManualPeer[];
}
export type DnsSetupAction = 'package' | 'device-mode';
export type DnsSetupStage = DnsSetupAction | 'package-reboot' | 'cold-reboot';
export interface InterfacesBridge {
  snapshot(): InterfacesSnapshot;
  refresh(session: number): Promise<boolean>;
  exportConfig(session: number, name: string): Promise<{ filename: string; content: string }>;
  action(action: 'route' | 'power' | 'restart' | 'ping' | 'traffic' | 'publicIp' | 'continuous' | 'mtu' | 'game' | 'remove' | 'dns' | 'modem' | 'pingAll' | 'restartAll' | 'createTunnel', session: number, name?: string, value?: string): Promise<boolean | void>;
  pingNodePeers(session: number, peers: { name: string; target?: string }[], progress: (done: number, total: number) => void, quiet?: boolean): Promise<void>;
  removeNodePeerExits(session: number, names: string[], onRemoved: (name: string) => void, options?: { serverRemoved?: string[] }): Promise<void>;
  manageAgentPeer(session: number, server: AgentServer, parentId: string, peerId: string, action: 'start' | 'stop' | 'restart', name?: string): Promise<void>;
  syncNodeWireguard(session: number, server: AgentServer, parentId: string, peerId?: string): Promise<void>;
  attachAgentPeer(session: number, serverId: string, parentId: string, peerId: string): Promise<void>;
  openTunnelCreate(session: number, protocol: 'wireguard' | 'sstp', target?: Record<string, unknown>, serverNode?: boolean): Promise<void>;
  editor(session: number, name?: string): Promise<InterfaceDraft>;
  save(input: InterfaceSave): Promise<void>;
  peers(session: number, name: string): Promise<PeerDraft>;
  savePeer(token: number, id: string | undefined, values: Record<string, string | boolean>): Promise<PeerDraft>;
  removePeer(token: number, id: string): Promise<PeerDraft>;
  peerAction(token: number, action: 'route' | 'ping' | 'traffic' | 'publicIp', name?: string): Promise<void>;
  managedPeer(token: number): Promise<void>;
  import(session: number, files: File[], name: string, keepalive: string, progress: (text: string) => void): Promise<File[]>;
  release(token: number): void;
  dnsSettings(session: number, name: string): Promise<{ token: number; enabled: boolean; created: boolean; addresses: string[] }>;
  dnsSetupStatus(token: number): Promise<'ready' | DnsSetupAction>;
  saveDnsSettings(token: number, settings: { enabled: boolean; addresses: string[] }, action?: DnsSetupAction): Promise<{ stage: DnsSetupStage } | void>;
  tool(session: number, name: string, kind: ToolDraft['kind']): Promise<ToolDraft>;
  toolPing(token: number, address: string, size?: number): Promise<{ received: number; avg: string; milliseconds: number | null }>;
  toolMtu(token: number, mtu: number): Promise<void>;
}
declare global {
  interface Window { exitflowInterfaces: InterfacesBridge }
  interface WindowEventMap {
    'exitflow:interfaces': CustomEvent<InterfacesSnapshot>;
    'exitflow:interfaces-group': CustomEvent<{ group: 'new' | 'legacy'; focus: boolean }>;
  }
}
