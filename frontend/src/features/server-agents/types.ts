export interface AgentServer {
  id: string;
  label: string;
  host: string;
  port: number;
}

export interface AgentSummary { host: string; count: number }

declare global {
  interface Window {
    exitflowServers: {
      getServers: () => AgentServer[];
      getSelected: () => string;
      select: (id: string) => void;
      read: () => Promise<void>;
      register: (label: string, link: string) => Promise<AgentSummary>;
      refresh: (id: string) => Promise<AgentSummary>;
      forget: (id: string) => Promise<void>;
      backToLogin: () => void;
    };
  }
  interface WindowEventMap { 'exitflow:servers-update': Event }
}
