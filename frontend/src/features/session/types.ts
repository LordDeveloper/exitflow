export interface LoginCredentials {
  router: string;
  username: string;
  password: string;
}

export interface SessionSnapshot {
  authenticated: boolean;
  username: string;
  busy: boolean;
  status: string;
  error: boolean;
  heal: string;
  healWarning: boolean;
  poll: string;
  routerMeta: string;
  loginRevision: number;
}

export interface RouterConnection {
  base: string;
  headers: Record<string, string>;
}

export interface RouterTransportHooks {
  getLogin: () => LoginCredentials;
  getGeneration: () => number;
  forceLogout: (message: string, error: boolean) => void;
}

export interface SessionRuntimeHooks {
  getGeneration: () => number;
  invalidateGeneration: () => void;
  isBusy: () => boolean;
  setBusy: (busy: boolean) => void;
  isMonitoring: () => boolean;
  confirmFactoryReset: (router: string) => Promise<boolean>;
  resetDashboardStorage: () => Promise<void>;
  resumeMonitoring: () => void;
  beforeConnect: () => void;
  stopMonitoring: () => void;
  activateConnection: () => void;
  enableLive: () => void;
  loadPanels: (current: () => boolean) => void;
  forceLogout: (message: string, error: boolean) => void;
}

export interface SessionBridge {
  getSnapshot: () => SessionSnapshot;
  getLogin: () => LoginCredentials;
  connect: (credentials?: LoginCredentials) => Promise<void>;
  factoryReset: () => Promise<void>;
  logout: () => void;
}

export interface SessionRuntime extends SessionBridge {
  getBaseUrl: () => string;
  getAuthHeaders: (hasBody?: boolean) => Record<string, string>;
  apiFetch: (endpoint: string, method?: string, body?: unknown, timeoutMs?: number, session?: RouterConnection | null) => Promise<unknown>;
  sanitizeRouterInput: (input: unknown) => { origin: string; base: string; display: string };
  basicAuthHeader: (user: string, password: string) => string;
  errorText: (status: number, body: string) => string;
  publish: (patch: Partial<SessionSnapshot>) => void;
  setAuthUi: (authenticated: boolean, username?: string) => void;
  setStatus: (message: string, error?: boolean) => void;
  clearSession: (message?: string, error?: boolean) => void;
  loadSavedLogin: () => boolean;
  setHeal: (message: string, warning?: boolean) => void;
  setPollStatus: (message: string) => void;
  dispose: () => void;
}

declare global {
  interface Window {
    exitflowSession: SessionBridge;
  }
}
