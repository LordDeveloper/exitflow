export interface ChrBackupSession {
  isCurrent: () => boolean;
  readFiles: () => Promise<string[]>;
  save: (name: string, password: string) => Promise<unknown>;
  load: (name: string, password: string) => Promise<unknown>;
}

export interface ChrBackupBridge {
  startSession: () => ChrBackupSession | null;
}

declare global {
  interface Window {
    exitflowChrBackup?: ChrBackupBridge;
  }
}
