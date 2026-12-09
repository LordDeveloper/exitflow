export interface ConfirmationOptions {
  title?: string;
  items?: string[];
  detailLabel?: string;
  cancelLabel?: string;
  acceptLabel?: string;
  destructive?: boolean;
}
export interface Confirmation {
  id: number;
  message: string;
  title: string;
  items: string[];
  detailLabel: string;
  cancelLabel: string;
  acceptLabel: string;
  destructive: boolean;
}
export interface FeedbackToast {
  id: number;
  heading: string;
  message: string;
  failed: boolean;
}
export interface FeedbackSnapshot {
  confirmation: Confirmation | null;
  toasts: FeedbackToast[];
}
export interface FeedbackService {
  subscribe: (listener: () => void) => () => void;
  getSnapshot: () => FeedbackSnapshot;
  confirm: (message: string, options?: ConfirmationOptions) => Promise<boolean>;
  settle: (id: number, accepted: boolean) => void;
  toast: (heading: string, message?: string, failed?: boolean, stay?: number) => void;
  clear: () => void;
  attach: () => () => void;
}
declare global {
  interface Window {
    exitflowFeedback?: FeedbackService;
  }
}
