import { useEffect, useState } from 'react';

declare global {
  interface Window {
    exitflowMonitoring?: {
      getEnabled: () => boolean;
      poll: () => Promise<void>;
      resetSpeeds: () => void;
      interval: number;
    };
  }
  interface WindowEventMap {
    'exitflow:monitoring': CustomEvent<{ enabled: boolean }>;
  }
}

export function Monitoring() {
  const [enabled, setEnabled] = useState(() => window.exitflowMonitoring?.getEnabled() ?? false);
  useEffect(() => {
    const update = (event: WindowEventMap['exitflow:monitoring']) => setEnabled(event.detail.enabled);
    window.addEventListener('exitflow:monitoring', update);
    setEnabled(window.exitflowMonitoring?.getEnabled() ?? false);
    return () => window.removeEventListener('exitflow:monitoring', update);
  }, []);

  useEffect(() => {
    const service = window.exitflowMonitoring;
    if (!service || !enabled) return;
    const poll = () => { void service.poll(); };
    const timer = window.setInterval(poll, service.interval);
    const visibility = () => {
      service.resetSpeeds();
      if (!document.hidden) poll();
    };
    document.addEventListener('visibilitychange', visibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [enabled]);
  return null;
}
