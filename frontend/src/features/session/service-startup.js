import { createSessionRuntime } from './runtime.js';

export function initializeSessionruntime(runtime) {
runtime.sessionRuntime = createSessionRuntime({
      getGeneration: () => runtime.clientConnectionGeneration,
      invalidateGeneration: () => { runtime.clientConnectionGeneration += 1; },
      isBusy: () => runtime.busy,
      setBusy: runtime.setBusy,
      isMonitoring: () => runtime.monitoring,
      beforeConnect: () => {
          runtime.addClientSession = null;
          window.dispatchEvent(new Event('exitflow:add-client-close'));
      },
      stopMonitoring: () => runtime.stopLiveTimer(),
      activateConnection: () => {
          runtime.resetSpeedWindow();
          runtime.monitoring = true;
          runtime.restorePeerPings();
          runtime.restoreInterfacePings();
          runtime.restoreInterfacePublicIps();
      },
      enableLive: () => {
          runtime.isLive = true;
          runtime.paintLiveButton();
          runtime.failStreak = 0;
      },
      loadPanels: current => runtime.loadConnectedPanels(current),
      forceLogout: (message, error) => runtime.forceLogout(message, error)
  });
}
