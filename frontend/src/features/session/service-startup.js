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
      confirmFactoryReset: router => runtime.confirmPanel(
          'ابتدا تنظیمات، کلیدها و فهرست سرورهای داشبورد پاک می‌شوند. سپس روتر «' + router + '» به تنظیمات کارخانه برمی‌گردد و اتصال قطع می‌شود. بازنشانی انجام شود؟',
          { title: 'بازنشانی به تنظیمات کارخانه', acceptLabel: 'بازنشانی کارخانه', destructive: true }
      ),
      resetDashboardStorage: async () => {
          await runtime.localDashboard('factory-reset', { confirmation: 'RESET' });
          runtime.clientNames.clear();
      },
      resumeMonitoring: () => { if (runtime.monitoring && runtime.isLive) runtime.startLiveTimer(); },
      forceLogout: (message, error) => runtime.forceLogout(message, error)
  });
}
