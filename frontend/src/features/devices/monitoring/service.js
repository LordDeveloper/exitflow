import { createTrafficSamples } from './traffic.js';
import { createWireguardCollector } from './wireguard.js';
import { createClientCollector } from './clients.js';

export function createMonitoringService(hooks, requests) {
  const samples = createTrafficSamples(hooks);
  const wireguard = createWireguardCollector(hooks, requests, samples);
  const clients = createClientCollector(hooks, requests, samples);
  let polling = false;

  async function refreshAll() {
    const session = requests.capture();
    const now = Date.now();
    const routes = Promise.all([wireguard.loadWireguardSection(now, session), hooks.refreshSstp()]).then(([result]) => result);
    const results = await Promise.allSettled([routes, hooks.loadPanel('tabClients', () => clients.loadClientsSection(now, routes, session))]);
    requests.assertCurrent(session);
    const rejected = results.find((result) => result.status === 'rejected');
    if (rejected) throw rejected.reason;
    hooks.publishNavigation({ updatedAt: now });
  }

  function resetSpeedWindow() {
    samples.reset();
    hooks.resetModemSamples();
  }

  async function poll() {
    const status = hooks.pollState();
    if (!status.monitoring || !status.live || status.busy || polling || status.hidden) {
      if (status.hidden) resetSpeedWindow();
      return;
    }
    polling = true;
    const session = requests.capture();
    try {
      await refreshAll();
      requests.assertCurrent(session);
      void hooks.monitorSmartIfaceModems(Date.now(), session).catch((error) => { if (requests.current(session)) hooks.setPollStatus('انتخاب هوشمند: ' + error.message); });
      hooks.setFailStreak(0);
      hooks.setPollStatus('');
    } catch (error) {
      if (!requests.current(session)) return;
      hooks.setFailStreak(hooks.getFailStreak() + 1);
      hooks.setPollStatus('قطع موقت دریافت زنده: ' + error.message);
    } finally { polling = false; }
  }
  return { ...wireguard, ...clients, ...samples, refreshAll, resetSpeedWindow, poll };
}
