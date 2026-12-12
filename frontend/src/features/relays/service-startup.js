import { normPrefix, assertId, asList, asId } from '../../shared/router/utilities.js';
import { createRelayRuntime } from './runtime.js';
import { formatBytes, formatSpeed } from '../devices/monitoring/traffic.js';

export function initializeRelaybusy(runtime) {
runtime.relayBusy = false;
runtime.relayServices = createRelayRuntime({
      monitoring: () => runtime.monitoring, generation: () => runtime.clientConnectionGeneration,
      base: runtime.getBaseUrl, headers: () => runtime.getAuthHeaders(false), request: runtime.apiFetch, asList,
      dashboard: runtime.localDashboard, id: assertId, asId, prefix: normPrefix,
      policyAddress: runtime.ifacePolicyAddress, availablePort: runtime.availableWireGuardPort,
      busy: () => runtime.relayBusy || runtime.interfaceBusy || runtime.busy,
      setBusy: value => { runtime.relayBusy = value; },
      context: () => ({ monitoring: runtime.monitoring, generation: runtime.clientConnectionGeneration, models: runtime.wgCatalog,
          upstream: runtime.mullvadUpstream, pings: runtime.peerTests, traffic: runtime.peerTrafficTests }),
      isListed: runtime.isListedWireGuardPeer,
      uplinkLabel: name => runtime.uplinkDisplayName?.(name) || name,
      toast: runtime.showRelayToast, confirm: (message, destructive = false) => runtime.confirmPanel(message, { destructive }),
      diagnose: name => runtime.openDiagnoseModal(name), refresh: () => runtime.refreshAll(),
      emit: (name, detail) => window.dispatchEvent(new CustomEvent(name, { detail })),
      forget: name => { runtime.peerTrafficTests.delete(name); if (!runtime.isExitIfaceName(name)) runtime.forgetPeerPing(name); },
      displayMs: runtime.LIVE_TEST_DISPLAY_MS, lastPing: runtime.lastPeerPing, speed: formatSpeed, bytes: formatBytes,
      targetBusy: runtime.peerPingTargetBusy, summarizePing: runtime.summarizePing, rememberPing: runtime.rememberPeerPing
  });
window.exitflowRelays = runtime.relayServices.bridge;
window.exitflowCredentials = runtime.relayServices.credentials.bridge;
}
