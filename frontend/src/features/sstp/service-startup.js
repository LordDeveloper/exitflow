import { isTrue, isIpv4, ipOnly, sameIp, assertId, asList, asId, safeComment, isInternalId } from '../../shared/router/utilities.js';
import { formatAge } from '../../shared/router/formatting.js';
import { createSstpService } from './service.js';
import { formatBytes } from '../devices/monitoring/traffic.js';

export function initializeSstpservice(runtime) {
runtime.sstpService = createSstpService({
      registry: runtime.serverRegistry,
      live: {
          get monitoring() { return runtime.monitoring; },
          get busy() { return runtime.busy; },
          get clientConnectionGeneration() { return runtime.clientConnectionGeneration; },
          get GAME_LAN_PREFIXES() { return runtime.GAME_LAN_PREFIXES; },
          get latestClientRows() { return runtime.latestClientRows; },
          get wgCatalog() { return runtime.wgCatalog; },
          get navigationSnapshot() { return runtime.navigationSnapshot; },
          get wireguardPath() { return runtime.wireguardPath; },
          get wireguardPeersPath() { return runtime.wireguardPeersPath; },
          get newWireguardInterfaceTag() { return runtime.newWireguardInterfaceTag; }
      },
      hooks: {
          getBaseUrl: (...args) => runtime.getBaseUrl(...args),
          getAuthHeaders: (...args) => runtime.getAuthHeaders(...args),
          interfaceToolConnected: (...args) => runtime.interfaceToolConnected(...args),
          apiFetch: (...args) => runtime.apiFetch(...args),
          asList: (...args) => asList(...args),
          isInternalId: (...args) => isInternalId(...args),
          assertId: (...args) => assertId(...args),
          asId: (...args) => asId(...args),
          isIpv4: (...args) => isIpv4(...args),
          chrIpNumber: (...args) => runtime.chrIpNumber(...args),
          chrFormatIp: (...args) => runtime.chrFormatIp(...args),
          isClientRouteTarget: (...args) => runtime.isClientRouteTarget(...args),
          isTrue: (...args) => isTrue(...args),
          parseRouteGateway: (...args) => runtime.parseRouteGateway(...args),
          sameIp: (...args) => sameIp(...args),
          isClientAddressList: (...args) => runtime.isClientAddressList(...args),
          peerFromGameList: (...args) => runtime.peerFromGameList(...args),
          flushClientConnections: (...args) => runtime.flushClientConnections(...args),
          makeLeaseStatic: (...args) => runtime.makeLeaseStatic(...args),
          ipOnly: (...args) => ipOnly(...args),
          safeComment: (...args) => safeComment(...args),
          localDashboard: (...args) => runtime.localDashboard(...args),
          serverExitsForRemoval: (...args) => runtime.serverExitsForRemoval(...args),
          removeServerExits: (...args) => runtime.removeServerExits(...args),
          clientsForPeer: (...args) => runtime.clientsForPeer(...args),
          formatBytes: (...args) => formatBytes(...args),
          formatAge: (...args) => formatAge(...args),
          summarizePing: (...args) => runtime.summarizePing(...args),
          pingMilliseconds: (...args) => runtime.pingMilliseconds(...args),
          showTab: (...args) => runtime.showTab(...args),
          openAddClientModal: (...args) => runtime.openAddClientModal(...args),
          setBusy: (...args) => runtime.setBusy(...args),
          parseExitConfig: (...args) => runtime.parseExitConfig(...args),
          isNewWireguardInterface: (...args) => runtime.isNewWireguardInterface(...args),
          applyExitConfig: (...args) => runtime.applyExitConfig(...args),
          applyProvisionedPeerModem: (...args) => runtime.applyProvisionedPeerModem(...args),
          ensurePeerDataPath: (...args) => runtime.ensurePeerDataPath(...args),
          parseWireGuardAddress: (...args) => runtime.parseWireGuardAddress(...args),
          validateInterfaceName: (...args) => runtime.validateInterfaceName(...args),
          showWireguardGroup: (...args) => runtime.showWireguardGroup(...args),
          loadInterfacePanel: (...args) => runtime.loadInterfacePanel(...args),
          parseModemKey: value => runtime.parseModemKey(value),
          selectSmartModem: session => runtime.chooseSmartIfaceModem(session.base, new Set(), session),
          testPublicIp: name => runtime.testUplinkPublicIp(name),
          readTraffic: name => runtime.readPeerTraffic(name),
          publicIp: name => runtime.interfacePublicIps.get(name),
          saveMullvadUpstream: (...args) => runtime.saveMullvadUpstream(...args),
          showRelayToast: (...args) => runtime.showRelayToast(...args)
      }
  });
window.exitflowSstp = runtime.sstpService.bridge;
}
