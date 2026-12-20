import { isTrue, isIpv4, isPrivateLan, endpointParts, cleanHost, ipOnly, markOf, asList } from '../../../shared/router/utilities.js';
import { SSTP_ID } from '../../sstp/constants.js';
import { readExitPolicy as readMvExitPolicy } from '../../relays/state.js';
import { LAN_DHCP_NAME, LAN_DHCP_COMMENT } from '../../network/constants.js';
import { createMonitoringService } from './service.js';
import { createClientNotifications } from './notifications.js';
import { feedback } from '../../../shared/feedback/store.js';
import { playConnectionSound } from '../../../shared/feedback/connection-sound';

export function initializeMonitoringservice(runtime) {
runtime.monitoringService = createMonitoringService({
      notifyClientChanges: createClientNotifications((row, connected) => {
          feedback.toast(connected ? 'کلاینت متصل شد' : 'کلاینت قطع شد', `${row.host || row.ip} · ${row.ip}`);
          playConnectionSound(connected);
      }),
      state: {
          get upstreamInterfaces() { return runtime.upstreamInterfaces; }, set upstreamInterfaces(value) { runtime.upstreamInterfaces = value; },
          get mullvadUpstream() { return runtime.mullvadUpstream; }, get relayBusy() { return runtime.relayBusy; },
          get mvExitUplinks() { return runtime.relayServices.state.uplinks; }, set mvExitUplinks(value) { runtime.relayServices.state.uplinks = value; },
          get mvExitPolicy() { return runtime.relayServices.state.policy; }, set mvExitPolicy(value) { runtime.relayServices.state.policy = value; },
          get iranBypassRules() { return runtime.iranBypassRules; }, set iranBypassRules(value) { runtime.iranBypassRules = value; },
          get gameSplitRoutes() { return runtime.gameSplitRoutes; }, set gameSplitRoutes(value) { runtime.gameSplitRoutes = value; },
          get gameTestHostReady() { return runtime.gameTestHostReady; }, set gameTestHostReady(value) { runtime.gameTestHostReady = value; },
          get addressLists() { return runtime.addressLists; }, set addressLists(value) { runtime.addressLists = value; },
          get dnsClientExits() { return runtime.dnsClientExits; }, set dnsClientExits(value) { runtime.dnsClientExits = value; },
          get wgInterfaces() { return runtime.wgInterfaces; }, set wgInterfaces(value) { runtime.wgInterfaces = value; },
          get wgCatalog() { return runtime.wgCatalog; }, set wgCatalog(value) { runtime.wgCatalog = value; },
          get ifaceModems() { return runtime.ifaceModems; }, set ifaceModems(value) { runtime.ifaceModems = value; },
          get dhcpLeases() { return runtime.dhcpLeases; }, set dhcpLeases(value) { runtime.dhcpLeases = value; },
          get latestClientSpeeds() { return runtime.latestClientSpeeds; }, set latestClientSpeeds(value) { runtime.latestClientSpeeds = value; },
          get latestClientRows() { return runtime.latestClientRows; }, set latestClientRows(value) { runtime.latestClientRows = value; }
      },
      ipOnly, isIpv4, isPrivateLan, isTrue, gapMax: runtime.SPEED_GAP_MAX, asList, cleanHost,
      isManagedWireguardInterface: runtime.isManagedWireguardInterface, isExitIfaceName: runtime.isExitIfaceName, readMvExitPolicy, peerFromGameList: runtime.peerFromGameList, isClientAddressList: runtime.isClientAddressList,
      isSstp: value => SSTP_ID.test(value), sstpMembership: runtime.sstpMembership, handshakeInfo: runtime.handshakeInfo, comparePeersByPing: runtime.comparePeersByPing,
      markOf, isClientRouteTarget: runtime.isClientRouteTarget, describePeer: runtime.describePeer, clientsForPeer: runtime.clientsForPeer, gameSplitClients: runtime.gameSplitClients, isListedWireGuardPeer: runtime.isListedWireGuardPeer,
      readOtherAddressLists: request => runtime.iranPath.readOtherAddressLists(request),
      reconcileIran: (rules, session) => runtime.iranPath.reconcile(rules, session),
      ensureGamePath: (peer, session) => runtime.ensureGamePath(peer, session),
      flushClientConnections: (ips, session) => runtime.flushClientConnections(ips, {}, session),
      flushFreshDnsClients: runtime.flushFreshDnsClients,
      updatePortRates: rates => { runtime.modemPortRates = rates; runtime.paintModemSpeeds(); },
      noteConsoleDnsUse: runtime.noteConsoleDnsUse, publishNavigation: runtime.publishNavigation, syncInstalledRelays: runtime.syncInstalledRelays,
      activeTab: () => runtime.navigationSnapshot.tab, renderRelayManagement: runtime.renderRelayManagement, updateRelayCardStats: runtime.updateRelayCardStats, updateSummaryStatus: runtime.updateSummaryStatus,
      endpointParts, chrCidr: runtime.chrCidr, egressModemFor: runtime.egressModemFor, modemForClient: runtime.modemForClient, modemDisplayName: runtime.modemDisplayName,
      readIfaceModems: session => runtime.readIfaceModems(session), readModemNames: session => runtime.readModemNames(session),
      sampleModemConnections: runtime.sampleModemConnections, lanConfig: () => ({ lanComment: LAN_DHCP_COMMENT, lanName: LAN_DHCP_NAME }),
      dashboardPorts: runtime.dashboardPorts, summarizePing: runtime.summarizePing, renderClientCards: runtime.renderClientCards, loadPanel: runtime.loadPanel,
      resetModemSamples: () => {
          runtime.modemPortRates.clear(); runtime.modemConnectionRates.clear(); runtime.modemConnectionSample = null; runtime.paintModemSpeeds();
      },
      pollState: () => ({ monitoring: runtime.monitoring, live: runtime.isLive, busy: runtime.busy || runtime.interfaceBusy || runtime.relayBusy || runtime.chrDhcpBusy, hidden: document.hidden }),
      monitorSmartIfaceModems: (now, session) => runtime.monitorSmartIfaceModems(now, session),
      getFailStreak: () => runtime.failStreak, setFailStreak: value => { runtime.failStreak = value; }, setPollStatus: runtime.setPollStatus
  }, runtime.deviceRequests);
window.exitflowMonitoring = {
      getEnabled: () => runtime.livePollingEnabled && runtime.monitoring && runtime.isLive,
      poll: runtime.poll,
      resetSpeeds: runtime.resetSpeedWindow,
      interval: runtime.POLL_MS
  };
}
