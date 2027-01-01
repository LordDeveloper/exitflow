import { assertId, asList } from '../../shared/router/utilities.js';
import { createInterfaceRequests } from './requests.js';
import { createInterfaceModemPolicy } from './modemPolicy.js';
import { isTrue } from '../../shared/router/utilities.js';
import { createInterfaceEditor } from './editor.js';
import { isIpv4, ipOnly } from '../../shared/router/utilities.js';
import { createInterfaceController } from './controller.js';
import { createInterfaceConfigExporter } from './config-export.js';

export function initializeInterfacepings(runtime) {
runtime.interfacePings = new Map();
runtime.interfacePublicIps = new Map();
}

export function initializeInterfacerows(runtime) {
runtime.interfaceRows = [];
runtime.CONSOLE_DNS_BRIDGE = 'ef-dns';
runtime.CONSOLE_DNS_NET = '172.31.253.';
runtime.CONSOLE_DNS_VIP_LIST = 'ef-dns-vips';
runtime.CONSOLE_DNS_VPN_LIST = 'ef-vpn-clients';
runtime.CONSOLE_DNS_SLOTS = [
      { secondary: false, upstream: '1.1.1.1' },
      { secondary: true, upstream: '1.0.0.1' }
  ];
runtime.CONSOLE_DNS_ANCHOR = '192.0.2.255';
runtime.CONSOLE_DNS_USE_MS = 20000;
runtime.interfaceDnsByName = new Map();
runtime.consoleDnsUse = new Map();
runtime.consoleDnsSignature = '';
runtime.consoleDnsTicket = 0;
runtime.uplinkIpTests = new Set();
runtime.interfacePingTarget = '1.1.1.1';
runtime.interfacePingAllBusy = false;
runtime.interfaceStatus = '';
runtime.uplinkStatus = {
      get textContent() { return runtime.interfaceStatus; },
      set textContent(value) { runtime.interfaceStatus = value || ''; runtime.publishInterfaces(); }
  };
runtime.wireguardPath = '/interface/wireguard';
runtime.wireguardPeersPath = runtime.wireguardPath + '/peers';
runtime.interfaceBusy = false;
runtime.uplinkRoutePath = '/ip/route';
runtime.uplinkRoutesQuery = '?.proplist=.id,dst-address,gateway,routing-table,dynamic,disabled,comment,pref-src';
runtime.MV_EXIT_LIST = 'ef-mv-exits';
runtime.MV_EXIT_PREFIX = 'Exitflow mullvad exit ';
runtime.MV_EXIT_RULE = 'Exitflow mullvad exit: ';
runtime.MV_EXIT_VIA = 'Exitflow mullvad exit via ';
runtime.MV_EXIT_TABLE = 'Exitflow mullvad exit table: ';
runtime.IFACE_MODEM_LIST = 'ef-iface-modems';
runtime.IFACE_MODEM_PREFIX = 'Exitflow iface modem ';
runtime.DEFAULT_MODEM_PREFIX = 'Exitflow default modem ';
runtime.IFACE_MODEM_RULE = 'Exitflow iface modem: ';
runtime.SMART_MODEM_OPTION = 'smart';
runtime.SMART_MODEM_PREFIX = 'smart:';
runtime.SMART_MODEM_DEFAULT = 'default';
runtime.smartModemChecks = new Map();
runtime.smartModemMonitorBusy = false;
runtime.interfaceRequestService = createInterfaceRequests({
      live: { get monitoring() { return runtime.monitoring; } }, capture: () => runtime.interfaceToolSession(null),
      request: (...args) => runtime.apiFetch(...args), asList, assertId
  });
runtime.interfaceModemPolicyService = createInterfaceModemPolicy({
      requests: runtime.interfaceRequests, parseModemKey: runtime.parseModemKey, selectedModemKey: runtime.selectedModemKey, ifacePolicyAddress: runtime.ifacePolicyAddress, assertId
  });
runtime.interfaceEditorService = createInterfaceEditor({
      state: {
          get interfacePublicIps() { return runtime.interfacePublicIps; }, get peerTrafficTests() { return runtime.peerTrafficTests; },
          set consoleDnsSignature(value) { runtime.consoleDnsSignature = value; },
          set status(value) { runtime.uplinkStatus.textContent = value; }
      },
      hooks: { interfaceRequests: runtime.interfaceRequests, readUplinks: runtime.readUplinks, readInterfaceAddresses: runtime.readInterfaceAddresses, assertInterfaceSession: runtime.assertInterfaceSession, isTrue,
          publicInterfacePeer: runtime.publicInterfacePeer, parseWireGuardAddress: runtime.parseWireGuardAddress, validateInterfaceName: runtime.validateInterfaceName, parseExitConfig: runtime.parseExitConfig, applyExitConfig: runtime.applyExitConfig,
          newWireguardInterfaceTag: runtime.newWireguardInterfaceTag, upstreamInterfaceTag: runtime.upstreamInterfaceTag, moveInterfacePing: runtime.moveInterfacePing, saveInterfacePublicIps: runtime.saveInterfacePublicIps,
          loadInterfacePanel: runtime.loadInterfacePanel, loadWireguardSection: runtime.loadWireguardSection, showRelayToast: runtime.showRelayToast }
  });
runtime.interfaceController = createInterfaceController({
      state: {
          get monitoring() { return runtime.monitoring; }, get clientConnectionGeneration() { return runtime.clientConnectionGeneration; },
          get interfaceRows() { return runtime.interfaceRows; }, get chrDhcpBusy() { return runtime.chrDhcpBusy; },
          get interfacePingAllBusy() { return runtime.interfacePingAllBusy; },
          get interfaceBusy() { return runtime.interfaceBusy; }, set interfaceBusy(value) { runtime.interfaceBusy = value; },
          get relayBusy() { return runtime.relayBusy; }, set relayBusy(value) { runtime.relayBusy = value; }
      },
      hooks: { assertInterfaceSession: runtime.assertInterfaceSession, interfaceToolSession: runtime.interfaceToolSession, publishInterfaces: runtime.publishInterfaces, interfacesSnapshot: runtime.interfacesSnapshot,
           exportInterfaceConfig: createInterfaceConfigExporter({ interfaceRequests: runtime.interfaceRequests, readInterfaceAddresses: runtime.readInterfaceAddresses,
               assertInterfaceSession: runtime.assertInterfaceSession, parseWireGuardAddress: runtime.parseWireGuardAddress, wireguardDnsSlots: runtime.wireguardDnsSlots }),
          readInterfaceDraft: runtime.readInterfaceDraft, saveInterfaceDraft: runtime.saveInterfaceDraft, readInterfacePeers: runtime.readInterfacePeers, saveInterfacePeer: runtime.saveInterfacePeer, removeWireguardPeer: runtime.removeWireguardPeer,
          importInterfaceFiles: runtime.importInterfaceFiles, readToolInterface: runtime.readToolInterface, isIpv4, ipOnly, parseWireGuardAddress: runtime.parseWireGuardAddress, isTrue,
          pingToolInterface: runtime.pingToolInterface, summarizePing: runtime.summarizePing, pingMilliseconds: runtime.pingMilliseconds, apiFetch: runtime.apiFetch, assertId, loadInterfacePanel: runtime.loadInterfacePanel,
          isManagedWireguardInterface: runtime.isManagedWireguardInterface, wireguardDnsSlots: runtime.wireguardDnsSlots,
          checkSmartDnsContainer: runtime.checkSmartDnsContainer, consoleDnsConfiguration: runtime.consoleDnsConfiguration,
          readConsoleDnsSettings: runtime.readConsoleDnsSettings, validateConsoleDnsAddresses: runtime.validateConsoleDnsAddresses,
          consoleDnsSettingsComment: runtime.consoleDnsSettingsComment, applySingleInterfaceDns: runtime.applySingleInterfaceDns,
          showRelayToast: runtime.showRelayToast, applyInterfaceDns: runtime.applyInterfaceDns, pingAllInterfaces: runtime.pingAllInterfaces, changeInterfaceModem: runtime.changeInterfaceModem, testUplinkInternetPing: runtime.testUplinkInternetPing,
          testPeerTraffic: runtime.testPeerTraffic, testUplinkPublicIp: runtime.testUplinkPublicIp, saveMullvadUpstream: runtime.saveMullvadUpstream, setPeerDisabledState: runtime.setPeerDisabledState,
           restartWireguardInterfaces: runtime.restartWireguardInterfaces, syncNodeWireguard: runtime.syncNodeWireguard,
           bounceWireGuardInterface: runtime.bounceWireGuardInterface, removeUplink: runtime.removeUplink, finishNodePeerRemoval: runtime.finishNodePeerRemoval, refreshAll: (...args) => runtime.refreshAll(...args), loadWireguardSection: runtime.loadWireguardSection, setPollStatus: runtime.setPollStatus,
           openTunnelCreate: (...args) => runtime.sstpService.openTunnelCreate(...args),
           requestAgentPeer: (...args) => runtime.serverRegistry.bridge.request(...args),
           attachAgentPeer: (...args) => runtime.sstpService.attachAgentPeer(...args) }
  });
window.exitflowInterfaces = runtime.interfaceController.bridge;
}
