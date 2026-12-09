import { assertId, asList } from '../../shared/router/utilities.js';
import { createDeviceRequests } from './requests.js';
import { isTrue, isIpv4, ipOnly, sameIp, normPrefix, safeComment, mapPool } from '../../shared/router/utilities.js';
import { SSTP_ID } from '../sstp/constants.js';
import { MODEM_GATEWAY_TAG } from '../network/constants.js';
import { createDeviceAssignment } from './assignment.js';
import { createClientModemPath } from './modemPath.js';
import { isPrefix, markOf, asId, isInternalId } from '../../shared/router/utilities.js';
import { createDeviceRouterHealth } from './routerHealth.js';
import { createDevicePeerPath } from './peerPath.js';
import { createDeviceGamePath } from './gamePath.js';
import { createDeviceDnsMembership } from './dnsMembership.js';
import { createDeviceActions } from './actions.js';

export function initializePollMs(runtime) {
runtime.POLL_MS = 2000;
runtime.SPEED_GAP_MAX = 15;
runtime.HANDSHAKE_FRESH_SEC = 180;
runtime.wgInterfaces = [];
runtime.addressLists = [];
runtime.dnsClientExits = new Map();
runtime.dnsFlowFlushed = new Set();
runtime.gameSplitRoutes = new Map();
runtime.gameTestHostReady = false;
runtime.dhcpLeases = [];
runtime.visibleClientCount = 0;
runtime.peerTests = new Map();
runtime.peerTrafficTests = new Map();
}

export function initializeRelaypingpaintpending(runtime) {
runtime.relayPingPaintPending = false;
runtime.LIVE_TEST_DISPLAY_MS = 60_000;
runtime.modemPortRates = new Map();
runtime.modemConnectionRates = new Map();
runtime.modemConnectionSample = null;
runtime.livePollingEnabled = false;
runtime.isLive = true;
runtime.busy = false;
runtime.monitoring = false;
runtime.wgCatalog = [];
runtime.latestClientRows = [];
runtime.latestClientSpeeds = new Map();
runtime.failStreak = 0;
runtime.clientView = new Map();
runtime.clientNames = new Map();
runtime.clientPanelSnapshot = { monitoring: false, busy: false, rows: [], peers: [] };
runtime.clientConnectionGeneration = 0;
runtime.addClientSessionNumber = 0;
runtime.addClientSession = null;
runtime.navigationSnapshot = { tab: 'clients', monitoring: false, live: true, clients: 0, wireguard: 0, updatedAt: null };
window.exitflowNavigation = {
      getSnapshot: () => runtime.navigationSnapshot,
      selectTab: runtime.showTab,
      toggleLive: runtime.toggleLive
  };
runtime.deviceRequests = createDeviceRequests({
      capture: () => ({ base: runtime.getBaseUrl(), headers: { ...runtime.getAuthHeaders(false) }, generation: runtime.clientConnectionGeneration }),
      current: session => runtime.monitoring && session.generation === runtime.clientConnectionGeneration
          && session.base === runtime.getBaseUrl() && session.headers.Authorization === runtime.getAuthHeaders(false).Authorization,
      apiFetch: runtime.apiFetch, asList, assertId
  });
runtime.deviceAssignment = createDeviceAssignment({
      assertId, isTrue, sameIp, ipOnly, isIpv4, normPrefix, mapPool, safeComment,
      peerFromGameList: runtime.peerFromGameList, gameListName: runtime.gameListName, clientModemKey: runtime.clientModemKey, modemByKey: runtime.modemByKey, isClientRouteTarget: runtime.isClientRouteTarget, isClientAddressList: runtime.isClientAddressList,
      isSstp: value => SSTP_ID.test(value), modems: () => runtime.ifaceModems,
      gatewayTag: () => MODEM_GATEWAY_TAG, matchesGatewayFlow: runtime.matchesGatewayFlow,
      ensureClientModemPath: runtime.ensureClientModemPath, ensurePeerDataPath: runtime.ensurePeerDataPath, ensureGamePath: runtime.ensureGamePath,
      readSstp: runtime.readSstp, sstpTransaction: runtime.sstpTransaction, sstpEnsurePath: runtime.sstpEnsurePath, sstpChangeAssignment: runtime.sstpChangeAssignment, syncConsoleDnsClients: runtime.syncConsoleDnsClients
  }, runtime.deviceRequests);
runtime.clientModemPath = createClientModemPath({
      isTrue, assertId, normPrefix, modemKey: runtime.modemKey, parseRouteGateway: runtime.parseRouteGateway,
      config: () => ({ lanList: runtime.GAME_LAN_LIST, lanPrefixes: runtime.GAME_LAN_PREFIXES, gatewayTag: MODEM_GATEWAY_TAG })
  }, runtime.deviceRequests, runtime.deviceAssignment);
runtime.deviceRouterHealth = createDeviceRouterHealth({
      asList, asId, assertId, normPrefix, isTrue, isInternalId, isMainTable: runtime.isMainTable, isPrefix, markOf
  }, runtime.deviceRequests);
runtime.devicePeerPath = createDevicePeerPath({
      isTrue, isExitIfaceName: runtime.isExitIfaceName, handshakeInfo: runtime.handshakeInfo, ipOnly, endpointOf: runtime.endpointOf, isIpv4, normPrefix, markOf, sameIp, assertId,
      resolvedMullvadExit: runtime.resolvedMullvadExit, upstream: () => runtime.mullvadUpstream
  }, runtime.deviceRequests, runtime.deviceAssignment, runtime.deviceRouterHealth);
runtime.deviceGamePath = createDeviceGamePath({
      isTrue, assertId, asId, markOf, gameListName: runtime.gameListName,
      config: () => ({ lanList: runtime.GAME_LAN_LIST, lanPrefixes: runtime.GAME_LAN_PREFIXES,
          serverList: runtime.GAME_SERVER_LIST, serverPrefixes: runtime.GAME_SERVER_PREFIXES,
          udpPorts: runtime.GAME_UDP_PORTS, tcpPorts: runtime.GAME_TCP_PORTS, dnsZones: runtime.XBOX_DNS_ZONES })
  }, runtime.deviceRequests, runtime.deviceAssignment, runtime.devicePeerPath);
runtime.deviceDnsMembership = createDeviceDnsMembership({
      isTrue, isClientAddressList: runtime.isClientAddressList, ipOnly, isIpv4, assertId,
      config: () => ({ list: runtime.CONSOLE_DNS_VPN_LIST, anchor: runtime.CONSOLE_DNS_ANCHOR })
  }, runtime.deviceRequests);
runtime.deviceActions = createDeviceActions({
      row: ip => runtime.clientView.get(ip), candidate: ip => runtime.latestClientRows.find(row => row.ip === ip),
      busy: () => runtime.busy, monitoring: () => runtime.monitoring, setBusy: runtime.setBusy,
      gamePeer: ip => runtime.gameSplitRoutes.get(ip), lists: runtime.listsForIp,
      isSstp: value => SSTP_ID.test(value), clientModemKey: runtime.clientModemKey,
      feedback: runtime.setClientFeedback, select: runtime.syncSelectValue, setStatus: runtime.setStatus, setHeal: runtime.setHeal,
      resetSpeedWindow: runtime.resetSpeedWindow, refreshAll: () => runtime.refreshAll(), routeLabel: runtime.clientRouteLabel,
      addSession: () => runtime.addClientSession, addCurrent: runtime.addClientConnectionCurrent,
      routeKey: runtime.clientRouteKey, displayName: runtime.clientDisplayName, identity: runtime.clientIdentity,
      name: identity => runtime.clientNames.get(identity), saveName: fields => runtime.localDashboard('client-names', fields),
      updateName: saved => { if (saved.name) runtime.clientNames.set(saved.identity, saved.name); else runtime.clientNames.delete(saved.identity); },
      render: runtime.renderClientCards, confirm: message => window.confirm(message), prompt: (message, value) => window.prompt(message, value),
      openPing: runtime.openClientPingModal, openAdd: runtime.openAddClientModal
  }, runtime.deviceAssignment, runtime.deviceRequests);
window.exitflowClients = {
      getSnapshot: () => runtime.clientPanelSnapshot,
      onVisibleCount: (count) => { runtime.visibleClientCount = count; },
      setSelection: (ip, value) => window.dispatchEvent(new CustomEvent('exitflow:client-selection', { detail: { ip, value } })),
      addClient: (ip, session) => runtime.applyAddClient(ip, session),
      action: runtime.deviceActions.action
  };
runtime.upstreamInterfaceTag = 'Exitflow WireGuard uplink';
runtime.newWireguardInterfaceTag = 'Exitflow WireGuard interface';
runtime.upstreamRouteTag = 'Exitflow Mullvad upstream';
runtime.mullvadUpstream = '';
runtime.upstreamInterfaces = new Set();
runtime.ifaceModems = [];
runtime.ifaceModemPolicy = { fallback: '', byIface: new Map() };
}

export function initializeClientModemPrefix(runtime) {
runtime.CLIENT_MODEM_PREFIX = 'ef-client-modem:';
runtime.GAME_SERVER_LIST = 'game-servers';
runtime.GAME_LAN_LIST = 'game-lan';
runtime.GAME_LABEL = /xbox|playstation|\bps[45]\b|nintendo|steam\s*deck|بازی|گیم|\bgame\b|\bgaming\b|\bswitch\b/i;
runtime.GAME_UDP_PORTS = '!53,123';
runtime.GAME_TCP_PORTS = '!53';
runtime.GAME_SERVER_PREFIXES = [
      '134.170.28.0/23',
      '191.232.80.128/25',
      '191.232.82.128/25',
      '191.234.78.0/23',
      '131.253.28.0/23',
      '134.170.176.0/22',
      '157.56.70.0/23',
      '65.55.42.0/23',
      '131.253.22.0/23',
      '191.234.240.0/21',
      '8.14.212.0/24',
      '8.45.177.0/24',
      '173.226.198.0/24',
      '192.159.184.0/22',
      '192.159.188.0/22',
      '192.195.204.0/24',
      '205.166.76.0/24',
      '207.108.201.0/24',
      '20.0.0.0/8',
      '40.64.0.0/10',
      '4.208.0.0/12',
      '13.248.0.0/14',
      '48.211.0.0/16',
      '52.5.0.0/16',
      '52.143.0.0/16',
      '52.224.0.0/11',
      '150.171.0.0/16',
      '2.16.0.0/13',
      '23.11.0.0/16',
      '95.100.0.0/15',
      '184.24.0.0/13',
      '199.46.0.0/16',
      '199.232.0.0/16',
      '204.79.197.0/24',
      '172.215.188.0/22',
      '3.40.137.108/32',
      'ifconfig.me',
      'xboxlive.com',
      'user.auth.xboxlive.com',
      'xsts.auth.xboxlive.com',
      'title.auth.xboxlive.com',
      'title.mgt.xboxlive.com',
      'presence-heartbeat.xboxlive.com',
      'notify.xboxlive.com',
      'activity.xboxlive.com',
      'peoplehub.xboxlive.com',
      'chat.xboxlive.com',
      'sessiondirectory.xboxlive.com',
      'rta.xboxlive.com',
      'licensing.xboxlive.com',
      'gls.xboxlive.com',
      'xccs.xboxlive.com',
      'sisu.xboxlive.com',
      'device.auth.xboxlive.com',
      'login.live.com',
      'account.live.com',
      'login.microsoftonline.com'
  ];
runtime.XBOX_DNS_ZONES = [
      'xboxlive.com',
      'xbox.com',
      'xboxservices.com',
      'live.com',
      'microsoftonline.com',
      'msidentity.com',
      'msauth.net',
      'msftauth.net',
      'msauthimages.net',
      'gfx.ms',
      'mp.microsoft.com'
  ];
runtime.GAME_LAN_PREFIXES = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '255.255.255.255/32'];
}
