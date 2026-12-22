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
import { createIranPath } from './iranPath.js';
import { clientPeerUplinkModem } from './presentation.js';

export function initializePollMs(runtime) {
runtime.POLL_MS = 2000;
runtime.SPEED_GAP_MAX = 15;
runtime.HANDSHAKE_FRESH_SEC = 180;
runtime.wgInterfaces = [];
runtime.addressLists = [];
runtime.dnsClientExits = new Map();
runtime.dnsFlowFlushed = new Set();
runtime.gameSplitRoutes = new Map();
runtime.iranBypassRules = new Map();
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
      sstpChangeAssignment: runtime.sstpChangeAssignment, syncConsoleDnsClients: runtime.syncConsoleDnsClients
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
      ensureOwnedRouterRow: runtime.clientModemPath.ensureOwnedRouterRow,
      resolvedMullvadExit: runtime.resolvedMullvadExit, upstream: () => runtime.mullvadUpstream
  }, runtime.deviceRequests, runtime.deviceAssignment, runtime.deviceRouterHealth);
runtime.deviceGamePath = createDeviceGamePath({
      isTrue, assertId, asId, markOf, gameListName: runtime.gameListName,
      config: () => ({ lanList: runtime.GAME_LAN_LIST, lanPrefixes: runtime.GAME_LAN_PREFIXES,
          serverList: runtime.GAME_SERVER_LIST, serverPrefixes: runtime.GAME_SERVER_PREFIXES,
          udpPorts: runtime.GAME_UDP_PORTS, tcpPorts: runtime.GAME_TCP_PORTS, dnsZones: runtime.XBOX_DNS_ZONES })
  }, runtime.deviceRequests, runtime.deviceAssignment, runtime.devicePeerPath);
runtime.deviceDnsMembership = createDeviceDnsMembership({
      isTrue, isClientAddressList: runtime.isClientAddressList, clientModemKey: runtime.clientModemKey, ipOnly, isIpv4, assertId,
      config: () => ({ list: runtime.CONSOLE_DNS_VPN_LIST, anchor: runtime.CONSOLE_DNS_ANCHOR })
  }, runtime.deviceRequests);
runtime.iranPath = createIranPath({
      resolveModem: target => {
          const modem = clientPeerUplinkModem(runtime, target);
          return modem && isIpv4(modem.chrAddress) ? modem : null;
      },
      assignedTarget: ip => runtime.gameSplitRoutes.get(ip) || runtime.listsForIp(ip)[0],
      ensureModemEgress: (...args) => runtime.ensureModemEgress(...args),
      ensureOwnedRouterRow: runtime.clientModemPath.ensureOwnedRouterRow,
      modemTableName: runtime.modemTableName, modemName: runtime.modemDisplayName,
      flush: (ips, session) => runtime.deviceAssignment.flushClientConnections(ips, { preserveGateways: true }, session),
      gatewayTag: MODEM_GATEWAY_TAG,
      report: message => runtime.showRelayToast('ترافیک ایران', message, true)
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
      openPing: runtime.openClientPingModal, openAdd: runtime.openAddClientModal, setIranBypass: async (ip, enabled, row, session) => {
          if (enabled && row.dynamic && row.leaseId) await runtime.deviceAssignment.makeLeaseStatic(row.leaseId, true, session);
          return runtime.iranPath.set(ip, enabled, row.assigned, session);
      }
  }, runtime.deviceAssignment, runtime.deviceRequests);
window.exitflowClients = {
      getSnapshot: () => runtime.clientPanelSnapshot,
      onVisibleCount: (count) => { runtime.visibleClientCount = count; },
      setSelection: (ip, value) => window.dispatchEvent(new CustomEvent('exitflow:client-selection', { detail: { ip, value } })),
      addClient: (ip, session) => runtime.applyAddClient(ip, session),
      startTraffic(ip) {
          if (!runtime.monitoring || !isIpv4(ip) || !runtime.clientView.get(ip)?.gameSplitEnabled) return null;
          const router = runtime.deviceRequests.bind(runtime.deviceRequests.capture());
          let classifiedAt = -Infinity;
          let gamePrefixes = [];
          let fcAddresses = new Set();
          async function classifyDestinations() {
              const [games, dns] = await Promise.all([
                  router.apiList('/ip/firewall/address-list?list=' + encodeURIComponent(runtime.GAME_SERVER_LIST)).catch(() => []),
                  router.apiList('/ip/dns/cache/all?.proplist=name,type,data').catch(() => []),
              ]);
              router.assertCurrent();
              gamePrefixes = games.filter(row => row.list === runtime.GAME_SERVER_LIST && !isTrue(row.disabled))
                  .map(row => row.address);
              fcAddresses = new Set(dns.filter(row => row.type === 'A' && isIpv4(row.data)
                  && /(?:^|[.-])(?:fut|fifa[0-9]*|fc[0-9]+|easportsfc)(?:[.-]|$)/i.test(row.name || '')
                  && /(?:^|[.])(?:ea\.com|easports\.com|easfc\.com)\.?$/i.test(row.name || '')).map(row => row.data));
              classifiedAt = Date.now();
          }
          return async () => {
              const [rows] = await Promise.all([
                  router.apiList('/ip/firewall/connection?.proplist=.id,src-address,src-port,dst-address,dst-port,protocol,tcp-state,seen-reply,orig-bytes,repl-bytes,connection-mark'),
                  Date.now() - classifiedAt >= 15000 ? classifyDestinations() : undefined,
              ]);
              return rows.filter(row => ipOnly(row['src-address']) === ip || ipOnly(row['dst-address']) === ip).map(row => {
                  const remote = ipOnly(ipOnly(row['src-address']) === ip ? row['dst-address'] : row['src-address']);
                  const kind = fcAddresses.has(remote) ? 'fc'
                      : gamePrefixes.some(prefix => runtime.prefixContainsIp(prefix, remote)) ? 'game' : '';
                  return { ...row, gameKind: kind };
              });
          };
      },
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
runtime.GAME_UDP_PORTS = '88,500,3074,3544,4500';
runtime.GAME_TCP_PORTS = '3074';
runtime.GAME_SERVER_PREFIXES = [];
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
