import { clientPeerModem } from '../frontend/src/features/devices/presentation.js';
import { clientPing } from '../frontend/src/features/diagnostics/api.ts';
import { initializeServerregistry } from '../frontend/src/features/server-agents/service-startup.js';
import { createRelayState } from '../frontend/src/features/relays/state.js';
import { createLeases } from '../frontend/src/features/network/leases.js';
import { createRouting } from '../frontend/src/features/network/routing.js';
import { createSessionRuntime } from '../frontend/src/features/session/runtime.js';
import { register as modemReconciliation } from '../frontend/src/features/interfaces/modem-reconciliation.js';
import { register as modemEgress } from '../frontend/src/features/interfaces/modem-egress.js';
import { isIpv4, normPrefix } from '../frontend/src/shared/router/utilities.js';
import { createLan } from '../frontend/src/features/network/lan.js';
import { createProbe } from '../frontend/src/features/network/probe.js';
import { createDiscovery } from '../frontend/src/features/network/discovery.js';
import { register as peerProbes } from '../frontend/src/features/diagnostics/peer-probes.js';
import { createServerRegistry } from '../frontend/src/features/server-agents/registry.js';
import { previousDashboardNodes } from '../frontend/src/features/server-agents/node-membership.js';
import { createRelaySnapshot } from '../frontend/src/features/relays/snapshot.js';
import { register as routingModel } from '../frontend/src/features/devices/routing-model.js';
import { register as modemSelection } from '../frontend/src/features/interfaces/modem-selection.js';
import { register as modemActions } from '../frontend/src/features/interfaces/modem-actions.js';
import { createTrafficSamples } from '../frontend/src/features/devices/monitoring/traffic.js';
import { clientLinkType, createClientCollector } from '../frontend/src/features/devices/monitoring/clients.js';
import { createClientNotifications } from '../frontend/src/features/devices/monitoring/notifications.js';
import { modemAttachments, stabilizeModemStatus } from '../frontend/src/features/network/modem-status.js';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createInterfaceRequests } from '../frontend/src/features/interfaces/requests.js';
import { register as restart } from '../frontend/src/features/interfaces/restart.js';
import { register as peers } from '../frontend/src/features/interfaces/peers.js';
import { register as apply } from '../frontend/src/features/interfaces/config-apply.js';
import { register as parser } from '../frontend/src/features/interfaces/config-parser.js';
import { register as dnsModel } from '../frontend/src/features/interfaces/dns-model.js';
import { register as dnsRules } from '../frontend/src/features/interfaces/dns-rules.js';
import { register as dnsMembership } from '../frontend/src/features/interfaces/dns-membership.js';
import { register as dnsProvisioning } from '../frontend/src/features/interfaces/dns-provisioning.js';
import { register as dnsCleanup } from '../frontend/src/features/interfaces/dns-cleanup.js';
import { register as dnsGame } from '../frontend/src/features/interfaces/dns-game-routing.js';
import { register as catalog } from '../frontend/src/features/interfaces/catalog-runtime.js';
import { register as publicIp } from '../frontend/src/features/interfaces/public-ip.js';
import { createRouterPreparation } from '../frontend/src/features/interfaces/router-prerequisites.js';
import { register as upstream } from '../frontend/src/features/interfaces/upstream.js';
import { register as removal } from '../frontend/src/features/interfaces/removal.js';
import { register as upstreamModel } from '../frontend/src/features/interfaces/upstream-model.js';
import { register as clientModel } from '../frontend/src/features/devices/client-model.js';
import { createDevicePeerPath } from '../frontend/src/features/devices/peerPath.js';
import { createInterfaceController } from '../frontend/src/features/interfaces/controller.js';
import { createInterfaceConfigExporter } from '../frontend/src/features/interfaces/config-export.js';
import { register as interfacesSnapshot } from '../frontend/src/features/interfaces/snapshot.js';
import { createTunnelConnection } from '../frontend/src/features/server-agents/connection.js';
import { createTunnelProvisioning } from '../frontend/src/features/server-agents/tunnel.js';
import { networkOptimization } from '../frontend/src/features/server-agents/network-optimization.js';
import { createWireguardCollector } from '../frontend/src/features/devices/monitoring/wireguard.js';
import { isNodeOnlyPeer, isServerNodeInterface } from '../frontend/src/features/server-agents/routing.js';
import { isTrue, asList, assertId, ipOnly } from '../frontend/src/shared/router/utilities.js';

const wg = '/interface/wireguard';
const nat = '/ip/firewall/nat';
const key = 'A'.repeat(43) + '=';
const otherKey = 'B'.repeat(43) + '=';
const managedComment = 'ExitFlow peer ef12345678 SNAT 203.0.113.8';

test('client notifications track transitions, disappearance and stable MAC identities per session', () => {
  const events = [];
  const update = createClientNotifications((row, connected) => events.push([row.ip, connected]));
  const device = { ip: '10.0.0.2', mac: 'AA:BB:CC:DD:EE:FF', connected: true };
  update([device], 1, 0);
  const moved = { ...device, ip: '10.0.0.3', mac: 'aa-bb-cc-dd-ee-ff' };
  const offline = { ...moved, connected: false };
  update([moved], 1, 1000);
  update([offline], 1, 2000);
  update([moved], 1, 6999);
  assert.deepEqual(events, [], 'A disconnect shorter than five seconds stays silent');
  update([], 1, 7000);
  update([], 1, 66999);
  assert.deepEqual(events, []);
  update([], 1, 67000);
  assert.deepEqual(events, [[moved.ip, false]], 'A missing client must stay absent for at least one minute');
  update([moved], 1, 68000);
  update([], 1, 69000);
  assert.equal(events.length, 1, 'A brief connection stays silent too');
  update([moved, { ...moved, ip: '10.0.0.4' }], 1, 70000);
  update([moved, { ...moved, ip: '10.0.0.4' }], 1, 75000);
  assert.deepEqual(events.at(-1), ['10.0.0.4', true], 'Multiple addresses for the same MAC produce one event');
  const noMac = { ip: '10.0.0.5', connected: true };
  update([moved, noMac], 1, 76000);
  update([moved, noMac], 1, 81000);
  assert.deepEqual(events.at(-1), [noMac.ip, true], 'Devices without MAC use their IP');
  update([], 1, 82000);
  update([], 2, 150000);
  assert.equal(events.length, 3, 'A new router cancels pending transitions and starts silently');
});

test('client inventory includes idle reachable devices and rejects stale lease and connection records', async () => {
  const runningDevice = '10.0.0.2', idleDevice = '10.0.0.3', expiredDevice = '10.0.0.4', tracked = '10.0.0.5';
  const mac = suffix => '02:00:00:00:00:0' + suffix;
  const lease = (id, status, address) => ({ '.id': id, status, address, 'mac-address': mac(id), dynamic: 'true' });
  let activePing = idleDevice;
  const connection = { '.id': '*1', 'src-address': tracked + ':1234', 'dst-address': '1.1.1.1:443', 'orig-bytes': '100' };
  const tables = {
    '/ip/dhcp-server/lease': [lease(3, 'bound', idleDevice), lease(4, 'bound', expiredDevice)],
    '/ip/arp': [{ address: runningDevice, 'mac-address': mac(2), interface: 'bridge', status: 'reachable' },
      { address: '10.0.0.1', 'mac-address': mac(1), status: 'reachable' }],
    '/ip/firewall/connection': [],
  };
  const state = { ifaceModems: [{ gateway: '10.0.0.1' }], addressLists: [] };
  const session = { generation: 1 };
  const probes = [];
  const events = [];
  const hooks = { state, ipOnly, isTrue, isIpv4: address => /^\d+\.\d+\.\d+\.\d+$/.test(address),
    notifyClientChanges: createClientNotifications((row, connected) => events.push([row.ip, connected])),
    isPrivateLan: address => address.startsWith('10.'), cleanHost: text => text, isExitIfaceName: () => false,
    endpointParts: () => ({}), modemForClient: () => null, readIfaceModems: async () => undefined,
    readModemNames: async () => undefined, sampleModemConnections() {}, lanConfig: () => ({}),
    dashboardPorts: () => new Set(), summarizePing: data => data, renderClientCards() {}, updateSummaryStatus() {},
  };
  const requests = { bind: () => ({
    assertCurrent() {},
    apiList: async path => tables[path.split('?')[0]] || [],
    apiFetch: async (path, method, fields) => {
      probes.push(fields.address);
      assert.equal(path, '/ping'); assert.equal(method, 'POST'); assert.equal(fields.count, '1');
      return { received: Number(fields.address === activePing) };
    },
  }) };
  const collector = createClientCollector(hooks, requests, createTrafficSamples(hooks));
  const online = () => state.latestClientRows.filter(row => row.connected).map(row => row.ip).sort();
  await collector.loadClientsSection(1000, null, session);
  assert.deepEqual(online(), [runningDevice, idleDevice]);
  assert.deepEqual(probes.sort(), [idleDevice, expiredDevice]);
  tables['/ip/firewall/connection'] = [connection];
  await collector.loadClientsSection(2000, null, session);
  assert.deepEqual(online(), [runningDevice, idleDevice], 'A newly observed old conntrack entry cannot mark a device online');
  assert.equal(probes.length, 2, 'Recent idle checks are cached between samples');
  connection['orig-bytes'] = '110';
  await collector.loadClientsSection(3000, null, session);
  assert.deepEqual(online(), [runningDevice, idleDevice, tracked]);
  await collector.loadClientsSection(8000, null, session);
  assert.deepEqual(events, [[tracked, true]]);
  activePing = '';
  await collector.loadClientsSection(22000, null, session);
  assert.deepEqual(online(), [runningDevice]);
  await collector.loadClientsSection(82000, null, session);
  assert.deepEqual(events, [[tracked, true], [idleDevice, false], [tracked, false]]);
  tables['/ip/arp'] = [];
  await collector.loadClientsSection(83000, false, session);
  await collector.loadClientsSection(88000, null, session);
  assert.equal(events.length, 3, 'Rejected route snapshots never start transitions');
  await collector.loadClientsSection(148000, null, session);
  assert.deepEqual(events.at(-1), [runningDevice, false], 'Disappearing clients emit a stable disconnect');
});

test('Peer connection checks send one ICMP packet to the tunnel or endpoint', async () => {
  const packets = [];
  const runtime = {
    monitoring: true, peerTests: new Map(), peerTrafficTests: new Map(),
    relayServices: { state: { installed: new Map() } },
    relayPingAddress: () => '203.0.113.8', normalizePingTarget: target => target,
    peerPingTargetBusy: () => false, paintPeerTest() {}, rememberInterfacePing() {}, rememberPeerPing() {},
    apiFetch: async (_path, _method, body) => { packets.push(body); return []; },
    summarizePing: () => ({ received: 1, sent: 1, avg: '1ms' }),
  };
  peerProbes(runtime);
  await runtime.testPeerPath('ef00000020', null, '1.1.1.1', { quiet: true });
  await runtime.testPeerPath('mv-wg-relay', null, undefined, { quiet: true });
  assert.deepEqual(packets.map(({ address, count }) => [address, count]), [['1.1.1.1', '1'], ['203.0.113.8', '1']]);
});

test('client and Mullvad pickers use the registered Peer name and preserve its interface key', async () => {
  const priorWindow = globalThis.window;
  globalThis.window = new EventTarget();
  try {
    const servers = [{ id: '1', label: 'Server A' }, { id: '2' }];
    const id = 'ef00000020';
    const parent = 'ef00000001';
    let renamed = 'Office';
    const registry = createServerRegistry({ localDashboard: async (_area, input) => input
      ? { exits: [{ kind: 'peer', protocol: 'wireguard', id, parent_id: parent, address: '203.0.113.9', label: input.id === '1' ? renamed : 'Other server' }] }
      : { servers } });
    await registry.read();
    await Promise.all(servers.map(server => registry.inventory(server.id)));
    const metadata = { serverExit: { id, parent_id: parent, serverId: '1' } };
    const f = fixture();
    f.runtime.isExitIfaceName = name => name === id;
    initializeServerregistry(f.runtime);
    f.runtime.serverRegistry = registry;
    f.runtime.interfaceRows = [];
    f.runtime.wgCatalog = [{ name: id, metadata }];
    modemSelection(f.runtime);
    routingModel(f.runtime);
    assert.equal(f.runtime.peerLabel({ name: id }), 'Office');
    assert.equal(f.runtime.clientRouteLabel(id), 'Office');
    const relay = createRelaySnapshot({ state: { uplinks: [id], policy: { byIface: new Map() } } }, {
      context: () => ({ models: [], upstream: id }), busy: () => false, uplinkLabel: f.runtime.uplinkDisplayName
    });
    assert.deepEqual(relay.snapshot().uplinks, [id]);
    assert.deepEqual(relay.snapshot().uplinkLabels, { [id]: 'Office' });
    renamed = 'New office';
    await registry.inventory('1');
    assert.equal(f.runtime.peerLabel({ name: id }), 'New office');
    assert.equal(relay.snapshot().uplinkLabels[id], 'New office');
    renamed = '   ';
    await registry.inventory('1');
    assert.equal(f.runtime.peerLabel({ name: id }), 'Server A 203.0.113.9');
    assert.equal(f.runtime.clientRouteLabel(id), 'Server A 203.0.113.9');
  } finally {
    if (priorWindow === undefined) delete globalThis.window;
    else globalThis.window = priorWindow;
  }
});

test('smart modem assigns a random route, keeps an enabled modem and switches when disabled', async t => {
  const name = 'ef00000001';
  const first = { gateway: '192.168.1.1', iface: 'ether1' };
  const second = { gateway: '192.168.2.1', iface: 'ether2' };
  const third = { gateway: '192.168.3.1', iface: 'ether3' };
  const policy = { byIface: new Map() };
  const writes = [];
  const session = {};
  const runtime = {
    ifaceModems: [first, second, third], ifaceModemPolicy: policy,
    interfaceRows: [{ name, disabled: 'false' }], wgCatalog: [],
    SMART_MODEM_PREFIX: 'smart:', SMART_MODEM_OPTION: 'smart', SMART_MODEM_DEFAULT: 'default',
    smartModemChecks: new Map(), monitoring: true, isLive: true,
    interfaceToolSession: () => session, assertInterfaceSession: value => assert.equal(value, session),
    getBaseUrl: () => 'router-a', runInterfaceAction: async action => action(),
    publishInterfaces() {}, showRelayToast() {}, modemDisplayName: modem => modem.iface,
  };
  modemSelection(runtime);
  modemActions(runtime);
  const smart = modem => 'smart:' + runtime.modemKey(modem);
  runtime.saveIfaceModemChoice = async (target, key, previous, router, apply, captured) => {
    assert.equal(target, name);
    assert.equal(previous, policy.byIface.get(name) || '');
    assert.equal(captured, session);
    assert.equal(apply, true);
    assert.equal(router, 'router-a');
    policy.byIface.set(name, key);
    writes.push(key);
  };
  t.mock.method(Math, 'random', () => 0.6);
  await runtime.changeInterfaceModem(name, 'smart', session);
  assert.deepEqual(writes, [smart(second)]);
  const now = Date.now() + 9000;
  await runtime.monitorSmartIfaceModems(now, session);
  assert.equal(writes.length, 1, 'Online modem remains selected');
  second.disabled = true;
  await runtime.monitorSmartIfaceModems(now, session);
  assert.equal(writes.length, 2);
});

test('modem cards group online clients by their routed egress and list the attached interfaces', () => {
  const first = { gateway: '192.168.1.1', iface: 'ether1' };
  const second = { gateway: '192.168.2.1', iface: 'ether2' };
  const modemKey = modem => modem.gateway + '%' + modem.iface;
  const rows = [
    { ip: '10.0.0.2', name: 'Direct', route: '' },
    { ip: '10.0.0.3', name: 'VPN', route: 'mv-wg-relay' },
    { ip: '10.0.0.4', name: 'Manual', route: 'modem:' + modemKey(second) },
    { ip: '10.0.0.5', name: 'Inactive', route: '', offline: true },
    { ip: '10.0.0.6', name: 'SSTP', route: 'sstp-id' },
  ];
  const runtime = {
    modemKey, interfaceRows: [{ name: 'exit' }, { name: 'mv-wg-relay' }, { name: 'disabled', disabled: true }],
    relayServices: { state: { policy: { byIface: new Map() } } }, mullvadUpstream: 'exit',
    resolvedIfaceModem: name => ({ modem: name === 'exit' ? second : null }),
    sstpService: { state: { sstpInterfaces: new Map([['sstp-id', { row: { name: 'sstp-exit' }, modem: modemKey(first) }]]) } },
    latestClientRows: rows, clientRouteKey: row => row.route, clientDisplayName: row => row.name,
    clientModemKey: route => route.startsWith('modem:') ? route.slice(6) : '', modemForClient: () => null,
  };
  const groups = modemAttachments(runtime, [first, second], first, null, null);
  assert.deepEqual(groups.get(modemKey(first)).clients.map(row => row.name), ['Direct']);
  assert.deepEqual(groups.get(modemKey(first)).interfaces, []);
  assert.deepEqual(groups.get(modemKey(second)).clients.map(row => row.name), ['VPN', 'Manual']);
  assert.deepEqual(groups.get(modemKey(second)).interfaces, ['exit', 'mv-wg-relay']);
});

test('node and peer metadata distinguishes server interfaces from real CHR peers', () => {
  const node = { comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'ef-node' } }) };
  const nodeOnly = { comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'ef-peer' },
    serverParentExitId: 'ef-node', peerAllowedMode: 'node' }) };
  const internetPeer = { comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'ef-peer', parent_id: 'ef-node' },
    serverParentExitId: 'ef-node', peerAllowedMode: 'internet', targetKind: 'agent-interface' }) };
  const legacyNodeOnly = { comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverPeerId: 'ef-peer',
    serverParentExitId: 'ef-node', peerAllowedMode: 'node', targetKind: 'peer' }) };
  assert.equal(isServerNodeInterface(node), true);
  assert.equal(isNodeOnlyPeer(nodeOnly), true);
  assert.equal(isNodeOnlyPeer(legacyNodeOnly), true);
  assert.equal(isServerNodeInterface(internetPeer), false);
  assert.equal(isNodeOnlyPeer(internetPeer), false);
});

test('server node interfaces and node-only peers cannot become Mullvad WireGuard uplinks', async () => {
  const node = { ...iface, name: 'server-node', comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'ef-node' } }) };
  const nodeOnly = { ...iface, '.id': '*C', name: 'node-only', comment: 'Exitflow WireGuard interface ' + JSON.stringify({
    serverExit: { id: 'ef-peer', parent_id: 'ef-node' }, serverParentExitId: 'ef-node', peerAllowedMode: 'node' }) };
  const f = fixture({ [wg]: [node, nodeOnly] });
  await assert.rejects(f.runtime.saveMullvadUpstream(node.name, f.session), /Peer با حالت کل اینترنت IPv4/);
  await assert.rejects(f.runtime.saveMullvadUpstream(nodeOnly.name, f.session), /Peer با حالت کل اینترنت IPv4/);
  assert.ok(f.calls.every(call => call.method === 'GET'));
});

test('a saved Mullvad route cannot restore a server node or node-only peer as its upstream', () => {
  const node = { ...iface, name: 'server-node', comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'ef-node' } }) };
  const nodeOnly = { ...iface, '.id': '*C', name: 'node-only', comment: 'Exitflow WireGuard interface ' + JSON.stringify({
    serverExit: { id: 'ef-peer', parent_id: 'ef-node' }, serverParentExitId: 'ef-node', peerAllowedMode: 'node' }) };
  const realPeer = { ...iface, '.id': '*D', name: 'chr-peer', comment: 'Exitflow WireGuard interface ' + JSON.stringify({
    serverExit: { id: 'ef-peer', parent_id: 'ef-node' }, serverParentExitId: 'ef-node', peerAllowedMode: 'internet' }) };
  const f = fixture();
  f.runtime.upstreamRouteTag = 'Exitflow Mullvad upstream';
  f.runtime.isMullvadDefaultRoute = () => true;
  assert.equal(f.runtime.getMullvadUpstream([node, nodeOnly, realPeer], [
    { gateway: node.name, comment: f.runtime.upstreamRouteTag },
    { gateway: nodeOnly.name, comment: f.runtime.upstreamRouteTag },
    { gateway: realPeer.name, comment: f.runtime.upstreamRouteTag },
  ]), realPeer.name);
});

test('a real managed CHR peer remains a valid Mullvad uplink', async () => {
  const realPeer = { ...iface, name: 'chr-peer', comment: 'Exitflow WireGuard interface ' + JSON.stringify({
    serverExit: { id: 'ef-peer', parent_id: 'ef-node' }, serverParentExitId: 'ef-node', peerAllowedMode: 'internet' }) };
  const f = fixture({ [wg]: [realPeer], [wg + '/peers']: [{ ...peer, interface: realPeer.name, 'endpoint-address': '203.0.113.8' }] });
  f.runtime.disableLegacyRelayFailover = async () => {};
  await f.runtime.saveMullvadUpstream(realPeer.name, f.session);
  assert.ok(f.tables.get(nat).some(row => row['out-interface'] === realPeer.name));
  assert.ok(f.tables.get('/ip/route').some(row => row.gateway === realPeer.name));
});

for (const next of ['wireguard', 'modem', 'none']) {
  test(`deleting a WireGuard peer with ${next} as the Mullvad replacement`, async () => {
    const routePath = '/ip/route';
    const alt = { ...iface, '.id': '*C', name: 'another-exit' };
    const tag = 'Exitflow Mullvad upstream';
    const endpoint = { '.id': '*E', 'routing-table': 'main', 'dst-address': '198.51.100.8/32',
      gateway: iface.name, comment: 'Mullvad endpoint via exit' };
    const currentDefault = { '.id': '*D', 'routing-table': 'mv2tr', 'dst-address': '0.0.0.0/0',
      gateway: next === 'none' ? alt.name : iface.name, comment: tag };
    const routes = next === 'none' ? [currentDefault] : [currentDefault, endpoint];
    const f = fixture({ [wg]: next === 'modem' ? [iface] : [iface, alt], [wg + '/peers']: [
      { ...peer, 'endpoint-address': '203.0.113.8' },
      { ...peer, '.id': '*F', interface: alt.name, 'endpoint-address': '203.0.113.9' },
      { ...peer, '.id': '*10', interface: 'mv-wg-relay', 'endpoint-address': '198.51.100.8' },
    ], [routePath]: routes });
    removal(f.runtime);
    Object.assign(f.runtime, {
      upstreamRouteTag: tag,
      setBusy(value) { this.busy = value; },
      isDirectMullvadEndpointRoute: row => row.comment === endpoint.comment,
      readIfaceModems: async () => [{ gateway: '192.168.2.1', iface: 'ether1', seen: true }],
      modemByKey: () => null,
      modemKey: row => row.gateway + '%' + row.iface,
      parseRouteGateway: () => null,
      disableLegacyRelayFailover: async () => {},
      serverExitsForRemoval: async () => [],
      removeServerExits: async () => {},
      deleteIfaceModemRule: async () => {},
      forgetPeerPing() {}, forgetInterfacePing() {},
      interfacePublicIps: new Map(), peerTrafficTests: new Map(),
      removeConsoleDns: async () => {}, refreshAll: async () => {},
    });
    f.runtime.confirmPanel = async () => false;
    assert.equal(await f.runtime.removeUplink(iface, f.session), false);
    assert.ok(f.calls.every(call => call.method === 'GET'));
    f.runtime.confirmPanel = async () => true;
    const target = next === 'modem' ? '192.168.2.1%ether1' : alt.name;
    f.runtime.removeServerExits = async () => {
      assert.equal(f.tables.get(routePath).find(row => row['.id'] === '*D').gateway, target);
    };
    assert.equal(await f.runtime.removeUplink(iface, f.session), true);
    assert.ok(!f.tables.get(wg).some(row => row.name === iface.name));
    assert.ok(f.tables.get(routePath).every(row => row.gateway === target));
    if (next === 'none') assert.ok(!f.calls.some(call => call.method === 'PATCH'));
  });
}

function fixture(seed = {}) {
  const tables = new Map(Object.entries(structuredClone(seed)));
  const calls = [];
  let next = 100;
  const session = { base: 'router-a', generation: 1, headers: { Authorization: 'first' } };
  let active = session;
  const runtime = {
    monitoring: true, wireguardPath: wg, wireguardPeersPath: wg + '/peers',
    uplinkRoutePath: '/ip/route', uplinkRoutesQuery: '?.proplist=.id,gateway',
    newWireguardInterfaceTag: 'Exitflow WireGuard', upstreamInterfaceTag: 'Exitflow upstream',
    interfaceToolSession: () => active,
    getBaseUrl: () => active.base,
    readInterfaceAddresses: async name => (tables.get('/ip/address') || []).filter(row => row.interface === name)
      .map(row => ({ ...row, path: '/ip/address' })),
    getMullvadUpstream: () => '', ensureUplinkNameIsUnusedByClients: async () => {},
    isMullvadDefaultRoute: () => false, isDirectMullvadEndpointRoute: () => false,
    readUplinks: async captured => { runtime.assertInterfaceSession(captured); return [tables.get(wg) || [], tables.get('/ip/route') || []]; },
    readIfaceModemPolicy: async () => ({ byIface: new Map() }), writeIfaceModemEntry: async () => {},
    ensureFibTable: async (_name, captured) => runtime.assertInterfaceSession(captured),
    ensureAddressPrefixes: async (_list, _prefixes, _comment, captured) => runtime.assertInterfaceSession(captured),
    moveItem: async (_path, _id, captured) => runtime.assertInterfaceSession(captured),
    resetSpeedWindow() {}, confirmPanel: async () => true,
    HANDSHAKE_FRESH_SEC: 180, endpointOf: row => row?.['endpoint-address'] || '',
    loadWireguardSection: async () => {}, setPollStatus() {},
    CONSOLE_DNS_SLOTS: [{ upstream: '1.1.1.1', secondary: false }, { upstream: '1.0.0.1', secondary: true }],
    CONSOLE_DNS_NET: '172.31.253.', CONSOLE_DNS_BRIDGE: 'ef-dns', CONSOLE_DNS_VIP_LIST: 'ef-dns-vips',
    CONSOLE_DNS_VPN_LIST: 'ef-vpn-clients', CONSOLE_DNS_ANCHOR: '192.0.2.255',
    isClientAddressList: () => false, consoleDnsSignature: '', consoleDnsTicket: 0,
    interfaceDnsByName: new Map(), publishInterfaces() {}, uplinkStatus: {},
  };
  const requests = createInterfaceRequests({ live: runtime, capture: () => active, asList, assertId,
    request: async (path, method, body, _timeout, captured) => {
      calls.push({ path, method, body, session: captured });
      if (runtime.beforeRequest) await runtime.beforeRequest(path, method, body);
      const base = path.split('?')[0];
      if (base === '/tool/fetch' && method === 'POST' && body?.output === 'user' && body.url.endsWith('/health')) {
        return tables.get(base) || [];
      }
      if (method === 'GET') return structuredClone(tables.get(base) || []);
      if (method === 'PUT') {
        const row = { ...body, '.id': '*' + (++next).toString(16).toUpperCase() };
        tables.set(base, [...(tables.get(base) || []), row]);
        return row;
      }
      const resource = base.slice(0, base.lastIndexOf('/'));
      const id = base.slice(base.lastIndexOf('/') + 1);
      const rows = tables.get(resource) || [];
      if (method === 'DELETE') tables.set(resource, rows.filter(row => row['.id'] !== id));
      else Object.assign(rows.find(row => row['.id'] === id) || {}, body);
      return {};
    } });
  runtime.interfaceRequestService = requests;
  runtime.interfaceRequests = requests.bind;
  runtime.assertInterfaceSession = requests.assertCurrent;
  runtime.interfaceToolConnected = requests.current;
  runtime.apiFetch = (path, method = 'GET', body = null, timeout, captured = active) => requests.bind(captured).apiFetch(path, method, body, timeout);
  runtime.apiList = path => requests.bind().apiList(path);
  runtime.deviceRequests = { bind: captured => ({ ...requests.bind(captured || active), assertCurrent: () => requests.assertCurrent(captured || active) }) };
  for (const register of [parser, catalog, restart, peers, apply, dnsModel, dnsRules, dnsMembership, dnsCleanup, dnsGame, dnsProvisioning, upstreamModel, upstream, clientModel]) register(runtime);
  return { runtime, session, calls, tables, switchRouter: () => { active = { ...session, generation: 2, headers: { Authorization: 'second' } }; } };
}

const iface = { '.id': '*A', name: 'wg-test', 'listen-port': '51820', 'private-key': key };
const peer = { '.id': '*B', interface: iface.name, comment: managedComment, 'public-key': key, 'allowed-address': '192.0.2.0/24' };
const config = () => ({ settings: {}, addresses: [], peers: [{ id: '*B', fields: { 'public-key': key, 'allowed-address': '192.0.2.0/24' } }] });

test('WireGuard export round-trips current settings with IPv6, DNS and a preshared key', async () => {
  const current = { ...iface, mtu: '1380', comment: 'Exitflow upstream ' + JSON.stringify({ dns: ['10.64.0.1'] }) };
  const currentPeer = { ...peer, 'preshared-key': otherKey, 'endpoint-address': '2001:db8::1',
    'endpoint-port': '51820', 'allowed-address': '0.0.0.0/0,::/0', 'persistent-keepalive': '00:00:25' };
  const f = fixture({ [wg + '/*A']: [current], [wg + '/peers']: [currentPeer] });
  f.runtime.readInterfaceAddresses = async (name, _ipv6, session) => {
    assert.equal(name, iface.name); assert.equal(session, f.session);
    return [{ address: '10.64.0.2/32' }, { address: '2001:db8::2/128' }, { address: '192.0.2.2/32', disabled: 'true' }];
  };
  const exported = await createInterfaceConfigExporter(f.runtime)(iface, f.session);
  assert.equal(exported.filename, 'wg-test.conf');
  const parsed = f.runtime.parseExitConfig(exported.content);
  assert.deepEqual(parsed.settings, { 'private-key': key, 'listen-port': '51820', mtu: '1380' });
  assert.deepEqual(parsed.addresses.map(row => row.address), ['10.64.0.2/32', '2001:db8::2/128']);
  assert.deepEqual(parsed.dns, ['10.64.0.1']);
  assert.equal(parsed.host, '2001:db8::1');
  assert.equal(parsed.peer['preshared-key'], otherKey);
  assert.equal(parsed.peer['persistent-keepalive'], '25s');
  assert.ok(f.calls.every(call => call.method === 'GET' && call.session === f.session));
});

test('WireGuard export includes multiple enabled peers and excludes disabled or unrelated peers', async () => {
  const f = fixture({ [wg + '/*A']: [{ ...iface, disabled: 'true' }],
    '/ip/address': [{ interface: iface.name, address: '10.64.0.2/32' }],
    [wg + '/peers']: [peer, { ...peer, 'public-key': otherKey, 'allowed-address': '198.51.100.0/24', 'persistent-keepalive': '1m5s' },
      { ...peer, disabled: 'true', 'public-key': 'disabled' }, { ...peer, interface: 'other-interface', 'public-key': 'unrelated' }],
  });
  const { content } = await createInterfaceConfigExporter(f.runtime)(iface, f.session);
  assert.equal(content.match(/\[Peer\]/g).length, 2);
  assert.ok(content.includes('PublicKey = ' + otherKey + '\n'));
  assert.ok(content.includes('PersistentKeepalive = 65\n'));
  assert.ok(!content.includes('Endpoint ='), 'Peers without a configured endpoint remain importable');
  assert.ok(!content.includes('disabled') && !content.includes('unrelated'));
});

test('WireGuard export rejects hidden keys, renamed interfaces and changed router sessions', async () => {
  const f = fixture({ [wg + '/*A']: [{ ...iface, 'private-key': '***' }], [wg + '/peers']: [peer],
    '/ip/address': [{ interface: iface.name, address: '10.64.0.2/32' }],
  });
  const read = createInterfaceConfigExporter(f.runtime);
  await assert.rejects(read(iface, f.session), /private key.*sensitive data permissions/);
  f.tables.set(wg + '/*A', [{ ...iface, name: 'renamed' }]);
  await assert.rejects(read(iface, f.session), /interface changed/);
  f.tables.set(wg + '/*A', [iface]);
  f.tables.set(wg + '/peers', [{ ...peer, 'preshared-key': '***' }]);
  await assert.rejects(read(iface, f.session), /preshared key.*sensitive data permissions/);
  f.tables.set(wg + '/peers', [peer]);
  f.runtime.beforeRequest = () => f.switchRouter();
  await assert.rejects(read(iface, f.session), /اتصال/);
});

test('WireGuard export bridge refuses stale generations and does not retain exported secrets', async () => {
  const f = fixture();
  const cached = { '.id': iface['.id'], name: iface.name };
  const state = { monitoring: true, clientConnectionGeneration: 1, interfaceRows: [cached] };
  const exported = { filename: 'wg-test.conf', content: '[Interface]\nPrivateKey = ' + key + '\n' };
  let calls = 0;
  f.runtime.exportInterfaceConfig = async (target, session) => {
    calls++; assert.equal(target.name, iface.name); assert.equal(session, f.session); return exported;
  };
  const { bridge } = createInterfaceController({ state, hooks: f.runtime });
  await assert.rejects(bridge.exportConfig(0, iface.name), /اتصال/);
  assert.equal(calls, 0);
  assert.deepEqual(await bridge.exportConfig(1, iface.name), exported);
  assert.deepEqual(state.interfaceRows, [cached]);
  assert.ok(!JSON.stringify(state).includes(key), 'Exported keys stay out of shared interface state');
  f.runtime.exportInterfaceConfig = async () => { f.switchRouter(); return exported; };
  await assert.rejects(bridge.exportConfig(1, iface.name), /اتصال/);
});

test('power action rejects stale sessions before any router request', async () => {
  const f = fixture({ [wg]: [iface] });
  f.switchRouter();
  await assert.rejects(f.runtime.setPeerDisabledState(iface.name, true, undefined, f.session), /اتصال/);
  assert.equal(f.calls.length, 0);
});

test('restart never enables another router after connection changes during delay', async () => {
  const f = fixture({ [wg]: [iface] });
  f.runtime.beforeRequest = (_path, method) => { if (method === 'PATCH') setTimeout(f.switchRouter, 20); };
  await assert.rejects(f.runtime.bounceWireGuardInterface(iface.name, f.session), /اتصال/);
  assert.equal(f.calls.filter(call => call.method === 'PATCH').length, 1);
  assert.ok(f.calls.every(call => call.session === f.session));
});

test('managed peer removal deletes client-tunnel SNAT and preserves unrelated rules', async () => {
  const f = fixture({ [wg + '/peers']: [peer],
    '/ip/address': [{ '.id': '*C', interface: iface.name, address: '10.9.0.2/32', comment: managedComment }],
    [nat]: [{ '.id': '*D', comment: managedComment, 'out-interface': iface.name, chain: 'srcnat', action: 'src-nat', 'to-addresses': '10.9.0.2', 'dst-address': peer['allowed-address'] },
      { '.id': '*E', comment: managedComment, 'out-interface': 'other', chain: 'srcnat', action: 'src-nat', 'to-addresses': '203.0.113.8', 'dst-address': peer['allowed-address'] }] });
  f.runtime.serverExitsForRemoval = async () => [];
  f.runtime.removeServerExits = async () => {};
  await f.runtime.removeWireguardPeer({ ...iface, session: f.session }, peer);
  assert.deepEqual(f.tables.get(nat).map(row => row['.id']), ['*E']);
  assert.equal(f.tables.get(wg + '/peers').length, 0);
  assert.equal(f.tables.get('/ip/address').length, 0);
});

for (const mode of ['manual', 'file']) {
  test(`shared ${mode} apply rejects managed public-key edits before writes`, async () => {
    const f = fixture({ [wg]: [iface], [wg + '/peers']: [peer] });
    const value = config();
    if (mode === 'file') { value.peer = { ...value.peers[0].fields, 'public-key': otherKey }; delete value.peers; }
    else value.peers[0].fields['public-key'] = otherKey;
    await assert.rejects(f.runtime.applyExitConfig(value, iface.name, iface, false, undefined, f.session), /Public key/);
    assert.ok(f.calls.every(call => call.method === 'GET'));
  });
}

test('shared apply blocks managed private-key replacement and duplicate keys on ordinary edits', async () => {
  for (const managed of [true, false]) {
    const f = fixture({ [wg]: [iface, ...(managed ? [] : [{ ...iface, '.id': '*F', name: 'other', 'private-key': otherKey }])],
      [wg + '/peers']: [{ ...peer, comment: managed ? managedComment : '' }] });
    const value = config(); value.settings['private-key'] = otherKey;
    await assert.rejects(f.runtime.applyExitConfig(value, iface.name, iface, false, undefined, f.session), managed ? /Private key/ : /PrivateKey/);
    assert.ok(f.calls.every(call => call.method === 'GET'));
  }
});

test('imported DNS survives metadata and legacy interface classification', async () => {
  const f = fixture();
  const value = { settings: {}, addresses: [], peers: [], dns: ['9.9.9.9', '149.112.112.112'] };
  await f.runtime.applyExitConfig(value, 'imported', null, true, f.runtime.upstreamInterfaceTag, f.session);
  const row = f.tables.get(wg)[0];
  assert.equal(f.runtime.isManagedWireguardInterface(row), true);
  assert.deepEqual(f.runtime.wireguardDnsSlots(row).map(slot => slot.upstream), value.dns);
});

test('interface rename persists modem policy under new name then removes old entry', async () => {
  const f = fixture({ [wg]: [iface], [wg + '/peers']: [{ ...peer, comment: '' }] });
  const writes = [];
  f.runtime.retargetConsoleDns = async (_old, _name, captured) => assert.equal(captured, f.session);
  f.runtime.readIfaceModemPolicy = async () => ({ byIface: new Map([[iface.name, 'smart:default']]) });
  f.runtime.writeIfaceModemEntry = async (...args) => writes.push(args);
  await f.runtime.applyExitConfig(config(), 'renamed', iface, false, undefined, f.session);
  assert.deepEqual(writes, [['iface', 'renamed', 'smart:default', f.session], ['iface', iface.name, '', f.session]]);
});

test('DNS reconciliation patches both existing UDP/TCP upstream targets without duplicates', async () => {
  const f = fixture();
  const comment = f.runtime.consoleDnsComment(iface.name);
  const nats = ['udp', 'tcp'].map((protocol, index) => ({ '.id': '*' + (index + 1), comment, chain: 'dstnat', action: 'dst-nat', protocol, 'dst-address': '172.31.253.1', 'to-addresses': '1.1.1.1' }));
  f.tables.set(nat, nats);
  await f.runtime.ensureMarkedDnsRules(iface.name, [{ ip: '172.31.253.1', upstream: '9.9.9.9', comment }], { nats, mangles: [], filters: [] }, f.session);
  assert.deepEqual(nats.map(row => row['to-addresses']), ['9.9.9.9', '9.9.9.9']);
  assert.equal(f.calls.filter(call => call.path === nat && call.method === 'PUT').length, 0);
});

test('DNS provisioning aborts on session change and sends no requests to replacement router', async () => {
  const f = fixture();
  f.runtime.beforeRequest = () => f.switchRouter();
  await assert.rejects(f.runtime.ensureConsoleDns([iface], f.session), /اتصال/);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].session, f.session);
});

test('complete DNS provisioning and cleanup use captured session for every request', async () => {
  const f = fixture();
  const result = await f.runtime.ensureConsoleDns([iface], f.session);
  assert.notEqual(result.get(iface.name).state, 'error');
  assert.ok(f.calls.length > 20);
  assert.ok(f.calls.every(call => call.session === f.session));
  await f.runtime.removeConsoleDns(iface.name, f.session);
  assert.ok(f.calls.every(call => call.session === f.session));
});

test('DNS provisioning ignores server-side nodes and node-only peers', async () => {
  const node = { ...iface, name: 'server-node', comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'ef-node' } }) };
  const nodeOnly = { ...iface, '.id': '*C', name: 'node-only', comment: 'Exitflow WireGuard interface ' + JSON.stringify({
    serverExit: { id: 'ef-peer', parent_id: 'ef-node' }, peerAllowedMode: 'node' }) };
  const f = fixture();
  const result = await f.runtime.ensureConsoleDns([node, nodeOnly], f.session);
  assert.deepEqual([...result.keys()], []);
  assert.ok(!f.calls.some(call => call.method === 'PUT' && String(call.body?.comment || '').startsWith('Exitflow dns ')));
});

test('DNS provisioning stops after a late session change during rule creation', async () => {
  const f = fixture();
  f.runtime.beforeRequest = (path, method) => {
    if (path === '/ip/firewall/mangle' && method === 'PUT') f.switchRouter();
  };
  await assert.rejects(f.runtime.ensureConsoleDns([iface], f.session), /اتصال/);
  assert.equal(f.calls.at(-1).path, '/ip/firewall/mangle');
  assert.ok(f.calls.length > 10);
  assert.ok(f.calls.every(call => call.session === f.session));
});

test('upstream failure rolls back newly created default route and NAT', async () => {
  const f = fixture({ [wg]: [iface], [wg + '/peers']: [{ ...peer, 'endpoint-address': '203.0.113.8' }] });
  f.runtime.disableLegacyRelayFailover = async () => { throw new Error('scheduler failed'); };
  await assert.rejects(f.runtime.saveMullvadUpstream(iface.name, f.session), /scheduler failed/);
  assert.deepEqual(f.tables.get(nat), []);
  assert.deepEqual(f.tables.get('/ip/route'), []);
});

test('upstream rollback restores existing default routes without deleting them', async () => {
  const original = { '.id': '*D', 'routing-table': 'mv2tr', 'dst-address': '0.0.0.0/0', gateway: 'old', comment: 'owned' };
  const f = fixture({ [wg]: [iface, { ...iface, '.id': '*E', name: 'old' }],
    [wg + '/peers']: [{ ...peer, 'endpoint-address': '203.0.113.8' }], '/ip/route': [original] });
  f.runtime.isMullvadDefaultRoute = row => row['routing-table'] === 'mv2tr';
  f.runtime.disableLegacyRelayFailover = async () => { throw new Error('scheduler failed'); };
  await assert.rejects(f.runtime.saveMullvadUpstream(iface.name, f.session), /scheduler failed/);
  assert.deepEqual(f.tables.get('/ip/route'), [original]);
  assert.deepEqual(f.tables.get(nat), []);
});

test('CHR check preparation repairs missing defaults without replacing configured services', async () => {
  const values = {
    '/ip/dns': { servers: '', 'dynamic-servers': '' },
    '/certificate/settings': { 'builtin-trust-store': 'dns' },
    '/system/clock': { date: '1970-01-02' },
    '/system/ntp/client': { enabled: 'false' },
    '/system/ntp/client/servers': [],
  };
  const writes = [];
  const runtime = {
    monitoring: true, clientConnectionGeneration: 1, getBaseUrl: () => 'router', getAuthHeaders: () => ({}),
    async apiFetch(path, method, fields) {
      if (!method) return values[path];
      writes.push([path, method, fields]);
      if (method === 'PUT') values[path].push(fields);
      else Object.assign(values[path], fields);
    },
  };
  const prepare = createRouterPreparation(runtime);
  const initial = prepare();
  assert.equal(prepare(), initial, 'Initial setup and a simultaneous ping share a preparation run');
  await initial;
  assert.deepEqual(writes, [
    ['/ip/dns', 'PATCH', { servers: '1.1.1.1,8.8.8.8' }],
    ['/certificate/settings', 'PATCH', { 'builtin-trust-store': 'dns,fetch' }],
    ['/system/ntp/client/servers', 'PUT', { address: 'time.cloudflare.com' }],
    ['/system/ntp/client', 'PATCH', { enabled: 'yes' }],
  ]);
  values['/ip/dns'] = { 'dynamic-servers': '192.0.2.53' };
  values['/certificate/settings'] = { 'builtin-trust-store': 'default', 'current-defaults': 'fetch,dns' };
  await prepare({ retry: true });
  assert.equal(writes.length, 4, 'Existing DNS, NTP and built-in defaults are retained');
});

test('a CHR HTTPS reset retries the public IP probe through the same Peer with certificate checks', async () => {
  const name = 'efc2eac76e';
  const f = fixture({ '/ip/address': [{ address: '10.245.0.2/32', interface: name }] });
  const targets = [];
  const toasts = [];
  let saved = 0;
  let measured = '203.0.113.8';
  let missingCa = false;
  let handshakeTimeout = false;
  const original = f.runtime.apiFetch;
  Object.assign(f.runtime, {
    getAuthHeaders: () => ({}), uplinkIpTests: new Set(), interfacePublicIps: new Map(),
    placeFirstRouterRule: async () => {}, showRelayToast(...args) { toasts.push(args); }, saveInterfacePublicIps() { saved++; }, updateInterfaceCardStats() {},
    apiFetch: async (path, method, body, timeout) => {
      if (path !== '/tool/fetch') return original(path, method, body, timeout);
      const target = new URL(body.url).hostname;
      targets.push(target);
      assert.equal(body['src-address'], '10.245.0.2');
      assert.equal(body['check-certificate'], 'yes-without-crl');
      assert.deepEqual(f.tables.get('/ip/route').map(row => [row.gateway, row['dst-address']]), [[name, target + '/32']]);
      if (handshakeTimeout && target === '1.1.1.1') throw new Error('HTTP 500: failure: SSL: handshake timed out (6)');
      if (handshakeTimeout) {
        const clamp = f.tables.get('/ip/firewall/mangle').find(row => row.action === 'change-mss');
        assert.equal(clamp['new-mss'], '1200');
        assert.equal(clamp['dst-address'], target + '/32');
      }
      if (missingCa) throw new Error('HTTP 500: failure: SSL: ssl: no trusted CA certificate found (6)');
      if (targets.length === 1) throw new Error('HTTP 500: failure: SSL: internal error: Connection reset by peer (6)');
      return [{ data: 'ip=' + measured + '\n' }];
    },
  });
  publicIp(f.runtime);
  assert.equal(await f.runtime.testUplinkPublicIp(name), true);
  assert.deepEqual(targets, ['1.1.1.1', '1.0.0.1']);
  assert.equal(f.runtime.interfacePublicIps.get(name), '203.0.113.8');
  assert.equal(toasts.length, 1);
  measured = '203.0.113.9';
  assert.equal(await f.runtime.testUplinkPublicIp(name, true), true);
  assert.equal(f.runtime.interfacePublicIps.get(name), measured);
  assert.equal(saved, 2, 'A successful quiet refresh also persists the new address');
  assert.equal(toasts.length, 1, 'Quiet refresh does not show a toast');
  measured = 'invalid address';
  assert.equal(await f.runtime.testUplinkPublicIp(name, true), null);
  assert.equal(f.runtime.interfacePublicIps.get(name), '203.0.113.9', 'A failed check retains the last valid address');
  missingCa = true;
  const previousAttempts = targets.length;
  assert.equal(await f.runtime.testUplinkPublicIp(name), null);
  assert.equal(targets.length, previousAttempts + 2, 'A CA error retries once after repairing trust without bypassing verification');
  assert.match(toasts.at(-1)[1], /گواهی‌های ریشه/);
  assert.equal(f.runtime.interfacePublicIps.get(name), '203.0.113.9');
  missingCa = false;
  handshakeTimeout = true;
  measured = '203.0.113.10';
  assert.equal(await f.runtime.testUplinkPublicIp(name, true), true);
  for (const resource of ['/routing/table', '/ip/route', '/routing/rule', '/ip/firewall/mangle']) {
    assert.deepEqual(f.tables.get(resource), []);
  }
});

test('generic masquerade repair never moves ahead of managed source NAT', async () => {
  const f = fixture({ [wg + '/peers']: [peer], [nat]: [{ '.id': '*D', chain: 'srcnat', action: 'src-nat', 'out-interface': iface.name }] });
  const attemptedMoves = [];
  const clamps = [];
  const router = { ...f.runtime.interfaceRequests(f.session), session: f.session, assertCurrent: () => {},
    moveItem: (...args) => attemptedMoves.push(args) };
  const path = createDevicePeerPath({ isTrue, isExitIfaceName: () => true, handshakeInfo: () => ({ ok: true }), ipOnly,
    endpointOf: () => '', isIpv4: () => false, normPrefix: value => value, markOf: () => '', sameIp: () => false, assertId,
    ensureOwnedRouterRow: async (_path, _comment, fields) => { clamps.push(fields); return true; },
    upstream: () => 'exit' }, { bind: () => router }, { ensureFibTable: async () => {} }, { placePolicyMangle: async () => {} });
  await path.ensurePeerDataPath(iface.name, f.session);
  assert.equal(f.tables.get(nat)[0].action, 'src-nat');
  assert.equal(f.tables.get(nat)[1].action, 'masquerade');
  assert.deepEqual(clamps.map(rule => [rule['out-interface'] || rule['in-interface'], rule['tcp-mss'], rule['new-mss']]),
    [[iface.name, '1361-65535', '1360'], [iface.name, '1361-65535', '1360']]);
  assert.deepEqual(attemptedMoves, [], 'No attempt to move generic NAT above specific rules');
});

test('health ignores disabled peers and never combines another peer RX with fresh handshake', () => {
  const { runtime } = fixture();
  const fresh = { 'last-handshake': '1s', rx: '0', 'endpoint-address': '203.0.113.1' };
  const stale = { 'last-handshake': '1h', rx: '99', 'endpoint-address': '203.0.113.2' };
  assert.equal(runtime.handshakeInfo([fresh, stale]).ok, false);
  assert.equal(runtime.handshakeInfo([{ ...fresh, rx: '99', disabled: 'yes' }]).ok, false);
  const healthy = { ...stale, 'last-handshake': '2s' };
  assert.equal(runtime.handshakeInfo([fresh, healthy]).ok, true);
  assert.equal(runtime.handshakeInfo([fresh, healthy]).endpoint, healthy['endpoint-address']);
});

test('client collector marks disabled or down interfaces unhealthy despite fresh peer handshake', async () => {
  for (const status of [{ disabled: 'yes' }, { running: 'false' }]) {
    const row = { ...iface, name: 'exit', ...status };
    const f = fixture({ [wg]: [row], '/interface': [row], [wg + '/peers']: [{ interface: 'exit', 'last-handshake': '1s', rx: '100' }] });
    const state = { gameTestHostReady: true, sstpInterfaces: new Map() };
    const noop = () => {};
    const collector = createWireguardCollector({ state, isTrue, ipOnly, isIpv4: () => true,
      isManagedWireguardInterface: () => true, isExitIfaceName: () => true, readMvExitPolicy: () => new Map(),
      handshakeInfo: f.runtime.handshakeInfo, comparePeersByPing: () => 0, markOf: () => '',
      isClientRouteTarget: () => false, isClientAddressList: () => false, isSstp: () => false,
      peerFromGameList: () => '', describePeer: () => '', clientsForPeer: () => [], gameSplitClients: () => [],
      isListedWireGuardPeer: () => true, paintSstp: noop, flushFreshDnsClients: noop,
      noteConsoleDnsUse: noop, publishNavigation: noop, syncInstalledRelays: () => false,
      updateRelayCardStats: noop, updateSummaryStatus: noop },
    { bind: () => ({ ...f.runtime.interfaceRequests(f.session), assertCurrent: noop }) },
    { interfaces: () => ({ stats: new Map(), portRates: new Map(), advanced: false }) });
    await collector.loadWireguardSection(1000, f.session);
    assert.equal(state.wgInterfaces[0].handshakeOk, false);
    assert.equal(state.wgCatalog[0].health.ok, false);
  }
});

test('device and Mullvad catalogs omit server nodes but retain real CHR peers', async () => {
  const node = { ...iface, name: 'server-node', comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'ef-node' } }) };
  const nodeOnly = { ...iface, '.id': '*C', name: 'node-only', comment: 'Exitflow WireGuard interface ' + JSON.stringify({
    serverExit: { id: 'ef-peer', parent_id: 'ef-node' }, peerAllowedMode: 'node' }) };
  const realPeer = { ...iface, '.id': '*D', name: 'chr-peer', comment: 'Exitflow WireGuard interface ' + JSON.stringify({
    serverExit: { id: 'ef-peer', parent_id: 'ef-node' }, serverParentExitId: 'ef-node', peerAllowedMode: 'internet' }) };
  const mullvad = { ...iface, '.id': '*E', name: 'mv-wg-test' };
  const user = { ...iface, '.id': '*F', name: 'wg-user' };
  const rows = [node, nodeOnly, realPeer, mullvad, user];
  const f = fixture({ [wg]: rows, '/interface': rows });
  const state = { gameTestHostReady: true, sstpInterfaces: new Map(), mullvadUpstream: user.name };
  const noop = () => {};
  const collector = createWireguardCollector({ state, isTrue, ipOnly, isIpv4: () => true,
    isManagedWireguardInterface: row => row.name === realPeer.name,
    isExitIfaceName: name => state.upstreamInterfaces.has(name), readMvExitPolicy: () => new Map(),
    peerFromGameList: () => '', isClientAddressList: () => false, isSstp: () => false, sstpMembership: () => true,
    handshakeInfo: () => ({ ok: true, text: 'ok' }), comparePeersByPing: () => 0, markOf: () => '',
    isClientRouteTarget: () => false, describePeer: name => name, clientsForPeer: () => [], gameSplitClients: () => [],
    isListedWireGuardPeer: () => true, paintSstp: noop, flushFreshDnsClients: noop, noteConsoleDnsUse: noop,
    publishNavigation: noop, syncInstalledRelays: () => false, updatePortRates: noop, updateRelayCardStats: noop,
    updateSummaryStatus: noop, activeTab: () => '' },
  { bind: captured => ({ ...f.runtime.interfaceRequests(captured), assertCurrent: noop }) },
  { interfaces: () => ({ stats: new Map(), portRates: new Map(), advanced: false }) });
  await collector.loadWireguardSection(1000, f.session);
  assert.deepEqual(state.mvExitUplinks, ['chr-peer', 'wg-user']);
  assert.deepEqual(state.wgCatalog.map(row => row.name).sort(), ['chr-peer', 'mv-wg-test', 'wg-user']);
  assert.deepEqual(state.wgInterfaces.map(row => row.name).sort(), ['chr-peer', 'mv-wg-test', 'wg-user']);

  const runtime = { updateInterfaceCardStats() {} };
  interfacesSnapshot(runtime);
  runtime.updateInterfaceCardStats = () => {};
  runtime.renderInterfaceCards(rows);
  assert.deepEqual(runtime.interfaceRows.map(row => row.name), rows.map(row => row.name),
    'Managed peer rows remain available to NodeManagement snapshots');
});

test('client picker offers managed WireGuard exits and omits old SSTP tunnels', () => {
  const f = fixture();
  Object.assign(f.runtime, {
    wgInterfaces: [{ name: 'ef00000001' }, { name: 'disabled', disabled: true }, { name: 'mv-wg-relay' }],
    interfaceRows: [{ name: 'ef00000002' }],
    isExitIfaceName: name => /^ef0000000[12]$/.test(name), ifaceModems: [], comparePeersByPing: () => 0,
    sstpService: { state: { sstpInterfaces: new Map([['ef-sstp-123456789abc', { row: { name: 'old' } }]]) } },
  });
  assert.deepEqual(f.runtime.pickerPeerOptions().map(row => row.name), ['ef00000001', 'ef00000002', 'mv-wg-relay']);
});

test('client media identifies Ethernet and Wi-Fi independently of DHCP', () => {
  assert.equal(clientLinkType('ether'), 'wired');
  assert.equal(clientLinkType('ether', { sharedPort: true }), '');
  assert.equal(clientLinkType('ether', { sharedPort: true, registeredWireless: true }), 'wireless');
  assert.equal(clientLinkType('wlan'), 'wireless');
  assert.equal(clientLinkType('wifi'), 'wireless');
  assert.equal(clientLinkType('bridge'), '');
  assert.equal(clientLinkType(undefined), '');
});

test('controller exposes server tunnel creation and managed peer creation with draft session', async () => {
  const f = fixture();
  const opened = [];
  const state = { monitoring: true, clientConnectionGeneration: 1, interfaceRows: [iface] };
  f.runtime.readInterfacePeers = async () => [];
  f.runtime.readToolInterface = async captured => { assert.equal(captured.generation, 1); return iface; };
  f.runtime.openTunnelCreate = async (...args) => opened.push(args);
  const { bridge } = createInterfaceController({ state, hooks: f.runtime });
  await bridge.action('createTunnel', 1);
  const draft = await bridge.peers(1, iface.name);
  await bridge.managedPeer(draft.token);
  assert.deepEqual(opened, [['wireguard'], ['wireguard', iface]]);
  f.switchRouter();
  await assert.rejects(bridge.managedPeer(draft.token), /اتصال/);
  assert.equal(opened.length, 2);
});

test('node removal refreshes the router once and reports each deleted peer', async () => {
  const f = fixture();
  const second = { ...iface, '.id': '*C', name: 'another-exit' };
  const removed = [];
  let panelReads = 0;
  let monitoringRefreshes = 0;
  let endpointSyncs = 0;
  Object.assign(f.runtime, {
    removeUplink: async (target, session, options) => {
      assert.equal(session, f.session);
      assert.deepEqual(options, { confirm: false, refresh: false, deferEndpointSync: true, ...(target.name === iface.name ? { serverRemoved: true } : {}) });
      removed.push(target.name);
      return true;
    },
    finishNodePeerRemoval: async () => { endpointSyncs++; },
    loadInterfacePanel: async () => { panelReads++; },
    refreshAll: async () => { monitoringRefreshes++; },
  });
  const { bridge } = createInterfaceController({
    state: { monitoring: true, clientConnectionGeneration: 1, interfaceRows: [iface, second] }, hooks: f.runtime,
  });
  const completed = [];
  await bridge.removeNodePeerExits(1, [iface.name, second.name], name => completed.push(name), { serverRemoved: [iface.name] });
  assert.deepEqual(removed, [iface.name, second.name]);
  assert.deepEqual(completed, removed);
  assert.equal(panelReads, 1);
  assert.equal(endpointSyncs, 1);
  assert.equal(monitoringRefreshes, 1);
});

test('managed peer restart keeps CHR disabled until the server and router configuration have refreshed', async () => {
  const f = fixture();
  const server = { id: '7', host: 'agent.example', port: 8443 };
  const parent = 'ef12345678', peer = 'ef87654321';
  const row = { ...iface, comment: 'Exitflow WireGuard interface ' + JSON.stringify({
    serverExit: { host: server.host, port: server.port }, serverPeerId: peer, serverParentExitId: parent,
  }) };
  const calls = [];
  f.runtime.isTrue = value => value === true || value === 'true';
  f.runtime.readToolInterface = async () => row;
  f.runtime.setPeerDisabledState = async (_name, state) => calls.push(state ? 'disabled' : 'enabled');
  f.runtime.requestAgentPeer = async (_id, payload) => calls.push(payload.action);
  f.runtime.attachAgentPeer = async (_id, _parent, _peer, name) => { assert.equal(name, row.name); calls.push('updated'); };
  f.runtime.loadInterfacePanel = async () => {};
  f.runtime.loadWireguardSection = async () => {};
  const { bridge } = createInterfaceController({
    state: { monitoring: true, clientConnectionGeneration: 1, interfaceRows: [row] }, hooks: f.runtime,
  });
  await bridge.manageAgentPeer(1, server, parent, peer, 'restart', row.name);
  assert.deepEqual(calls, ['disabled', 'restart', 'updated', 'enabled']);
  calls.length = 0;
  await bridge.manageAgentPeer(1, server, parent, peer, 'stop', row.name);
  assert.deepEqual(calls, ['disabled', 'stop']);
  calls.length = 0;
  f.runtime.attachAgentPeer = async () => { throw new Error('CHR update failed'); };
  await assert.rejects(bridge.manageAgentPeer(1, server, parent, peer, 'start', row.name), /CHR update failed/);
  assert.deepEqual(calls, ['disabled', 'start']);
  calls.length = 0;
  f.runtime.requestAgentPeer = async () => { throw new Error('Agent request failed'); };
  const failed = createInterfaceController({
    state: { monitoring: true, clientConnectionGeneration: 1, interfaceRows: [row] }, hooks: f.runtime,
  }).bridge;
  await assert.rejects(failed.manageAgentPeer(1, server, parent, peer, 'restart', row.name), /Agent request failed/);
  assert.deepEqual(calls, ['disabled', 'enabled']);

});

test('server peer provisioning creates only its dedicated managed interface', async () => {
  const applied = [];
  const paths = [];
  const stages = [];
  const config = { settings: { 'private-key': key }, addresses: [{ address: '10.245.0.2/32', path: '/ip/address' }],
    dns: ['1.1.1.1'], peer: { 'public-key': otherKey, 'allowed-address': '0.0.0.0/0' } };
  const draft = { protocol: 'wireguard', targetKind: 'agent-interface', targetId: 'efparent01', session: 1,
    node: { id: 'ef12345678', address: '203.0.113.9', remote: '10.245.0.2', label: '203.0.113.9' },
    connection: { id: 'server-a', host: 'agent.example', port: 8443 } };
  const lists = {
    [wg]: [], [wg + '/peers']: [], '/ip/address': [],
  };
  const connection = createTunnelConnection({
    live: { wireguardPath: wg, wireguardPeersPath: wg + '/peers', newWireguardInterfaceTag: 'Exitflow WireGuard interface' },
    sstpSessionCurrent: () => true,
    sstpList: async (_session, path) => structuredClone(lists[path.split('?')[0]] || []),
    parseExitConfig: () => config, isIpv4: () => true, assertId,
    sstpApi: async (_session, path, method, fields) => {
      assert.deepEqual([path, method, fields], [wg + '/*A', 'PATCH', { disabled: 'no' }]);
      stages.push('enable');
    },
    applyProvisionedPeerModem: async () => { stages.push('modem'); },
    ensurePeerDataPath: async (...args) => { paths.push(args); },
    applyExitConfig: async (...args) => {
      applied.push(args);
      stages.push(args[0].settings.disabled || 'apply');
      lists['/ip/address'].push({ interface: args[1], address: args[0].addresses[0].address });
      return '*A';
    },
  });
  await connection.connectProvisionedTunnel(draft, { config: 'server-generated' });
  assert.equal(applied.length, 1, 'Provisioning applies one interface configuration');
  assert.equal(applied[0][1], 'ef12345678');
  assert.equal(applied[0][2], null);
  assert.equal(applied[0][3], true);
  const metadata = JSON.parse(applied[0][4].slice('Exitflow WireGuard interface '.length));
  assert.equal(metadata.serverPeerId, undefined);
  assert.equal(metadata.serverExit.parent_id, draft.targetId);
  assert.equal(metadata.serverExit.id, draft.node.id);
  assert.deepEqual(paths, [['ef12345678', draft.session]]);
  lists['/ip/address'].length = 0;
  stages.length = 0;
  draft.bulkPeer = true;
  draft.node.allowed_mode = 'node';
  await connection.connectProvisionedTunnel(draft, { config: 'server-generated' });
  assert.deepEqual(stages, ['yes', 'modem', 'enable']);
  assert.equal(paths.length, 1, 'Node-only peers do not get an Internet routing table');
});

test('server-side node interfaces are rejected by CHR provisioning while attached peers remain supported', async () => {
  const routerReads = [];
  const connection = createTunnelConnection({ live: { wireguardPath: wg, wireguardPeersPath: wg + '/peers',
    newWireguardInterfaceTag: 'Exitflow WireGuard interface' }, sstpSessionCurrent: () => true,
    sstpList: async (...args) => { routerReads.push(args); return []; }, parseExitConfig: () => ({}),
    applyExitConfig: async () => routerReads.push('provisioned') });
  await assert.rejects(connection.connectProvisionedTunnel({ protocol: 'wireguard', session: 1 }, { config: '{}' }), /روی CHR قابل provision نیست/);
  await assert.rejects(connection.connectProvisionedTunnel({ protocol: 'sstp', serverNode: true, session: 1 }, { config: '{}' }), /روی CHR قابل provision نیست/);
  assert.deepEqual(routerReads, [], 'A server-only node never triggers CHR reads or writes');
});

test('bulk peer provisioning uses every unique free IPv4 and safely retries only failed peers', { timeout: 3000 }, async () => {
  const parent = { id: 'ef00000001', label: 'Server node', agentParent: true, serverId: '1', bulkPeers: true };
  const server = { id: '1' };
  const live = { monitoring: true, tunnelInventoryRequest: 0, agentServers: [server] };
  const previousWindow = globalThis.window;
  const requests = [];
  const exports = [];
  const attached = [];
  const states = [];
  let startFirstAttach, finishSecondExport;
  const firstAttaching = new Promise(resolve => { startFirstAttach = resolve; });
  const secondExported = new Promise(resolve => { finishSecondExport = resolve; });
  let attaching = false;
  let reads = 0;
  let refreshes = 0;
  const slots = ['203.0.113.8', '203.0.113.9', '203.0.113.8', '203.0.113.10'].map(address => ({
    parent_id: parent.id, address, uplinks: ['eth0'], available: address !== '203.0.113.10'
  }));
  const provisioning = createTunnelProvisioning({
    live, sstpSession: () => 1, sstpSessionCurrent: () => true, validateInterfaceName: name => name,
    sstpPublicIp: () => true, publicServers: () => [server],
    readAgentServers: async () => { reads++; }, loadInterfacePanel: async () => { refreshes++; },
    agentCall: async (request, connection) => {
      assert.equal(connection, server);
      if (request.action === 'list') return { create_options: ['request_id', 'dashboard_owner'], server_interfaces: [parent], peer_slots: slots };
      if (request.action === 'export') {
        exports.push(request.id);
        if (request.id === 'ef00000009') {
          await firstAttaching;
          assert.equal(attaching, true);
          finishSecondExport();
        }
        return { config: request.id };
      }
      requests.push(request);
      return { id: request.address.endsWith('.8') ? 'ef00000008' : 'ef00000009' };
    },
    connectProvisionedTunnel: async (_draft, result) => {
      assert.equal(attaching, false, 'Router changes must be serialized');
      attached.push(result.config);
      if (result.config === 'ef00000008' && attached.length === 1) {
        attaching = true;
        startFirstAttach();
        await secondExported;
        attaching = false;
        throw new Error('Temporary CHR error');
      }
    },
  });
  const window = new EventTarget();
  globalThis.window = window;
  try {
    let controller;
    window.addEventListener('exitflow:tunnel-open', event => { controller = event.detail; });
    await provisioning.openTunnelCreate('wireguard', parent);
    assert.equal(controller.bulk, true);
    const first = await controller.createAll(rows => states.push(rows));
    assert.deepEqual(first.map(row => row.state), ['failed', 'done']);
    assert.ok(states.some(rows => rows.some(row => row.state === 'running')));
    assert.deepEqual(requests.map(request => request.address), ['203.0.113.8', '203.0.113.9']);
    assert.ok(requests.every(request => request.parent_id === parent.id && /^[a-f0-9]{32}$/.test(request.request_id)));
    assert.equal(new Set(requests.map(request => request.request_id)).size, requests.length);
    assert.equal(refreshes, 1);
    const second = await controller.createAll(() => {});
    assert.deepEqual(second.map(row => row.state), ['done', 'done']);
    assert.deepEqual(exports, ['ef00000008', 'ef00000009', 'ef00000008']);
    assert.equal(requests.length, 2, 'The Agent does not recreate a Peer whose CHR provisioning failed');
    assert.equal(reads, 3);
    assert.equal(refreshes, 2);
    controller.close();
    assert.equal(live.tunnelDraft, null);
  } finally {
    if (previousWindow === undefined) delete globalThis.window;
    else globalThis.window = previousWindow;
  }
});

test('creating a server node needs no outbound address, RouterOS queries or export', async () => {
  const addedNodes = [];
  const server = { id: 'server-a', host: 'agent.example', port: 8443 };
  let optimizationSupported = true;
  const calls = { agent: [], router: [], connect: 0, shown: [] };
  const draft = { protocol: 'wireguard', session: 1 };
  const live = { tunnelDraft: draft, tunnelCreating: false, tunnelInventoryRequest: 0, agentServers: [server] };
  const provisioning = createTunnelProvisioning({ live, rememberNode: (...args) => addedNodes.push(args), sstpSessionCurrent: () => true,
    agentCall: async request => {
      if (request.action === 'list') return { create_options: ['request_id', ...(optimizationSupported ? ['wg_optimization'] : [])], interfaces: [{ address: '203.0.113.9', interface: 'eth0' }] };
      calls.agent.push(request); return { id: 'ef12345678', label: 'Node' };
    },
    sstpList: async (...args) => { calls.router.push(args); return []; },
    connectProvisionedTunnel: async () => { calls.connect++; }, readAgentServers: async () => {},
    showTab: name => calls.shown.push(name), showRelayToast() {}, sstpSession: () => 1,
    sstpPublicIp: () => true, parseSstpForm() {}, sstpCapabilities: async () => ({}),
    sstpPathChoices: () => [], refreshSstp: async () => {}, peerDestinationRanges: () => [],
    readPeerTarget: async () => ({}), isIpv4: () => true, validateInterfaceName: value => value,
    loadInterfacePanel: async () => {}, agentPeerSlots: () => [], publicServers: () => [server] });
  const inventory = await provisioning.loadTunnelAddresses(draft, server.id);
  assert.deepEqual(inventory.addresses, [], 'Interface creation never offers an outbound allocation');
  const result = await provisioning.createTunnel(draft, { node_label: 'Node' }, () => {});
  assert.equal(result, true);
  assert.equal(calls.agent.length, 1);
  assert.equal(calls.agent[0].action, 'create');
  assert.equal(calls.agent[0].server_interface, true);
  assert.equal(calls.agent[0].label, 'Node');
  assert.equal(calls.agent[0].mss_enabled, true);
  assert.equal(calls.agent[0].mss_value, 1240);
  assert.equal(calls.agent[0].block_quic, false);
  for (const key of ['address', 'interface', 'endpoint']) assert.equal(Object.hasOwn(calls.agent[0], key), false);
  assert.equal(calls.router.length, 0);
  assert.equal(calls.connect, 0);
  assert.deepEqual(calls.shown, ['nodes']);
  const unsupported = { protocol: 'wireguard', session: 1, serverNode: true };
  optimizationSupported = false;
  live.tunnelDraft = unsupported;
  await assert.rejects(provisioning.loadTunnelAddresses(unsupported, server.id), /به‌روزرسانی/);
  unsupported.inventory = { create_options: ['request_id', 'wg_optimization'] };
  unsupported.connection = server;
  await assert.rejects(provisioning.createTunnel(unsupported, { mss_value: '535' }, () => {}), /536/);
  assert.equal(calls.agent.length, 1, 'Invalid MSS does not create a server node');
  assert.deepEqual(addedNodes, [['server-a', 'ef12345678']]);
});

test('network optimization validates MSS and keeps both flags independent', () => {
  for (const mss of ['535', '65496', '1240.5', '1e3', '', '1240;id']) {
    assert.throws(() => networkOptimization({ mss_value: mss }), /536/);
  }
  for (const mss of ['536', '1240', '65495']) {
    for (const mssEnabled of ['true', 'false']) for (const blockQuic of ['true', 'false']) {
      assert.deepEqual(networkOptimization({ mss_value: mss, mss_enabled: mssEnabled, block_quic: blockQuic }),
        { mss_value: Number(mss), mss_enabled: mssEnabled === 'true', block_quic: blockQuic === 'true' });
    }
  }
});

test('each child peer requires its own selected outbound IP and inherits the parent endpoint', async () => {
  const server = { id: 1 };
  const parent = { id: 'efparent01', endpoint: '203.0.113.1' };
  const requests = [];
  for (const selected of ['', '0', '1']) {
    const draft = { protocol: 'wireguard', session: 1, target: parent, targetId: parent.id, targetKind: 'agent-interface' };
    const live = { tunnelDraft: draft, tunnelCreating: false, tunnelInventoryRequest: 0, agentServers: [server] };
    const provisioning = createTunnelProvisioning({ live, sstpSessionCurrent: () => true,
      agentCall: async request => {
        if (request.action === 'list') return { create_options: ['request_id', 'dashboard_owner'], server_interfaces: [parent], peer_slots: [
          { parent_id: parent.id, address: '203.0.113.9', available: true, uplinks: ['eth0'] },
          { parent_id: parent.id, address: '203.0.113.10', available: true, uplinks: ['eth1'] },
          { parent_id: parent.id, address: '203.0.113.11', available: false, uplinks: ['eth0'] },
          { parent_id: 'another-parent', address: '203.0.113.12', available: true, uplinks: ['eth0'] },
        ] };
        if (request.action === 'create') { requests.push(request); return { id: 'ef12345678' }; }
        return { config: 'server-generated' };
      },
      sstpPublicIp: () => true, validateInterfaceName: value => value,
      connectProvisionedTunnel: async () => {}, readAgentServers: async () => {},
      showTab() {}, loadInterfacePanel: async () => {}, showRelayToast() {},
    });
    const inventory = await provisioning.loadTunnelAddresses(draft, server.id);
    assert.equal(inventory.available, 2);
    if (!selected) {
      await assert.rejects(provisioning.createTunnel(draft, { address: selected }, () => {}), /آدرس خروجی/);
      assert.equal(requests.length, 0);
    } else {
      assert.equal(await provisioning.createTunnel(draft, { address: selected }, () => {}), true);
    }
  }
  assert.deepEqual(requests.map(row => [row.parent_id, row.address, row.interface, row.endpoint]), [
    [parent.id, '203.0.113.9', 'eth0', undefined],
    [parent.id, '203.0.113.10', 'eth1', undefined],
  ]);
});

test('an existing active server peer can attach to the router without creating another peer', async () => {
  const parentId = 'ef12345678';
  const peer = { id: 'ef87654321', protocol: 'wireguard', kind: 'peer', parent_id: parentId, active: true, dashboard_owned: true };
  const connection = { id: 1, host: 'agent.example', port: 8443 };
  const requests = [];
  const routes = [];
  const provisioning = createTunnelProvisioning({
    live: { agentServers: [connection] },
    sstpSession: () => 'router-session', sstpSessionCurrent: session => session === 'router-session',
    readAgentServers: async () => {},
    agentCall: async (request, target) => {
      assert.equal(target, connection);
      requests.push(request);
      return request.action === 'get' ? peer : { config: 'existing-config' };
    },
    connectProvisionedTunnel: async (draft, result) => routes.push({ draft, result }),
  });
  await provisioning.attachAgentPeer('1', parentId, peer.id);
  assert.deepEqual(requests.map(request => request.action), ['get', 'export']);
  assert.equal(routes[0].draft.targetKind, 'agent-interface');
  assert.equal(routes[0].draft.node, peer);
  await assert.rejects(provisioning.attachAgentPeer('1', 'ef00000000', peer.id), /تعلق ندارد/);
  peer.dashboard_owned = false;
  await assert.rejects(provisioning.attachAgentPeer('1', parentId, peer.id), /فقط Peerهای ساخته‌شده/);
  assert.equal(requests.at(-1).action, 'get');
  assert.equal(routes.length, 1);
});

test('peer retry resumes only its matching dedicated interface and preserves unrelated interfaces', async () => {
  const config = { settings: { 'private-key': key }, addresses: [{ address: '10.245.0.2/32', path: '/ip/address' }],
    dns: ['1.1.1.1'], peer: { 'public-key': otherKey, 'allowed-address': '0.0.0.0/0' } };
  const draft = { protocol: 'wireguard', targetKind: 'agent-interface', targetId: 'efparent01', session: 1,
    node: { id: 'ef12345678', address: '203.0.113.9', label: '203.0.113.9' },
    connection: { id: 'server-a', host: 'agent.example', port: 8443 } };
  const name = 'ef12345678';
  const tag = 'Exitflow WireGuard interface ' + JSON.stringify({ serverPeerId: draft.node.id });
  const candidate = { '.id': '*A', name, comment: tag, 'private-key': key };
  const applied = [];
  async function connect(rows) {
    const lists = { [wg]: rows.interfaces, [wg + '/peers']: rows.peers, '/ip/address': rows.addresses };
    const connection = createTunnelConnection({ live: { wireguardPath: wg, wireguardPeersPath: wg + '/peers',
      newWireguardInterfaceTag: 'Exitflow WireGuard interface' }, sstpSessionCurrent: () => true,
      sstpList: async (_session, path) => structuredClone(lists[path.split('?')[0]] || []),
      parseExitConfig: () => config, applyExitConfig: async (...args) => applied.push(args),
      ensurePeerDataPath: async () => {} });
    await connection.connectProvisionedTunnel(draft, { config: 'server-generated' });
  }
  await connect({ interfaces: [candidate], peers: [{ '.id': '*B', interface: name, 'public-key': otherKey }],
    addresses: [{ '.id': '*C', interface: name, address: '10.245.0.2/32' }] });
  assert.equal(applied.length, 1);
  assert.equal(applied[0][2]['.id'], candidate['.id']);
  assert.equal(applied[0][3], false);

  await assert.rejects(connect({ interfaces: [{ ...candidate, comment: '' }], peers: [], addresses: [] }), /نام اینترفیس/);
  await assert.rejects(connect({ interfaces: [candidate], peers: [{ interface: name, 'public-key': key }], addresses: [] }), /مطابقت ندارد/);
  assert.equal(applied.length, 1, 'Unrelated RouterOS resources are never repurposed');
});

test('pending server parents cannot offer outbound peer allocation', async () => {
  const server = { id: 1 };
  const parent = { id: 'ef12345678', activation_pending: true };
  const draft = { protocol: 'wireguard', session: 1, target: parent, targetId: parent.id, targetKind: 'agent-interface' };
  const live = { tunnelDraft: draft, tunnelInventoryRequest: 0, agentServers: [server] };
  const provisioning = createTunnelProvisioning({ live, sstpSessionCurrent: () => true,
    agentCall: async () => ({ create_options: ['request_id', 'dashboard_owner'], server_interfaces: [parent], peer_slots: [] }) });
  await assert.rejects(provisioning.loadTunnelAddresses(draft, server.id), /still being provisioned/);
  assert.equal(draft.connection, null, 'Creation stays unavailable until its parent is provisioned');
});

test('interface snapshots retain node links and classify node-only peers separately', () => {
  const runtime = { monitoring: true, clientConnectionGeneration: 1, interfaceRows: [{ '.id': '*A', name: 'managed-peer',
    comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'ef12345678' },
      serverPeerId: 'ef12345678', serverParentExitId: 'efparent01' }) },
    { '.id': '*B', name: 'node-peer', comment: 'Exitflow WireGuard interface ' + JSON.stringify({
      serverExit: { id: 'ef87654321', parent_id: 'efparent01' }, serverParentExitId: 'efparent01', peerAllowedMode: 'node' }) },
    { '.id': '*C', name: 'server-node', comment: 'Exitflow WireGuard interface ' + JSON.stringify({ serverExit: { id: 'efparent01' } }) }],
    wgCatalog: [], interfacePingRecord: () => null, peerTests: new Map(), interfacePings: new Map(),
    peerTrafficTests: new Map(), ifaceModemPolicy: { byIface: new Map() },
    newWireguardInterfaceTag: 'Exitflow WireGuard interface', upstreamInterfaceTag: 'Exitflow WireGuard uplink',
    interfaceDnsByName: new Map(), interfacePublicIps: new Map(), ifaceModems: [], mullvadUpstream: '',
    isNewWireguardInterface: () => true, modemKey: () => '', modemDisplayName: () => '', ifaceModemNote: () => '',
    consoleDnsRecentlyUsed: () => false, interfacePingText: () => '—' };
  interfacesSnapshot(runtime);
  const cards = runtime.interfacesSnapshot().cards;
  const card = cards[0];
  assert.equal(card.serverExitId, 'ef12345678');
  assert.equal(card.serverPeerId, 'ef12345678');
  assert.equal(card.serverParentExitId, 'efparent01');
  assert.equal(card.nodeOnlyPeer, false);
  assert.equal(cards[1].nodeOnlyPeer, true);
  assert.equal(cards[2].serverNode, true);
});


test('adding a modem probes on its bridge without changing DHCP or existing addresses', async () => {
  const { chrCidr } = createDiscovery({ isIpv4 });
  const calls = [];
  const existing = { '.id': '*1', interface: 'bridge1', address: '192.168.10.2/24' };
  const ctx = {
    chrCidr, discoverModems: () => [], dashboardHost: () => '', isDashboardAddress: () => false,
    isTrue: value => value === true, asList: value => value, setChrDhcpStatus() {},
    modemRecord: (gateway, iface, address) => ({ gateway, iface, address }),
    ensureModemPath: async (...args) => { calls.push(args); },
    captureNetworkSession: () => ({ assertCurrent() {} }),
    apiList: async path => {
      if (path.startsWith('/interface/bridge/port?')) return [{ interface: 'ether2', bridge: 'bridge1' }];
      if (path.startsWith('/interface?')) return [{ name: 'ether2', type: 'ether' }];
      if (path.startsWith('/ip/address?')) return [existing];
      throw new Error('Unexpected read: ' + path);
    },
    apiFetch: async (path, method, fields) => {
      calls.push([path, method, fields]);
      return [{ received: '1' }];
    },
  };
  await createProbe(ctx).detectNewModem({ allAddresses: [existing] }, '192.168.10.1/24');
  assert.deepEqual(calls, [
    ['/ping', 'POST', { address: '192.168.10.1', interface: 'bridge1', count: '1', 'src-address': '192.168.10.2' }],
    [{ gateway: '192.168.10.1', iface: 'bridge1', address: '192.168.10.2/24' }, { preserveDefault: true }],
  ]);
});

test('a new modem route cannot replace a configured default or reuse a conflicting table', async () => {
  const writes = [];
  const routes = [{ 'dst-address': '0.0.0.0/0', 'routing-table': 'main', active: 'false' }];
  const modem = { gateway: '192.168.2.1', iface: 'ether2', chrAddress: '192.168.2.2' };
  const lan = createLan({
    modemTableName: () => 'ef-modem', isTrue: value => value === 'true',
    apiList: async path => path.startsWith('/routing/table') ? [{ name: 'ef-modem' }] : routes,
    apiFetch: async (...args) => { writes.push(args); },
  });
  await lan.ensureModemPath(modem, { preserveDefault: true });
  assert.equal(writes.length, 1);
  assert.equal(writes[0][2]['routing-table'], 'ef-modem');
  assert.equal(writes[0][2].gateway, '192.168.2.1%ether2');
  routes.push({ ...writes[0][2], gateway: '192.168.2.1%ether1' });
  await assert.rejects(() => lan.ensureModemPath(modem, { preserveDefault: true }), /گیت‌وی/);
  assert.equal(writes.length, 1);
});


test('modem discovery skips unusable gateways and probes distinct candidates concurrently', async () => {
  const started = [];
  const finish = [];
  const { probeModemGateways } = createDiscovery({
    ipOnly, isIpv4, isTrue, normPrefix,
    apiFetch: async (path, method, body, timeout) => {
      assert.equal(path, '/ping');
      assert.equal(method, 'POST');
      assert.equal(timeout, 2500);
      started.push(body.address);
      await new Promise(resolve => finish.push(resolve));
    },
    apiList: async () => [],
  });
  const route = gateway => ({ 'dst-address': '0.0.0.0/0', gateway, active: 'false' });
  const pending = probeModemGateways({
    routes: ['192.168.9.1%ether9', '192.168.3.1%ether1', '192.168.1.1%ether1',
      '192.168.1.1%ether1', '192.168.2.1%ether2'].map(route),
    eligible: new Set(['ether1', 'ether2']),
    running: new Map(),
    addresses: [{ interface: 'ether1', address: '192.168.1.2/24' },
      { interface: 'ether2', address: '192.168.2.2/24' }],
    arp: [],
  });
  for (const resolve of finish) resolve();
  assert.deepEqual(started, ['192.168.1.1', '192.168.2.1']);
  await pending;
});


test('Peer modem reconciliation repairs only the requested interface and keeps other policies', async () => {
  const other = { '.id': '*1', chain: 'output', action: 'mark-routing', comment: 'modem other' };
  const writes = [];
  const modem = { gateway: '192.168.1.1', iface: 'ether1', mainDefault: true };
  const policy = { fallback: '', mine: [], byIface: new Map() };
  const runtime = {
    IFACE_MODEM_RULE: 'modem ', modemTableName: () => 'wan1',
    interfaceRequests: () => ({
      apiList: async () => [other], apiFetch: async (...args) => { writes.push(args); },
      deleteById: async () => assert.fail('Unexpected deletion'),
    }),
    ensureModemEgress: async value => assert.equal(value, modem),
    restartAfterModemChange: async iface => assert.equal(iface.name, 'target'),
    readIfaceModemPolicy: async () => policy, ifaceModems: [modem],
    readUplinks: async () => [[{ '.id': '*2', name: 'target', 'listen-port': '55555' },
      { '.id': '*3', name: 'other', 'listen-port': '55556' }]],
  };
  modemSelection(runtime);
  modemReconciliation(runtime);
  await runtime.applyProvisionedPeerModem('target', {});
  assert.equal(writes.length, 1);
  assert.equal(writes[0][2]['src-port'], '55555');
  assert.equal(writes[0][2]['new-routing-mark'], 'wan1');
});

test('modem NAT moves before generic masquerade by internal ID and stays there on retry', async () => {
  const writes = [];
  const modem = { gateway: '192.168.1.1', iface: 'ether1', chrAddress: '192.168.1.2' };
  const cache = {
    routes: [{ 'routing-table': 'wan', 'dst-address': '0.0.0.0/0', gateway: '192.168.1.1%ether1', 'pref-src': modem.chrAddress }],
    rules: [{ '.id': '*1', action: 'lookup', table: 'wan', 'routing-mark': 'wan', comment: 'Exitflow iface modem mark: wan' }],
    nats: [{ '.id': '*4', chain: 'srcnat', action: 'src-nat', 'src-port': '49154', comment: 'Exitflow iface modem: WireGuard SNAT peer' },
      { '.id': '*2', chain: 'srcnat', action: 'masquerade' },
      { '.id': '*3', chain: 'srcnat', action: 'src-nat', 'out-interface': 'ether1', 'routing-mark': 'wan',
        'to-addresses': modem.chrAddress, comment: 'Exitflow modem egress: 192.168.1.1' }],
  };
  const runtime = {
    IFACE_MODEM_RULE: 'Exitflow iface modem: ', ensureFibTable: async () => {}, modemTableName: () => 'wan', parseRouteGateway: () => modem,
    interfaceRequests: () => ({ apiFetch: async (...args) => { writes.push(args); } }),
  };
  modemEgress(runtime);
  await runtime.ensureModemEgress(modem, cache, {});
  await runtime.ensureModemEgress(modem, cache, {});
  assert.deepEqual(writes, [['/ip/firewall/nat/move', 'POST', { numbers: '*3', destination: '*2' }]]);
});


for (const separatePorts of [false, true]) test(`modem switch clears only matching UDP flows (${separatePorts ? 'separate' : 'embedded'} ports)`, async () => {
  const reads = [];
  const writes = [];
  const peer = { interface: 'a', 'current-endpoint-address': '198.51.100.1', 'current-endpoint-port': '51820' };
  const flow = { '.id': '*A', protocol: 'udp', 'src-address': '192.168.1.2:55555', 'dst-address': '198.51.100.1:51820' };
  const runtime = {
    wireguardPeersPath: '/peers', isUdpProtocol: value => value === 'udp', assertInterfaceSession() {},
    interfaceRequests: () => ({
      apiList: async path => {
        reads.push(path);
        if (path.startsWith('/peers?')) return writes.length ? [] : [peer];
        if (path.startsWith('/ip/address?')) return [{ address: '192.168.1.2/24' }];
        const rows = [flow,
          { ...flow, '.id': '*B', 'dst-address': '198.51.100.1:443' },
          { ...flow, '.id': '*C', protocol: 'tcp' },
          { ...flow, '.id': '*D', 'src-address': '10.48.0.2:55555' },
          { ...flow, '.id': '*E', 'src-address': '192.168.1.2:55557' },
          { ...flow, '.id': '*F', 'dst-address': '198.51.100.2:51820' },
          { ...flow, '.id': '*G', 'src-address': '192.168.2.254:55555' },
        ];
        if (!separatePorts) return rows;
        assert.match(path, /src-port/);
        assert.match(path, /dst-port/);
        return rows.map(row => {
          const [source, sourcePort] = row['src-address'].split(':');
          const [destination, destinationPort] = row['dst-address'].split(':');
          return { ...row, 'src-address': source, 'src-port': sourcePort,
            'dst-address': destination, 'dst-port': destinationPort };
        });
      },
      apiFetch: async (path, method, body) => { writes.push([path, method, body]); },
      deleteById: async (path, id) => { writes.push([path, 'DELETE', id]); },
    }),
  };
  restart(runtime);
  assert.deepEqual(await runtime.restartAfterModemChanges([
    { iface: { '.id': '*1', name: 'a', 'listen-port': '55555' }, retiredSource: '192.168.2.254' },
    { iface: { '.id': '*2', name: 'b', 'listen-port': '55556' } },
  ], {}), []);
  assert.equal(reads.filter(path => path.startsWith('/ip/firewall/connection?')).length, 1);
  assert.deepEqual(writes.filter(([, method]) => method === 'DELETE'), [['/ip/firewall/connection', 'DELETE', '*A'], ['/ip/firewall/connection', 'DELETE', '*G']]);
  assert.deepEqual(writes.slice(-2).map(([, , body]) => body.disabled), ['false', 'false']);
});


test('Peer default modem follows the unique active main WAN and respects explicit overrides', () => {
  const preferred = { gateway: '192.168.1.1', iface: 'ether1', mainDefault: true, mainDefaultDistance: 1 };
  const alternate = { gateway: '192.168.2.1', iface: 'ether2', mainDefault: true, mainDefaultDistance: 5 };
  const policy = { fallback: '', byIface: new Map([['manual', '192.168.2.1%ether2']]) };
  const runtime = { ifaceModems: [alternate, preferred], ifaceModemPolicy: policy, SMART_MODEM_PREFIX: 'smart:' };
  modemSelection(runtime);
  assert.equal(runtime.resolvedIfaceModem('auto').modem, preferred);
  assert.equal(runtime.resolvedIfaceModem('manual').modem, alternate);
  alternate.mainDefaultDistance = 1;
  assert.equal(runtime.resolvedIfaceModem('auto').modem, null);
  policy.fallback = '192.168.2.1%ether2';
  assert.equal(runtime.resolvedIfaceModem('auto').modem, alternate);
});


test('scoped modem rebuild replaces a stale owned matcher and removes only orphaned managed rules', async () => {
  const scoped = { '.id': '*1', chain: 'output', action: 'mark-routing', comment: 'modem target', 'dst-port': '9999' };
  const orphan = { ...scoped, '.id': '*2', comment: 'modem deleted' };
  const foreign = { ...scoped, '.id': '*3', comment: 'user-owned', action: 'mark-packet' };
  const writes = [], removals = [];
  const modem = { gateway: '192.168.1.1', iface: 'ether1', mainDefault: true };
  const runtime = {
    IFACE_MODEM_RULE: 'modem ', modemTableName: () => 'wan1', isUdpProtocol: value => value === 'udp', ensureModemEgress: async () => {},
    ifaceModems: [modem], ifaceModemPolicy: { fallback: '', byIface: new Map() },
    interfaceRequests: () => ({
      apiList: async () => [scoped, orphan, foreign],
      apiFetch: async (...args) => { writes.push(args); },
      deleteById: async (_path, id) => { removals.push(id); },
    }),
  };
  modemSelection(runtime);
  modemReconciliation(runtime);
  assert.equal(await runtime.reconcileIfaceModems([{ '.id': '*4', name: 'target', 'listen-port': '55555' }],
    { targetName: 'target', updateDefault: false }, {}), true);
  assert.equal(writes[0][1], 'PUT');
  assert.equal(writes[0][2]['dst-port'], undefined);
  assert.deepEqual(removals, ['*1', '*2']);
});


test('factory reset requires confirmation and resets the dashboard before posting to RouterOS', async t => {
  const events = [];
  let confirm = false;
  let generation = 1;
  let session;
  const localStorage = {
    'mullvadDash.routerIp': '192.168.10.1', 'mullvadDash.username': 'admin',
    'mullvadDash.password': 'test', 'mullvadDash.showWired': '0', other: 'preserve',
  };
  Object.defineProperties(localStorage, {
    getItem: { value: key => localStorage[key] },
    removeItem: { value: key => delete localStorage[key] },
  });
  const globals = { window: new EventTarget(), localStorage,
    document: { body: { classList: { toggle() {}, remove() {} } } },
    fetch: async (url, options) => {
      events.push('router');
      assert.equal(url, 'http://192.168.10.1/rest/system/reset-configuration');
      assert.equal(options.method, 'POST');
      assert.equal(localStorage['mullvadDash.showWired'], undefined);
      return new Response('{}');
    },
  };
  for (const [key, value] of Object.entries(globals)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { configurable: true, value });
    t.after(() => original ? Object.defineProperty(globalThis, key, original) : delete globalThis[key]);
  }
  session = createSessionRuntime({
    getGeneration: () => generation, isBusy: () => false, setBusy() {}, stopMonitoring() {},
    forceLogout: message => { generation++; session.clearSession(message); },
    confirmFactoryReset: async () => confirm,
    resetDashboardStorage: async () => { events.push('dashboard'); },
  });
  session.loadSavedLogin();
  session.setAuthUi(true);
  await session.factoryReset();
  assert.deepEqual(events, []);
  confirm = true;
  await session.factoryReset();
  assert.deepEqual(events, ['dashboard', 'router']);
  assert.equal(session.getSnapshot().authenticated, false);
  assert.equal(localStorage.other, 'preserve');
});


test('a shared Ethernet modem gets the WireGuard routing mark before a terminating output rule', async () => {
  const modem = { gateway: '192.168.1.1', iface: 'ether1', chrAddress: '192.168.1.254' };
  const existing = { '.id': '*1', chain: 'output', action: 'accept', comment: 'accept WAN traffic' };
  const rows = [existing];
  const calls = [];
  const nat = [];
  const runtime = {
    IFACE_MODEM_RULE: 'modem ', modemTableName: () => 'wan1', isUdpProtocol: value => value === 'udp',
    ifaceModems: [modem], ifaceModemPolicy: { fallback: '192.168.1.1%ether1', byIface: new Map() },
    ensureOwnedRouterRow: async (path, comment, fields) => { nat.push([path, comment, fields]); return true; },
    ensureModemEgress: async selected => assert.equal(selected.chrAddress, '192.168.1.254'),
    interfaceRequests: () => ({
      apiList: async () => [...rows],
      apiFetch: async (path, method, fields) => {
        calls.push([path, method, fields]);
        if (method === 'PUT') rows.push({ ...fields, '.id': '*2' });
        if (path.endsWith('/move')) rows.unshift(rows.pop());
      },
    }),
  };
  modemSelection(runtime);
  modemReconciliation(runtime);
  await runtime.reconcileIfaceModems([{ '.id': '*3', name: 'target', 'listen-port': '55555' }],
    { targetName: 'target', updateDefault: false }, {});
  assert.equal(rows[0]['new-routing-mark'], 'wan1');
  assert.equal(rows[0]['src-port'], '55555');
  assert.equal(rows[1], existing);
  assert.deepEqual(nat, [['/ip/firewall/nat', 'modem WireGuard SNAT target', {
    chain: 'srcnat', action: 'src-nat', protocol: 'udp', 'src-port': '55555',
    'out-interface': 'ether1', 'to-addresses': '192.168.1.254',
  }]]);
  assert.deepEqual(calls[1], ['/ip/firewall/mangle/move', 'POST', { numbers: '*2', destination: '*1' }]);
});


test('adding a modem syncs only its gateway rules and preserves existing rules during partial discovery', async () => {
  const second = { gateway: '192.168.2.1', iface: 'ether1', chrAddress: '192.168.2.254' };
  const writes = [];
  const reads = [];
  const routing = createRouting({
    lanCidrOf: () => ({ subnet: '10.48.0.0/16', contains: () => false }),
    lanServer: () => ({}), isTrue, ipOnly,
    discoverModems: () => [second],
    modemKey: modem => modem.gateway + '%' + modem.iface,
    ensureFibTable: async () => {},
    ensureOwnedRouterRow: async (path, comment) => { writes.push([path, comment]); return false; },
    apiList: async path => { reads.push(path); return []; },
    deleteById: async () => assert.fail('Existing gateway rules must not be deleted on add'),
  });
  await routing.syncModemGatewayAccess({ routerIps: [], routes: [], nat: [] }, false, second.gateway);
  assert.equal(writes.length, 3);
  assert.ok(writes.every(([, comment]) => comment.endsWith(second.gateway)));
  assert.equal(reads.length, 1, 'No stale rule scan or global connection flush');
});

test('modem probes wait for the selected gateway FIB route, then clean up only probe resources', async () => {
  const modem = { gateway: '192.168.2.1', iface: 'ether1', chrAddress: '192.168.2.254' };
  const writes = [];
  const cleanup = [];
  let table;
  let checks = 0;

  const session = { isCurrent: () => true, assertCurrent() {}, cleanup: async (path, method) => cleanup.push([path, method]) };
  const routing = createRouting({
    store: { activeModemPingSources: new Set(), chrDhcpState: {} },
    live: { monitoring: true, clientConnectionGeneration: 1 },
    connection: { base: 'router' }, isTrue, isIpv4, asList, assertId,
    asId: row => row['.id'], captureNetworkSession: () => session,
    summarizePing: () => ({ received: writes.length > 1 ? 1 : 0 }),
    apiFetch: async (path, method, fields) => {
      if (path === '/routing/table') {
        table = fields.name;
        return { '.id': '*1' };
      }
      if (path === '/ip/route') {
        assert.equal(fields.gateway, '192.168.2.1%ether1');
        return { '.id': '*2' };
      }
      if (path.startsWith('/ip/route?')) {
        checks++;
        return [{ comment: table, active: checks > 1, 'immediate-gw': '192.168.2.1%ether1' }];
      }
      if (path.startsWith('/ip/firewall/mangle?')) return [];
      writes.push([path, method, fields]);
      return [{ address: '8.8.8.8', loss: '0%' }];
    },
  });
  const ping = await routing.pingModemInternet(modem, true);
  assert.equal(ping.received, 1);
  assert.equal(ping.sent, 2);
  assert.equal(checks, 2);
  const expected = ['/ping', 'POST', {
    count: '1',
    address: '8.8.8.8', 'src-address': '192.168.2.254', 'routing-table': table,
  }];
  assert.deepEqual(writes, [expected, expected]);
  assert.deepEqual(cleanup, [['/ip/route/*2', 'DELETE'], ['/routing/table/*1', 'DELETE']]);
});

test('modem power toggles only managed routes matching its gateway on shared Ethernet', async () => {
  const modem = { gateway: '192.168.1.1', iface: 'ether1', disabled: false };
  const shared = { '.id': '*3', 'dst-address': '0.0.0.0/0', gateway: '192.168.2.1%ether1', 'routing-table': 'wan2' };
  const routes = [
    { ...shared, '.id': '*1', gateway: '192.168.1.1%ether1', 'routing-table': 'wan1', comment: 'Exitflow iface modem: 192.168.1.1' },
    { ...shared, '.id': '*2', gateway: '192.168.1.1%ether1', 'routing-table': 'main', comment: 'Internet via modem' },
    shared,
  ];
  const writes = [];
  const routing = createRouting({
    discoverModems: () => [modem], modemByKey: () => modem, modemKey: value => value.gateway + '%' + value.iface,
    modemTableName: () => 'wan1', modemDisplayName: () => 'UTEL', parseRouteGateway: row => {
      const [gateway, iface] = row.gateway.split('%');
      return { gateway, iface };
    },
    normPrefix, isTrue, assertId, confirmPanel: async () => true,
    apiFetch: async (path, method, fields) => {
      writes.push([path, method, fields.disabled]);
      Object.assign(routes.find(row => path.endsWith(row['.id'])), fields);
    },
  });
  await routing.toggleModem({ routes }, modem);
  modem.disabled = true;
  await routing.toggleModem({ routes }, modem);
  assert.deepEqual(writes, [
    ['/ip/route/*1', 'PATCH', 'yes'], ['/ip/route/*2', 'PATCH', 'yes'],
    ['/ip/route/*1', 'PATCH', 'no'], ['/ip/route/*2', 'PATCH', 'no']
  ]);
  assert.equal(shared.disabled, undefined);
});

test('adding a modem with an overlapping WAN subnet is rejected before touching RouterOS', async () => {
  const { chrCidr } = createDiscovery({ isIpv4 });
  const probe = createProbe({
    chrCidr,
    discoverModems: () => [{ gateway: '192.168.1.1', cidr: chrCidr('192.168.1.254/16') }],
    apiList: async () => assert.fail('Overlapping subnet must be rejected before querying RouterOS'),
  });
  await assert.rejects(() => probe.detectNewModem({}, '192.168.2.1/24'), /هم‌پوشانی/);
});

test('global modem rebuild restores WireGuard and explicit client egress without rewriting the main route', async () => {
  const active = { gateway: '192.168.1.1', iface: 'ether1' };
  const paused = { gateway: '192.168.2.1', iface: 'ether1', disabled: true };
  const modemKey = modem => modem.gateway + '%' + modem.iface;
  const policy = { fallback: modemKey(active) };
  const iface = { name: 'ef00000001' };
  const calls = [];
  const routing = createRouting({
    live: { CLIENT_MODEM_PREFIX: 'via-' }, modemKey, ipOnly, isIpv4, isTrue,
    discoverModems: () => [active, paused],
    readUplinks: async () => [[iface, { name: 'mv-wg-de01' }]],
    readIfaceModemPolicy: async () => policy,
    apiList: async () => [{ list: 'via-' + modemKey(active), address: '10.0.0.5' }],
    ensureModemEgress: async modem => calls.push(['egress', modem]),
    lanCidrOf: () => null,
    reconcileIfaceModems: async (_interfaces, options) => {
      assert.deepEqual(options, { updateDefault: false, modems: [active], policy, egressPrepared: true });
      calls.push(['wireguard']);
    },
    ensureClientModemPath: async (list, modem) => calls.push(['client', list, modem]),
    flushClientConnections: async ips => calls.push(['flush', [...ips]]),
    resolvedIfaceModem: () => ({ modem: active }),
    restartAfterModemChanges: async changes => { calls.push(['restart', changes]); return []; },
  });
  await routing.rebuildModemRules({});
  assert.deepEqual(calls, [
    ['egress', active], ['wireguard'], ['client', 'via-' + modemKey(active), active],
    ['flush', ['10.0.0.5']], ['restart', [{ iface }]]
  ]);
});

test('adding a secondary modem rolls back its address if the previously reachable WAN stops responding', async () => {
  const { chrCidr, chrFormatIp } = createDiscovery({ isIpv4 });
  const primary = { mainDefault: true, gateway: '192.168.1.1', iface: 'ether1',
    chrAddress: '192.168.1.254', cidr: chrCidr('192.168.1.254/24') };
  const writes = [];
  let checks = 0;
  const probe = createProbe({
    chrCidr, chrFormatIp, isTrue, ipOnly, assertId, asId: row => row['.id'], asList,
    discoverModems: () => [primary], dashboardHost: () => '', isDashboardAddress: () => false,
    setChrDhcpStatus() {}, captureNetworkSession: () => ({ assertCurrent() {} }),
    cleanupContext: () => ({ deleteById: async (...args) => { writes.push(['DELETE', ...args]); } }),
    pingModemInternet: async modem => {
      assert.equal(modem, primary);
      return { received: checks++ === 0 ? 1 : 0 };
    },
    ensureModemPath: async () => assert.fail('The dedicated route must not be installed after the incumbent fails'),
    apiList: async path => path.startsWith('/interface?') ? [{ name: 'ether1', type: 'ether' }] : [],
    apiFetch: async (path, method, fields) => {
      if (path === '/ping') return [{ received: fields['arp-ping'] ? '0' : '1' }];
      writes.push([method, path, fields.address]);
      return { '.id': '*1' };
    },
  });
  await assert.rejects(() => probe.detectNewModem({ allAddresses: [] }, '192.168.2.1/24'), /مسیر مودم قبلی/);
  assert.deepEqual(writes, [['PUT', '/ip/address', '192.168.2.254/24'], ['DELETE', '/ip/address', '*1']]);
});

test('main bootstrap is shared, migrates on reconciliation and respects an existing main route', async () => {
  const { syncEndpointRoutes } = await import('../frontend/src/features/interfaces/endpoint-routes.js');
  const ip = '5.160.110.154';
  const peers = ['a', 'b'].map(iface => ({ interface: iface, 'endpoint-address': ip }));
  const modems = [1, 2].map(n => ({ iface: 'ether1', gateway: '192.168.' + n + '.1', chrAddress: '192.168.' + n + '.254' }));
  const routes = [];
  const runtime = {
    resolvedIfaceModem: name => ({ modem: modems[name === 'a' ? 0 : 1] }),
    prefixContainsIp: prefix => prefix === '0.0.0.0/0',
    interfaceRequests: () => ({
      apiList: async path => path.startsWith('/interface/') ? peers : routes,
      apiFetch: async (path, method, fields) => {
        if (method === 'PUT') routes.push({ ...fields, '.id': '*1', active: 'true' });
        else Object.assign(routes.find(row => path.endsWith(row['.id'])), fields);
      },
      deleteById: async (_, id) => routes.splice(routes.findIndex(row => row['.id'] === id), 1),
    }),
  };
  const sync = () => syncEndpointRoutes(runtime, {}, modems, {});
  await sync();
  assert.equal(routes.length, 1);
  assert.equal(routes[0]['dst-address'], ip + '/32');
  const originalGateway = routes[0].gateway;
  peers.pop();
  await sync();
  assert.equal(routes[0].gateway, originalGateway);
  routes[0].active = 'false';
  await sync();
  assert.notEqual(routes[0].gateway, originalGateway);
  routes.push({ '.id': '*2', 'routing-table': 'main', 'dst-address': '0.0.0.0/0', active: 'true' });
  await sync();
  assert.deepEqual(routes.map(row => row['.id']), ['*2']);
});

test('first peer resolves a sole modem before main default exists and explicit peers keep separate uplinks', () => {
  const first = { gateway: '192.168.2.1', iface: 'ether1' };
  const second = { gateway: '192.168.1.1', iface: 'ether1' };
  const runtime = { ifaceModems: [first], ifaceModemPolicy: { fallback: '', byIface: new Map() }, SMART_MODEM_PREFIX: 'smart:' };
  modemSelection(runtime);
  assert.equal(runtime.resolvedIfaceModem('a').modem, first);
  first.mainDefault = true;
  runtime.ifaceModems.push(second);
  runtime.ifaceModemPolicy.byIface.set('b', runtime.modemKey(second));
  assert.equal(runtime.resolvedIfaceModem('a').modem, first);
  assert.equal(runtime.resolvedIfaceModem('b').modem, second);
});

test('provision refreshes an explicitly selected second modem missing from cache even with a working default', async () => {
  const first = { gateway: '192.168.2.1', iface: 'ether1', mainDefault: true };
  const second = { gateway: '192.168.1.1', iface: 'ether1' };
  const policy = { byIface: new Map([['b', '192.168.1.1%ether1']]) };
  const runtime = { ifaceModems: [first], SMART_MODEM_PREFIX: 'smart:', readIfaceModemPolicy: async () => policy,
    readIfaceModems: async () => [first, second], readUplinks: async () => [[{ name: 'b', 'listen-port': '49153' }]] };
  modemSelection(runtime);
  modemReconciliation(runtime);
  runtime.reconcileIfaceModems = async (_, options) => {
    assert.equal(runtime.resolvedIfaceModem('b', options.modems, options.policy).modem, second);
  };
  await runtime.applyProvisionedPeerModem('b', {});
});

test('removing a modem on shared Ethernet preserves the surviving DHCP SNAT and reconciles peers', async () => {
  const removed = { gateway: '192.168.2.1', iface: 'ether1', chrAddress: '192.168.2.254', subnet: '192.168.2.0/24' };
  const survivor = { ...removed, gateway: '192.168.1.1', chrAddress: '192.168.1.254' };
  const deleted = [];
  const refreshed = { modems: [survivor] };
  const actions = [];
  const rows = {
    '/ip/firewall/mangle': [
      { '.id': '*owned', comment: 'Exitflow client modem mark 192.168.2.1', 'src-address-list': 'ef-client-modem:192.168.2.1' },
      { '.id': '*other', comment: 'Exitflow client modem mark 192.168.1.1' },
    ],
    '/ip/firewall/address-list': [{ '.id': '*disabled', list: 'ef-client-modem:192.168.2.1', address: '10.48.0.2', disabled: 'yes' }],
    '/routing/table': [{ '.id': '*table', name: removed.gateway }],
  };
  const service = createLeases({
    isTrue: value => value === 'yes', isIpv4, ipOnly,
    flushClientConnections: ips => assert.deepEqual([...ips], ['10.48.0.2']),
    store: { modemNameRows: new Map() }, live: { CLIENT_MODEM_PREFIX: 'ef-client-modem:' }, discoverModems: state => state.modems,
    captureNetworkSession: () => ({ list: async path => rows[path.split('?')[0]] || [], remove: async (path, id) => {
      deleted.push(id);
      if (rows[path]) rows[path] = rows[path].filter(row => row['.id'] !== id);
    }, assertCurrent() {} }),
    modemDisplayName: m => m.gateway, modemKey: m => m.gateway, modemNameKey: m => m.gateway,
    modemTableName: m => m, modemServerName: m => m, serverForModem: () => null, confirmPanel: async () => true,
    clearDeletedModemPolicy: key => actions.push(key), readChrDhcp: async () => refreshed,
    updateModemInventory() {}, readIfaceModemPolicy: async () => ({}), rebuildModemRules: (state, options) => actions.push([state, options]),
  });
  const nat = [survivor, removed].map(m => ({ '.id': m.gateway, comment: 'Exitflow DHCP Internet: 10.48.0.0/16',
    'out-interface': 'ether1', 'to-addresses': m.chrAddress, 'src-address': '10.48.0.0/16' }));
  await service.deleteModemSetup({ modems: [removed, survivor], nat, leases: [], pools: [], networks: [],
    allAddresses: [], routes: [] }, removed);
  assert.deepEqual(deleted, [removed.gateway, '*owned', '*disabled', '*table']);
  assert.deepEqual(actions, [removed.gateway, [refreshed, { retiredSource: removed.chrAddress }]]);
});

test('modem status needs 15 seconds of consistent observations', () => {
  const online = { status: 'online' };
  assert.deepEqual(stabilizeModemStatus(undefined, 'sampling', 0), { status: 'sampling' });
  assert.deepEqual(stabilizeModemStatus({ status: 'sampling' }, 'online', 1000), online);
  const upload = stabilizeModemStatus(online, 'upload-only', 1000);
  assert.equal(stabilizeModemStatus(upload, 'upload-only', 15999).status, 'online');
  assert.equal(stabilizeModemStatus(upload, 'upload-only', 16000).status, 'upload-only');
  assert.deepEqual(stabilizeModemStatus(upload, 'online', 5000), online);
  assert.deepEqual(stabilizeModemStatus(upload, 'sampling', 17000), online);
});

test('Mullvad relay sockets inherit the selected uplink and preserve explicit overrides', () => {
  const store = createRelayState({});
  store.state.uplinks = ['selected', 'override'];
  store.state.policy.byIface.set('mv-wg-custom', 'override');
  const rows = [
    { name: 'mv-wg-default', 'listen-port': '49152' },
    { name: 'mv-wg-custom', 'listen-port': '49153' },
    { name: 'selected', 'listen-port': '49154' },
  ];
  assert.deepEqual([...store.plan(rows, 'selected').wanted].map(([name, item]) => [name, item.uplink]),
    [['mv-wg-default', 'selected'], ['mv-wg-custom', 'override']]);
  assert.deepEqual([...store.plan(rows).wanted.keys()], ['mv-wg-custom']);
  store.state.policy.byIface.set('mv-wg-default', 'smart:override');
  assert.equal(store.plan(rows, 'selected').wanted.get('mv-wg-default').uplink, 'override');
  store.state.uplinks = ['selected'];
  assert.equal(store.plan(rows, 'selected').wanted.get('mv-wg-default').uplink, 'selected');
});

test('client ping uses the router route first and reports ARP separately from ICMP', async () => {
  const calls = [];
  let directlyReachable = true;
  const session = {
    isCurrent: () => true,
    clientPingPath: () => ({ interface: 'bridge', 'src-address': '10.48.0.1' }),
    request: async (path, body) => {
      calls.push([path, body]);
      if (path !== '/ping') return [];
      return [{ sent: '1', received: directlyReachable || body['arp-ping'] ? '1' : '0' }];
    },
  };
  const signal = new AbortController().signal;
  assert.equal((await clientPing(session, signal, '10.48.0.2')).summary.received, 1);
  assert.deepEqual(calls, [['/ping', { address: '10.48.0.2', count: '1' }]]);
  directlyReachable = false;
  const result = await clientPing(session, signal, '10.48.0.2');
  assert.equal(result.summary.received, 0);
  assert.equal(result.arpReachable, true);
  assert.equal(calls.at(-1)[1].interface, 'bridge');
});

test('client modem label follows the assigned peer and the Mullvad upstream', () => {
  const runtime = {
    clientModemKey: target => target.startsWith('modem:'),
    isClientRouteTarget: target => ['peer-a', 'mv-wg-relay'].includes(target),
    resolvedMullvadExit: () => 'peer-b',
    resolvedIfaceModem: target => ({ modem: { name: target === 'peer-a' ? 'UTEL #1' : 'UTEL #2' } }),
    modemDisplayName: modem => modem.name,
  };
  assert.equal(clientPeerModem(runtime, 'peer-a'), 'UTEL #1');
  assert.equal(clientPeerModem(runtime, 'mv-wg-relay'), 'UTEL #2');
  runtime.wgCatalog = [{ name: 'peer-a', modemTable: 'wan-two' }];
  runtime.ifaceModems = [{ gateway: '192.168.2.1', name: 'UTEL #2' }];
  runtime.modemTableName = () => 'wan-two';
  assert.equal(clientPeerModem(runtime, 'peer-a'), 'UTEL #2', 'Live router mark wins over saved policy');
  assert.equal(clientPeerModem(runtime, 'modem:direct'), '');
  assert.equal(clientPeerModem(runtime, ''), '');
});

test('Iran bypass uses the actual modem table and follows reassignment without touching the VPN rule', async () => {
  const { createIranPath, IRAN_DESTINATIONS, readIranBypassRules } = await import('../frontend/src/features/devices/iranPath.js');
  const { iranIpv4Prefixes } = await import('../frontend/src/features/devices/iran-prefixes.js');
  const session = { generation: 1 };
  const ip = '10.48.0.200';
  const baseRule = { '.id': '*1', chain: 'prerouting', action: 'mark-routing',
    'src-address-list': 'ef00000001', 'new-routing-mark': 'ef00000001' };
  const mangle = [baseRule];
  const filters = [{ '.id': '*2', chain: 'forward', action: 'fasttrack-connection' }];
  const tables = new Map([
    ['/ip/firewall/mangle', mangle],
    ['/ip/firewall/filter', filters],
    ['/ip/firewall/address-list', iranIpv4Prefixes.slice(1).map(address => ({ list: IRAN_DESTINATIONS, address }))],
    ['/ip/dns/static', [{ name: 'ir', type: 'FWD', 'match-subdomain': 'yes', 'address-list': IRAN_DESTINATIONS }]],
  ]);
  let modem = { gateway: '192.168.2.1', name: 'UTEL #2' };
  const flushed = [];
  let nextId = 3;
  const scriptActions = [];
  const tableName = gateway => 'dhcp-' + gateway.replaceAll('.', '-');
  const router = {
    apiList: async path => tables.get(path.split('?')[0]) || [],
    apiFetch: async (path, method, fields) => {
      if (path === '/system/script') {
        assert.equal(method, 'PUT');
        assert.ok(fields.source.includes('"' + iranIpv4Prefixes[0] + '"'));
        scriptActions.push('stage');
        return { '.id': '*F1' };
      }
      if (path === '/system/script/run') {
        assert.equal(method, 'POST');
        assert.equal(fields.number, '*F1');
        tables.get('/ip/firewall/address-list').push({ list: IRAN_DESTINATIONS, address: iranIpv4Prefixes[0] });
        scriptActions.push('run');
        return;
      }
      assert.equal(method, 'PATCH');
      const [base, id] = [path.slice(0, path.lastIndexOf('/')), path.split('/').at(-1)];
      Object.assign(tables.get(base).find(row => row['.id'] === id), fields);
    },
    deleteById: async (path, id) => {
      if (path === '/system/script') {
        assert.equal(id, '*F1');
        scriptActions.push('remove');
        return;
      }
      const rows = tables.get(path);
      rows.splice(rows.findIndex(row => row['.id'] === id), 1);
    }
  };
  const path = createIranPath({
    resolveModem: target => target === 'ef00000001' ? modem : null,
    assignedTarget: () => 'ef00000001',
    ensureModemEgress: async selected => tableName(selected.gateway),
    ensureOwnedRouterRow: async (path, comment, fields, before) => {
      const rows = tables.get(path);
      const existing = rows.find(row => row.comment === comment);
      if (existing) Object.assign(existing, fields, { disabled: 'no' });
      else rows.splice(rows.findIndex(before), 0, { ...fields, comment, '.id': '*' + (nextId++).toString(16) });
    },
    flush: async value => flushed.push(...[value].flatMap(item => item instanceof Set ? [...item] : [item])),
    modemTableName: tableName, modemName: value => value.name, gatewayTag: 'Exitflow LAN modem gateway: ',
    report: message => assert.fail(message)
  }, { bind: () => router, current: () => true });

  assert.equal(await path.set(ip, true, 'ef00000001', session), 'UTEL #2');
  const rules = readIranBypassRules(mangle);
  const mark = rules.get(ip);
  assert.equal(mangle[0], mark);
  assert.equal(mark['new-routing-mark'], 'dhcp-192-168-2-1');
  assert.equal(mark['src-address'], ip);
  assert.equal(mark['dst-address-list'], IRAN_DESTINATIONS);
  assert.equal(mark.passthrough, 'no');
  assert.equal(filters[2].action, 'fasttrack-connection');

  modem = { gateway: '192.168.1.1', name: 'UTEL #1' };
  await path.reconcile(rules, session);
  assert.equal(mark['new-routing-mark'], 'dhcp-192-168-1-1');
  modem = null;
  await path.reconcile(rules, session);
  assert.equal(mark.disabled, 'yes');
  await path.set(ip, false, 'ef00000001', session);
  assert.deepEqual(mangle, [baseRule]);
  assert.equal(filters.length, 1);
  assert.deepEqual(flushed, [ip, ip, ip, ip]);
  assert.deepEqual(scriptActions, ['stage', 'run', 'remove']);
});

test('Smart DNS plans per-peer policy routing and rejects cross-egress fallback', async () => {
    const { smartDnsRules } = await import('../frontend/src/features/interfaces/smart-dns-rules.js');
    const config = {
        peer: 'efpeer1', veth: 'ef-dns-a', container: '10.78.1.2', gateway: '10.78.1.1',
        addresses: ['172.31.253.1', '172.31.253.2'], eligible: 'ef-dns-eligible'
    };
    const rules = smartDnsRules(config).map(({ rule }) => rule);
    const marks = rules.filter(rule => rule.action === 'mark-routing');
    assert.equal(marks.length, 1);
    assert.equal(marks[0]['new-routing-mark'], 'efpeer1');
    assert.equal(marks[0]['dst-port'], '443');
    assert.equal(marks[0]['in-interface'], 'ef-dns-a');
    assert.ok(rules.some(rule => rule.action === 'drop' && rule['out-interface'] === '!efpeer1'));
    assert.equal(rules.filter(rule => rule.action === 'dst-nat' && rule['dst-port'] === '53').length, 4);
    assert.ok(rules.filter(rule => rule.action === 'dst-nat')
        .every(rule => rule['src-address-list'] === 'ef-dns-eligible'));
    assert.ok(rules.filter(rule => rule.action === 'drop' && rule.protocol === 'udp' && rule['dst-port'] === '443')
        .every(rule => config.addresses.includes(rule['dst-address'])));
    const second = smartDnsRules({ ...config, veth: 'ef-dns-b', peer: 'efpeer2' });
    const firstComments = new Set(rules.map(rule => rule.comment));
    assert.ok(second.every(({ rule }) => !firstComments.has(rule.comment)));
});

test('DNS usage follows each address and expires after its counter stops', () => {
  const runtime = { consoleDnsUse: new Map(), CONSOLE_DNS_USE_MS: 20_000, publishInterfaces() {} };
  dnsModel(runtime);
  runtime.noteConsoleDnsUse(new Map([['172.31.253.1', 500], ['172.31.253.2', 200]]), 1000);
  assert.equal(runtime.consoleDnsRecentlyUsed('172.31.253.1', 1000), false);
  runtime.noteConsoleDnsUse(new Map([['172.31.253.1', 500], ['172.31.253.2', 300]]), 2000);
  assert.equal(runtime.consoleDnsRecentlyUsed('172.31.253.1', 2000), false);
  assert.equal(runtime.consoleDnsRecentlyUsed('172.31.253.2', 2000), true);
  assert.equal(runtime.consoleDnsRecentlyUsed('172.31.253.2', 22000), false);
  runtime.noteConsoleDnsUse(new Map(), 3000);
  assert.equal(runtime.consoleDnsRecentlyUsed('172.31.253.2', 3000), false);
});

test('DNS settings save only the selected peer and preserve its metadata', async () => {
  const f = fixture();
  const tag = f.runtime.newWireguardInterfaceTag;
  const metadata = { serverExit: { id: 'efpeer01', parent_id: 'efparent01' }, peerAddress: '192.0.2.1' };
  let row = { ...iface, comment: tag + ' ' + JSON.stringify(metadata) };
  const writes = [];
  dnsModel(f.runtime);
  const { bridge } = createInterfaceController({
    state: { monitoring: true, clientConnectionGeneration: 1, interfaceRows: [row] },
    hooks: {
      ...f.runtime, isIpv4, assertId, publishInterfaces() {}, showRelayToast() {},
      readToolInterface: async () => row, isManagedWireguardInterface: () => true,
      readConsoleDnsSettings: async () => ({ addresses: ['', ''], created: false, enabled: true }),
      validateConsoleDnsAddresses: async (_row, addresses) => {
        if (addresses.includes('172.31.253.3')) throw new Error('conflict');
        return addresses;
      },
      applySingleInterfaceDns: async config => { writes.push(config.name); },
      apiFetch: async (path, method, fields) => {
        assert.equal(path, wg + '/' + row['.id']);
        assert.equal(method, 'PATCH');
        row = { ...row, ...fields };
      },
    },
  });
  const draft = await bridge.dnsSettings(1, row.name);
  await assert.rejects(bridge.saveDnsSettings(draft.token, { enabled: true, addresses: ['172.31.253.1', '172.31.253.1'] }), /IPv4/);
  await assert.rejects(bridge.saveDnsSettings(draft.token, { enabled: true, addresses: ['172.31.253.1', '172.31.253.3'] }), /conflict/);
  const localDns = { enabled: false, addresses: ['172.31.253.1', '172.31.253.2'] };
  await bridge.saveDnsSettings(draft.token, localDns);
  assert.deepEqual(JSON.parse(row.comment.slice(tag.length + 1)), { ...metadata, localDns });
  assert.deepEqual(writes, [row.name]);
});


test('local DNS skips DHCP pools and keeps modem clients eligible', async () => {
  const listPath = '/ip/firewall/address-list';
  const provisional = fixture({
    '/ip/pool': [{ ranges: '172.31.253.1-172.31.253.10' }],
    [listPath]: [
      { '.id': '*1', list: 'modem:direct', address: '192.168.10.2' },
      { '.id': '*2', list: 'mv-wg-test', address: '192.168.10.3' },
      { '.id': '*3', list: 'ef-vpn-clients', address: '192.168.10.2' },
    ],
  });
  const { runtime, session, tables } = provisional;
  runtime.isClientAddressList = name => ['modem:direct', 'mv-wg-test'].includes(name);
  runtime.clientModemKey = name => name.startsWith('modem:') ? name.slice(6) : '';
  const addresses = await runtime.validateConsoleDnsAddresses(iface, ['', ''], session);
  assert.deepEqual(addresses, ['172.31.253.11', '172.31.253.12']);
  await assert.rejects(runtime.validateConsoleDnsAddresses(iface, ['172.31.253.5', addresses[1]], session), /DHCP/);
  const config = enabled => ({ ...iface, comment: runtime.consoleDnsSettingsComment(
    { ...iface, comment: runtime.newWireguardInterfaceTag }, { enabled, addresses }
  ) });
  const on = (await runtime.ensureConsoleDns([config(true)], session, iface.name)).get(iface.name);
  assert.deepEqual(on.ips, addresses);
  const denied = tables.get(listPath).filter(row => row.list === runtime.CONSOLE_DNS_VPN_LIST && !isTrue(row.disabled));
  assert.deepEqual(denied.map(row => row.address), ['192.168.10.3']);
  const off = (await runtime.ensureConsoleDns([config(false)], session, iface.name)).get(iface.name);
  assert.equal(off.state, 'off');
  assert.equal(tables.get(nat).filter(row => row.chain === 'dstnat').length, 0);
  assert.equal(tables.get('/ip/firewall/raw').filter(row => addresses.includes(row['dst-address'])).length, 4);
  const restored = (await runtime.ensureConsoleDns([config(true)], session, iface.name)).get(iface.name);
  assert.deepEqual(restored.ips, addresses);
  assert.equal(tables.get(nat).filter(row => row.chain === 'dstnat').length, 4);
});

test('Smart DNS install boots one container and migrates both DNS addresses to it', async () => {
  const { register } = await import('../frontend/src/features/interfaces/smart-dns-install.js');
  const f = fixture({
    '/system/resource': [{ 'architecture-name': 'x86_64' }],
    '/tool/fetch': [{ data: 'exitflow-smart-dns-ready' }],
    '/ip/dhcp-server': [{ name: 'exitflow-lan', interface: 'bridge-lan' }],
    '/ip/address': [{ '.id': '*1', address: '192.168.10.1/24', interface: 'bridge-lan' }],
    '/interface/wireguard/peers': [{ interface: iface.name, 'allowed-address': '0.0.0.0/0' }],
  });
  const { runtime, session, tables, calls } = f;
  register(runtime);
  runtime.beforeRequest = (path, method, fields) => {
    if (method === 'PUT' && path === '/container') fields.status = 'stopped';
    if (path === '/container/start' || path === '/container/stop') {
      const row = tables.get('/container').find(item => item['.id'] === fields.numbers);
      row.status = path.endsWith('start') ? 'running' : 'stopped';
    }
  };
  const existing = (await runtime.ensureConsoleDns([iface], session, iface.name)).get(iface.name);
  assert.notEqual(existing.state, 'error');
  const profile = { ...iface, comment: runtime.consoleDnsSettingsComment(
    { ...iface, comment: runtime.newWireguardInterfaceTag },
    { mode: 'smart', enabled: true, addresses: existing.ips }
  ) };
  const sync = async row => (await runtime.ensureConsoleDns([row], session, row.name)).get(row.name);
  const installed = await sync(profile);
  assert.equal(installed.state, 'ready', installed.detail);
  const containerRows = tables.get('/container');
  assert.equal(containerRows.length, 1);
  assert.equal(containerRows[0].status, 'running');
  assert.equal(containerRows[0]['start-on-boot'], 'yes');
  assert.ok(calls.some(call => call.path === '/tool/fetch' && call.body.url.endsWith('/exitflow-smart-dns-amd64.tar')));
  const dnsRedirects = tables.get(nat).filter(row => row.chain === 'dstnat' && row['dst-port'] === '53');
  assert.equal(dnsRedirects.length, 4);
  assert.ok(dnsRedirects.every(row => row['to-addresses'] === '172.30.0.2' && row['in-interface'] === 'bridge-lan'));
  assert.ok(!tables.get(nat).some(row => /^Exitflow dns wg-test(?: secondary)?$/.test(row.comment || '')));
  assert.ok(tables.get('/ip/firewall/filter').some(row => row.action === 'drop' && row['out-interface'] === '!' + iface.name));
  assert.equal((await sync(profile)).state, 'ready');
  assert.equal(calls.filter(call => call.path === '/tool/fetch' && call.body.url.endsWith('.tar')).length, 1, 'Reconciliation reuses the installed image and container');
  assert.equal(tables.get(nat).filter(row => row.chain === 'dstnat' && row['dst-port'] === '53').length, 4);
  assert.equal((await sync({ ...profile, disabled: 'true' })).state, 'off');
  assert.equal(containerRows[0].status, 'stopped');
  assert.equal((await sync(profile)).state, 'ready');
  assert.equal(containerRows[0].status, 'running');
  await runtime.removeSmartDns(profile, session);
  assert.equal(tables.get('/container').length, 0);
  assert.equal(tables.get('/interface/veth').length, 0);
});

test('DNS setup installs only Container, waits for reboot, and requests Device Mode separately', async () => {
  const { prepareSmartDnsContainer } = await import('../frontend/src/features/interfaces/smart-dns-prerequisites.js');
  const packagePath = '/system/package';
  const actions = [];
  let installed = false;
  let listed = false;
  let scheduled = '';
  let allowed = false;
  const router = {
    async apiList(path) {
      if (path.startsWith('/container')) {
        if (!installed) throw new Error('HTTP 400: no such command or directory (container)');
        return [];
      }
      if (path === '/system/device-mode') return [{ container: allowed ? 'yes' : 'no', 'attempt-count': '0' }];
      if (path.startsWith(packagePath)) return [{ '.id': '*1', name: 'routeros', version: '7.25.2' },
        ...(listed ? [{ '.id': '*2', name: 'container', available: !installed, version: '7.25.2', scheduled }] : [])];
      throw new Error(path);
    },
    async apiFetch(path, method, body) {
      actions.push([path, method, body]);
      if (path.endsWith('/check-for-updates')) listed = true;
      if (path.endsWith('/enable')) scheduled = 'Use "apply-changes" to proceed with install';
      if (path.endsWith('/apply-changes')) throw new Error('زمان اتصال به روتر تمام شد');
    }
  };
  assert.equal(await prepareSmartDnsContainer(router), 'package');
  assert.deepEqual(actions, []);
  assert.equal(await prepareSmartDnsContainer(router, 'package'), 'package-reboot');
  assert.deepEqual(actions.map(action => action[0]), [
    packagePath + '/update/check-for-updates', packagePath + '/enable', packagePath + '/apply-changes'
  ]);
  assert.deepEqual(actions[1][2], { numbers: '*2' });
  installed = true;
  assert.equal(await prepareSmartDnsContainer(router), 'device-mode');
  assert.equal(await prepareSmartDnsContainer(router, 'device-mode'), 'cold-reboot');
  assert.deepEqual(actions.at(-1), ['/system/device-mode/update', 'POST', { container: 'yes', 'activation-timeout': '10m' }]);
  assert.equal(await prepareSmartDnsContainer(router), 'device-mode', 'Polling does not repeat the pending request');
  allowed = true;
  assert.equal(await prepareSmartDnsContainer(router), 'ready');
  assert.equal(actions.length, 4);
});

test('DNS package setup does not reboot when another package change is queued', async () => {
  const { prepareSmartDnsContainer } = await import('../frontend/src/features/interfaces/smart-dns-prerequisites.js');
  const actions = [];
  const router = {
    async apiList(path) {
      if (path.startsWith('/container')) throw new Error('no such command');
      return [{ '.id': '*1', name: 'routeros', version: '7.25.2' },
        { '.id': '*2', name: 'container', available: 'yes' },
        { '.id': '*3', name: 'iot', scheduled: 'scheduled for disable' }];
    },
    async apiFetch(...args) { actions.push(args); }
  };
  await assert.rejects(prepareSmartDnsContainer(router, 'package'), /بسته‌های دیگری/);
  assert.deepEqual(actions, []);
});

test('node sync patches all attached child endpoints and preserves explicit overrides', async () => {
  const { register } = await import('../frontend/src/features/interfaces/node-sync.js');
  const server = { id: 's1', host: 'agent.test', port: 8443 };
  const entry = (id, name, peerId, parent = 'node-a', serverId = server.id) => ({
    '.id': id, name, comment: 'Exitflow WireGuard ' + JSON.stringify({
      serverExit: { id: peerId, parent_id: parent, serverId },
    }),
  });
  const a = entry('*1', 'wg-a', 'peer-a');
  const b = { ...entry('*2', 'wg-b', 'peer-b'), disabled: 'true' };
  const unrelated = entry('*3', 'wg-other', 'peer-a', 'node-a', 's2');
  const peers = [a, b, unrelated].map((row, i) => ({
    '.id': '*' + (i + 11).toString(16), interface: row.name,
    'endpoint-address': 'old.test', 'endpoint-port': '443', 'persistent-keepalive': '25s',
  }));
  const f = fixture({ [wg]: [a, b, unrelated], [wg + '/peers']: peers });
  f.runtime.serverRegistry = { bridge: { inventory: async () => ({ exits: [
    { id: 'node-a', kind: 'interface', protocol: 'wireguard', endpoint: 'new.test', endpoint_port: 51000, keepalive: 15 },
    { id: 'peer-a', kind: 'peer', protocol: 'wireguard', parent_id: 'node-a', peer_overrides: [] },
    { id: 'peer-b', kind: 'peer', protocol: 'wireguard', parent_id: 'node-a', peer_overrides: ['endpoint'], endpoint: 'override.test' },
  ] }) } };
  register(f.runtime);
  await f.runtime.syncNodeWireguard(server, 'node-a', f.session);
  assert.deepEqual(f.calls.filter(call => call.method === 'PATCH').map(call => call.body), [
    { 'endpoint-address': 'new.test', 'endpoint-port': '51000', 'persistent-keepalive': '15s' },
    { 'endpoint-address': 'override.test', 'endpoint-port': '51000', 'persistent-keepalive': '15s' },
  ]);
  assert.equal(f.tables.get(wg)[1].disabled, 'true');
  await f.runtime.syncNodeWireguard(server, 'node-a', f.session);
  assert.equal(f.calls.filter(call => call.method === 'PATCH').length, 2);
});

test('restart all restores enabled WireGuard while leaving disabled and Mullvad interfaces alone', async () => {
  const f = fixture({ [wg]: [
    { ...iface, disabled: 'false' }, { ...iface, '.id': '*C', name: 'wg-off', disabled: 'true' },
    { ...iface, '.id': '*D', name: 'mv-wg-relay', disabled: 'false' },
  ] });
  await f.runtime.restartWireguardInterfaces(f.session);
  assert.deepEqual(f.calls.filter(call => call.method === 'PATCH').map(call => [call.path, call.body.disabled]), [
    [wg + '/' + iface['.id'], 'true'], [wg + '/' + iface['.id'], 'false'],
  ]);
});


test('client feedback ignores incomplete samples and temporary loss of MAC or probe results', () => {
  const events = [];
  const update = createClientNotifications((row, online) => events.push([row.ip, online]));
  const row = { ip: '10.0.0.5', mac: 'aa:bb:00:11:22:33', connected: true };
  update([row], 1, 0);
  update([{ ...row, mac: '' }], 1, 2000);
  update([{ ...row, mac: '' }], 1, 75000);
  update([], 1, 76000);
  update([], 1, 140000, { complete: false });
  update([{ ...row, connected: false, reachabilityUnknown: true }], 1, 141000);
  update([row], 1, 145000);
  assert.deepEqual(events, []);
  update([{ ...row, connected: false }], 1, 150000);
  update([], 1, 209999);
  assert.deepEqual(events, []);
  update([], 1, 210000);
  assert.deepEqual(events, [[row.ip, false]]);
});

test('WireGuard config defaults keepalive to one second and preserves explicit zero', () => {
  const f = fixture({});
  const base = `[Interface]\nPrivateKey = ${key}\nAddress = 10.245.0.30/32\n\n[Peer]\nPublicKey = ${otherKey}\nEndpoint = example.test:51820\nAllowedIPs = 0.0.0.0/0\n`;
  assert.equal(f.runtime.parseExitConfig(base).peer['persistent-keepalive'], '1s');
  assert.equal(f.runtime.parseExitConfig(base + 'PersistentKeepalive = 0\n').peer['persistent-keepalive'], '0s');
});

test('node sync uses one second when defaults are absent and preserves a zero override', async () => {
  const { register } = await import('../frontend/src/features/interfaces/node-sync.js');
  const server = { id: 's1', host: 'agent.test', port: 8443 };
  const rows = ['peer-a', 'peer-b'].map((id, i) => ({ '.id': '*' + (i + 1), name: 'wg-' + id,
    comment: 'Exitflow WireGuard ' + JSON.stringify({ serverExit: { id, parent_id: 'node-a', serverId: server.id } }) }));
  const f = fixture({ [wg]: rows, [wg + '/peers']: rows.map((row, i) => ({ '.id': '*' + (i + 11), interface: row.name,
    'endpoint-address': 'example.test', 'endpoint-port': '51820', 'persistent-keepalive': '25s' })) });
  f.runtime.serverRegistry = { bridge: { inventory: async () => ({ exits: [
    { id: 'node-a', kind: 'interface', protocol: 'wireguard', endpoint: 'example.test', port: 51820 },
    { id: 'peer-a', kind: 'peer', protocol: 'wireguard', parent_id: 'node-a', peer_overrides: [] },
    { id: 'peer-b', kind: 'peer', protocol: 'wireguard', parent_id: 'node-a', peer_overrides: ['keepalive'], keepalive: 0 },
  ] }) } };
  register(f.runtime);
  await f.runtime.syncNodeWireguard(server, 'node-a', f.session);
  assert.deepEqual(f.calls.filter(call => call.method === 'PATCH').map(call => call.body['persistent-keepalive']), ['1s', '0s']);
});

test('dashboard node membership starts empty, survives reload and forgets only the selected server node', () => {
  const previousWindow = globalThis.window;
  globalThis.window = new EventTarget();
  const values = new Map();
  const storage = { getItem: key => values.get(key) ?? null, setItem: (key, value) => values.set(key, value) };
  try {
    const registry = () => createServerRegistry({ localDashboard: async () => ({ servers: [] }), ownerStorage: storage }).bridge;
    const first = registry();
    assert.equal(first.hasNode('a', 'ef00000001'), false);
    first.addNode('a', 'ef00000001');
    first.addNode('a', 'ef00000001');
    first.addNode('b', 'ef00000001');
    assert.equal(JSON.parse(values.get('exitflow.dashboard-nodes')).length, 2);
    const reloaded = registry();
    assert.equal(reloaded.hasNode('a', 'ef00000001'), true);
    reloaded.forgetNode('a', 'ef00000001');
    assert.equal(reloaded.hasNode('a', 'ef00000001'), false);
    assert.equal(reloaded.hasNode('b', 'ef00000001'), true);
    reloaded.addNode('a', 'ef00000001');
    assert.equal(reloaded.hasNode('a', 'ef00000001'), true);
  } finally {
    if (previousWindow === undefined) delete globalThis.window;
    else globalThis.window = previousWindow;
  }
});

test('custom peer IPv4 bypasses inventory slots only with agent capability and a valid address', async () => {
  const server = { id: '1' };
  const parent = { id: 'ef12345678', endpoint: '203.0.113.1' };
  for (const [capable, address] of [[false, '203.0.113.25'], [true, '203.0.113.999'], [true, '203.0.113.25']]) {
    const requests = [];
    const draft = { protocol: 'wireguard', session: 1, target: parent, targetId: parent.id, targetKind: 'agent-interface', customAddress: true };
    const live = { tunnelDraft: draft, tunnelCreating: false, tunnelInventoryRequest: 0, agentServers: [server] };
    const provisioning = createTunnelProvisioning({ live, sstpSessionCurrent: () => true, isIpv4,
      agentCall: async request => {
        if (request.action === 'list') return { create_options: ['request_id', 'dashboard_owner', ...(capable ? ['custom_address'] : [])], server_interfaces: [parent], peer_slots: [] };
        if (request.action === 'create') { requests.push(request); return { id: 'ef87654321' }; }
        return { config: 'server-generated' };
      },
      validateInterfaceName: value => value, connectProvisionedTunnel: async () => {},
      readAgentServers: async () => {}, showTab() {}, loadInterfacePanel: async () => {}, showRelayToast() {},
    });
    if (!capable) {
      await assert.rejects(provisioning.loadTunnelAddresses(draft, server.id), /به‌روزرسانی/);
    } else {
      await provisioning.loadTunnelAddresses(draft, server.id);
      if (address.endsWith('999')) {
        await assert.rejects(provisioning.createTunnel(draft, { custom_address: address }, () => {}), /IPv4/);
        assert.equal(requests.length, 0);
      } else {
        assert.equal(await provisioning.createTunnel(draft, { custom_address: address }, () => {}), true);
        assert.equal(requests[0].address, address);
        assert.equal(requests[0].ensure_address, true);
        assert.equal(requests[0].parent_id, parent.id);
        assert.equal(Object.hasOwn(requests[0], 'interface'), false);
      }
    }
  }
});

test('previous node recovery uses owned peers or unique router associations, never the whole server inventory', () => {
  const a = { id: 'a', host: 'a.example', port: 8443 };
  const b = { id: 'b', host: 'b.example', port: 8443 };
  const node = { id: 'ef00000001', peers: [{ id: 'ef00000002' }], server: a };
  const nodes = [node, { ...node, server: b }, { id: 'ef00000003', server: a, peers: [] }];
  assert.deepEqual(previousDashboardNodes(nodes, []), []);
  assert.deepEqual(previousDashboardNodes([{ ...node, peers: [{ id: 'ef00000002', dashboard_owned: true }] }, nodes[1]], []),
    [{ serverId: 'a', id: node.id }]);
  assert.deepEqual(previousDashboardNodes(nodes, [{ serverPeerId: 'ef00000002' }]), [], 'Ambiguous old IDs never import both servers');
  assert.deepEqual(previousDashboardNodes(nodes, [{ serverExitId: 'ef00000002', serverId: 'b' }]), [{ serverId: 'b', id: node.id }]);
  assert.deepEqual(previousDashboardNodes(nodes, [{ serverPeerId: 'ef00000002', serverParentExitId: 'ef00000009', serverId: 'a' }]), []);
  assert.deepEqual(previousDashboardNodes(nodes, [{ serverExitId: 'ef00000003', serverNode: true, serverHost: 'A.EXAMPLE.', serverPort: 8443 }]),
    [{ serverId: 'a', id: 'ef00000003' }]);
});

test('recovered node membership is idempotent and explicit removals survive recovery and reload', () => {
  const previousWindow = globalThis.window;
  globalThis.window = new EventTarget();
  const values = new Map();
  const storage = { getItem: key => values.get(key) ?? null, setItem: (key, value) => values.set(key, value) };
  let changes = 0;
  window.addEventListener('exitflow:servers-update', () => changes++);
  try {
    const bridge = () => createServerRegistry({ ownerStorage: storage, localDashboard: async () => ({ servers: [] }) }).bridge;
    const first = bridge();
    first.addNode('a', 'existing');
    first.recoverNodes([{ serverId: 'a', id: 'previous' }, { serverId: 'b', id: 'previous' }]);
    assert.equal(first.hasNode('a', 'existing'), true);
    assert.equal(first.hasNode('a', 'previous'), true);
    assert.equal(first.hasNode('b', 'previous'), true);
    const before = changes;
    first.recoverNodes([{ serverId: 'a', id: 'previous' }]);
    assert.equal(changes, before, 'No repeated inventory refresh on an unchanged recovery');
    first.forgetNode('a', 'previous');
    const reloaded = bridge();
    reloaded.recoverNodes([{ serverId: 'a', id: 'previous' }, { serverId: 'b', id: 'previous' }]);
    assert.equal(reloaded.hasNode('a', 'previous'), false);
    assert.equal(reloaded.hasNode('b', 'previous'), true);
    reloaded.addNode('a', 'previous');
    assert.equal(reloaded.hasNode('a', 'previous'), true);
    assert.deepEqual(JSON.parse(values.get('exitflow.dismissed-dashboard-nodes')), []);
  } finally {
    if (previousWindow === undefined) delete globalThis.window;
    else globalThis.window = previousWindow;
  }
});
