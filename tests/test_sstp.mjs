import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createSstpFixture } from './sstp-fixture.mjs';
import { createTunnelConnection } from '../frontend/src/features/server-agents/connection.js';
import { createTunnelProvisioning } from '../frontend/src/features/server-agents/tunnel.js';
import { register as registerConfigApply } from '../frontend/src/features/interfaces/config-apply.js';
import { register as registerConfigParser } from '../frontend/src/features/interfaces/config-parser.js';
import { register as registerInterfaceRemoval } from '../frontend/src/features/interfaces/removal.js';
import { register as registerInterfaceSnapshot } from '../frontend/src/features/interfaces/snapshot.js';
import { register as registerCatalog } from '../frontend/src/features/interfaces/catalog-runtime.js';
import { register as registerDnsModel } from '../frontend/src/features/interfaces/dns-model.js';
import { createInterfaceEditor } from '../frontend/src/features/interfaces/editor.js';
import { createServerRegistry } from '../frontend/src/features/server-agents/registry.js';
import { createSstpCore } from '../frontend/src/features/sstp/core.js';
import { createSstpPolicy } from '../frontend/src/features/sstp/policy.js';
import { createSstpService } from '../frontend/src/features/sstp/service.js';

const id = 'ef-sstp-123456abcdef';
const otherId = 'ef-sstp-fedcba654321';
const ip = '192.168.10.50';
const path = '/interface/sstp-client';
const list = '/ip/firewall/address-list';
const route = '/ip/route';
const mangle = '/ip/firewall/mangle';
const v6 = '/ipv6/firewall/filter';
const wg = { '.id': '*A0', list: 'mv-wg-de-test', address: ip, comment: 'UI: console' };

function config(suffix = id) {
    return { id: suffix, row: { name: suffix === id ? 'sstp-a' : 'sstp-b', '.id': suffix === id ? '*A1' : '*B1' },
        endpoint: suffix === id ? '203.0.113.8' : '203.0.113.9', port: '443', gateway: '192.168.1.1',
        uplink: 'ether1', dns: '1.1.1.1', ca: '', lan: ['192.0.2.0/24'], fallback: false };
}

function fixture(options = {}) {
    const configs = options.interfaces || [];
    const existing = options.existing || configs.map(item => ({ ...item.row,
        comment: 'Exitflow SSTP ' + JSON.stringify(item), 'connect-to': item.endpoint, port: item.port,
        'add-default-route': 'false', running: 'true', disabled: 'no' }));
    return createSstpFixture({ ...options, rowId: '__generated__', existing, memberships: options.memberships || [wg] });
}

function fields(values = {}) {
    return new Map(Object.entries({ name: 'sstp-test', user: 'test', password: 'sample-password',
        endpoint: 'server.example', gateway: '192.168.1.1', uplink: 'ether1', dns: '1.1.1.1',
        auth: 'mschap2', verify: true, port: '4443', mtu: '1460', mru: '1460', keepalive: '60',
        lan: '192.0.2.8/32', ...values }));
}

function capabilities() {
    return { endpoint: '203.0.113.8', version: '7.25.2', sni: true, port: true, peerDns: true,
        uplinks: [{ name: 'ether1' }], cas: [] };
}

test('SSTP rules isolate multiple exits and precede existing relay output and FastTrack', async () => {
    const { ctx, get } = fixture();
    await ctx.sstpTransaction(undo => ctx.sstpEnsurePath(ctx.sstpSession(), config(), undo, true));
    await ctx.sstpTransaction(undo => ctx.sstpEnsurePath(ctx.sstpSession(), { ...config(otherId), fallback: true }, undo, true));
    assert.equal(get('/routing/table').length, 7);
    assert.deepEqual(get(list).filter(row => row.list === wg.list), [wg]);
    assert.ok(get(route).every(row => row['routing-table'] !== 'main'));
    assert.equal(get(route).filter(row => row.blackhole === 'yes').length, 6);
    assert.equal(get(route).find(row => row.comment.endsWith(id + ' fallback')).disabled, 'yes');
    assert.equal(get(route).find(row => row.comment.endsWith(otherId + ' fallback')).disabled, 'no');
    assert.deepEqual(get(mangle).filter(row => row.chain === 'output').map(row => row['new-routing-mark']),
        [id + '-wan', otherId + '-wan', 'relay']);
    assert.equal(get('/ip/firewall/filter').at(-1).comment, 'existing');
    const before = get(route).length;
    await ctx.sstpTransaction(undo => ctx.sstpEnsurePath(ctx.sstpSession(), { ...config(otherId), fallback: true }, undo));
    assert.equal(get(route).length, before);
});

test('failed provisioning and unresolved upstream roll back SSTP tables without touching WireGuard', async () => {
    for (const options of [{ active: false }, { fail: (method, url) => method === 'PUT' && url === '/ip/firewall/nat' }]) {
        const { ctx, get } = fixture(options);
        await assert.rejects(ctx.sstpTransaction(undo => ctx.sstpEnsurePath(ctx.sstpSession(), config(), undo, true)),
            error => !error.message.includes('sensitive'));
        assert.equal(get(route).length, 0);
        assert.deepEqual(get('/routing/table').map(row => row.name), [wg.list]);
        assert.deepEqual(get(list), [wg]);
        assert.equal(get(mangle).length, 1);
    }
});

test('device reassignment moves between WireGuard, two SSTP exits, and direct', async () => {
    const { ctx, get } = fixture({ interfaces: [config(), config(otherId)] });
    for (const target of [id, otherId, wg.list, id]) {
        await ctx.sstpChangeAssignment(ip, target, 'console');
        assert.deepEqual(get(list).map(row => row.list), target ? [target] : []);
        assert.equal(get(v6).length, target.startsWith('ef-sstp-') ? 1 : 0);
    }
    await ctx.sstpChangeAssignment(ip, '', 'console');
    assert.deepEqual(get(list), []);
    assert.equal(get(v6).length, 0);
});

test('SSTP restart repairs an owned FIB table without re-reading every firewall rule', async () => {
    const saved = config();
    const { ctx, get, calls } = fixture({ interfaces: [saved] });
    const session = ctx.sstpSession();
    await ctx.sstpTransaction(undo => ctx.sstpEnsurePath(session, saved, undo, true));
    const table = get('/routing/table').find(row => row.name === id);
    table.fib = 'false';
    calls.length = 0;
    await ctx.sstpAction(id, 'restart', session);
    assert.equal(table.fib, 'yes');
    for (const resource of [mangle, '/ip/firewall/nat', '/ip/firewall/filter', list, '/routing/rule']) {
        assert.equal(calls.filter(([method, url]) => method === 'GET' && url === resource).length, 1, resource);
    }
    assert.equal(get(path)[0].disabled, 'no');

    table.fib = 'false';
    get('/routing/rule').push({ '.id': '*F0', table: id, comment: 'unrelated rule' });
    await assert.rejects(ctx.sstpAction(id, 'restart', session), /مالکیت جدول مسیریابی تأیید نشد/);
    assert.equal(table.fib, 'false');
});

test('managed SSTP defaults to the current main WAN and pins only an explicitly selected modem', async () => {
    const { ctx, get } = fixture();
    get(route).push({ 'dst-address': '0.0.0.0/0', 'routing-table': 'main', active: 'true',
        gateway: '192.168.1.1%ether1', distance: '1' });
    const session = ctx.sstpSession();
    const defaults = await ctx.sstpPeerModem(session, '');
    assert.equal(defaults.gateway, '192.168.1.1');
    assert.equal(defaults.uplink, 'ether1');
    const configWithModem = { ...config(), ...defaults, modem: '' };
    await ctx.sstpTransaction(undo => ctx.sstpEnsurePath(session, configWithModem, undo, true));
    const endpoint = () => get(mangle).find(row => row.comment.endsWith(id + ' endpoint'));
    assert.equal(endpoint().disabled, 'yes');
    const modem = '192.168.2.1%ether2';
    const explicit = await ctx.sstpPeerModem(session, modem);
    await ctx.sstpTransaction(undo => ctx.sstpEnsurePath(session, { ...configWithModem, ...explicit, modem }, undo));
    assert.equal(endpoint().disabled, 'no');
    assert.ok(get(route).some(row => row.gateway === modem && row['routing-table'] === id + '-wan'));
});

test('SSTP tunnel ping uses the negotiated PPP address when running is absent from the SSTP row', async () => {
    const saved = config();
    const { service, get, calls } = fixture({ interfaces: [saved] });
    delete get(path)[0].running;
    get('/ip/address').push({ interface: saved.row.name, address: '10.22.0.2/32', network: '10.22.0.1', dynamic: 'true' });
    get(route).push({ 'dst-address': '0.0.0.0/0', 'routing-table': id + '-probe', active: 'true', gateway: saved.row.name });
    await service.bridge.testPeer(id, 'ping');
    const request = calls.find(([method, url]) => method === 'POST' && url === '/ping');
    assert.equal(request[2]['src-address'], '10.22.0.2');
    assert.equal(request[2]['routing-table'], id + '-probe');
    get('/ip/address').pop();
    get('/interface').find(row => row.name === saved.row.name).running = 'false';
    await assert.rejects(service.bridge.testPeer(id, 'ping'), /PPP هنوز برقرار نشده است/);
    assert.equal(calls.filter(([method, url]) => method === 'POST' && url === '/ping').length, 1);
});

test('SSTP checks require PPP IPv4 and ignore authentication errors from an earlier attempt', async () => {
    const saved = config();
    const { service, get } = fixture({ interfaces: [saved] });
    const logs = get('/log');
    logs.push({ topics: 'sstp,ppp,info', message: saved.row.name + ': terminating... - failed to authenticate ourselves to peer' });
    await assert.rejects(service.bridge.testPeer(id, 'publicIp'), /احراز هویت/);
    logs.push({ topics: 'sstp,ppp,info', message: saved.row.name + ': authenticated' });
    await assert.rejects(service.bridge.testPeer(id, 'publicIp'), /CHR آدرس IPv4 نگرفته است/);
    await assert.rejects(service.bridge.testPeer(id, 'ping'), /CHR آدرس IPv4 نگرفته است/);
    await assert.rejects(service.bridge.testPeer(id, 'traffic'), /CHR آدرس IPv4 نگرفته است/);
});

test('assignment failure preserves existing WireGuard row and removes the IPv6 guard', async () => {
    const { ctx, get } = fixture({ interfaces: [config()], fail: (method, url) => method === 'DELETE' && url === list + '/' + wg['.id'] });
    await assert.rejects(ctx.sstpChangeAssignment(ip, id, 'console'));
    assert.deepEqual(get(list), [wg]);
    assert.equal(get(v6).length, 0);
});

test('SSTP list and configuration use a pinned endpoint, safe TLS defaults, and no secret in comments', async () => {
    const { ctx, calls } = fixture({ interfaces: [config()] });
    const result = ctx.parseSstpForm(fields(), null, capabilities());
    assert.equal(result.fields['connect-to'], '203.0.113.8');
    assert.equal(result.fields.port, '4443');
    assert.equal(ctx.parseSstpForm(fields(), null, { ...capabilities(), port: false }).fields['connect-to'], '203.0.113.8:4443');
    assert.equal(result.fields['add-default-route'], 'no');
    assert.equal(result.fields['verify-server-certificate'], 'yes');
    assert.equal(result.fields['verify-server-address-from-certificate'], 'yes');
    assert.ok(!result.fields.comment.includes('sample-password'));
    await ctx.readSstp(ctx.sstpSession());
    assert.ok(calls.every(([, url]) => !url.includes('password')));
});

test('SSTP detects the directly connected active main route and prefers its distance', () => {
    const { ctx } = fixture();
    const routes = [
        { 'dst-address': '0.0.0.0/0', active: 'true', 'routing-table': 'main', gateway: '192.168.1.1', distance: '1' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '10.0.0.1', 'immediate-gw': '10.0.0.1%ether2', distance: '2' },
        { 'dst-address': '0.0.0.0/0', active: 'true', 'routing-table': 'vpn', gateway: '192.168.1.2' },
        { 'dst-address': '0.0.0.0/0', active: 'false', gateway: '192.168.1.3' },
        { 'dst-address': '0.0.0.0/0', active: 'true', disabled: 'true', gateway: '192.168.1.4' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '172.16.0.1' },
    ];
    const addresses = [{ interface: 'ether1', address: '192.168.1.5/24' }, { interface: 'ether2', address: '10.0.0.5/24' }];
    const uplinks = [{ name: 'ether1' }, { name: 'ether2' }];
    assert.equal(ctx.sstpPathChoices(routes, addresses, uplinks).length, 2);
    assert.equal(ctx.sstpPreferredPath(ctx.sstpPathChoices(routes, addresses, uplinks)).uplink, 'ether1');
    assert.equal(ctx.sstpPreferredPath(ctx.sstpPathChoices(routes, addresses, uplinks), 'ether2').gateway, '10.0.0.1');
    routes[1].distance = '1';
    assert.equal(ctx.sstpPreferredPath(ctx.sstpPathChoices(routes, addresses, uplinks)), null);
});

test('SSTP leaves ambiguous, tunnel-only, and multipath gateways for manual selection', () => {
    const { ctx } = fixture();
    const routes = [
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '192.168.1.1' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '192.168.1.1%sstp-existing' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '192.168.1.1%ether1,192.168.1.2%ether2' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: 'pppoe-out1' },
    ];
    const addresses = [{ interface: 'ether1', address: '192.168.1.5/24' }, { interface: 'ether2', address: '192.168.1.6/24' }];
    const uplinks = [{ name: 'ether1' }, { name: 'ether2' }];
    assert.equal(ctx.sstpPathChoices(routes, addresses, uplinks).length, 0);
    assert.equal(ctx.sstpPreferredPath([]), null);
    assert.equal(ctx.sstpPreferredPath([{ uplink: 'ether1', gateway: '192.168.1.1', distance: 1 },
        { uplink: 'ether1', gateway: '192.168.1.1', distance: 1 }]).gateway, '192.168.1.1');
});

test('SSTP editor preserves saved settings when editing and chooses a free name when creating', async () => {
    const saved = { ...config(), gateway: '192.168.1.254', dns: '9.9.9.9', fallback: true };
    const { ctx, get } = fixture({ interfaces: [saved] });
    Object.assign(get(path)[0], { authentication: 'mschap2', 'max-mtu': '1400', 'max-mru': '1400',
        'keepalive-timeout': '90', 'verify-server-certificate': 'true', 'verify-server-address-from-certificate': 'true' });
    get('/interface').push({ name: 'sstp-1', type: 'sstp-out' }, { name: 'sstp-2', type: 'sstp-out' });
    get(route).push({ 'dst-address': '0.0.0.0/0', active: 'true', gateway: '192.168.1.1', 'routing-table': 'main' });
    ctx.live.sstpInterfaces = await ctx.readSstp(ctx.sstpSession());
    const editor = await ctx.readSstpEditor(ctx.sstpSession(), id);
    assert.equal(editor.values.name, 'sstp-a');
    assert.equal(editor.values.gateway, '192.168.1.254');
    assert.equal(editor.values.uplink, 'ether1');
    assert.equal(editor.values.mtu, '1400');
    assert.equal(editor.values.dns, '9.9.9.9');
    assert.equal(editor.values.fallback, true);
    const fresh = await ctx.readSstpEditor(ctx.sstpSession());
    assert.equal(fresh.values.name, 'sstp-3');
    assert.equal(fresh.values.uplink, 'ether1');
    assert.equal(fresh.values.gateway, '192.168.1.1');
});

test('new WireGuard creation reads a free name and starts with an empty peer set', async () => {
    const editor = createInterfaceEditor({
        state: { interfacePublicIps: new Map(), peerTrafficTests: new Map(), set consoleDnsSignature(_) {} },
        hooks: {
            interfaceRequests: () => ({ apiList: async path => path.startsWith('/interface/wireguard/peers') ? [] : [] }),
            readUplinks: async () => [[{ name: 'wireguard-1' }], []], readInterfaceAddresses: async () => [],
            assertInterfaceSession() {}, isTrue: value => value === 'true', publicInterfacePeer: value => value,
            parseWireGuardAddress: () => null, validateInterfaceName: value => value, parseExitConfig: () => null,
            applyExitConfig: async () => {}, newWireguardInterfaceTag: 'Exitflow WireGuard interface',
            upstreamInterfaceTag: 'Exitflow WireGuard uplink', moveInterfacePing() {}, saveInterfacePublicIps() {},
            loadInterfacePanel: async () => true, loadWireguardSection: async () => {}, showRelayToast() {},
        },
    });
    const draft = await editor.readInterfaceDraft(null, {});
    assert.equal(draft.name, 'wireguard-2');
    assert.deepEqual(draft.peers, []);
    assert.equal(draft.target, null);
    assert.equal(draft.mtu, '1420');
});

test('empty interface configuration creates no peer, address, or server request', async () => {
    const runtime = { wireguardPath: '/interface/wireguard', wireguardPeersPath: '/interface/wireguard/peers',
        uplinkRoutePath: '/ip/route', uplinkRoutesQuery: '', upstreamInterfaceTag: 'Exitflow',
        interfaceToolSession: () => ({}), interfaceRequests: () => ({ apiList: async () => [], apiFetch: async () => ({}) }),
        readInterfaceAddresses: async () => [], getMullvadUpstream: () => '', availableWireGuardPort: () => '51820',
        confirmPanel: async () => true, isMullvadDefaultRoute: () => false, isDirectMullvadEndpointRoute: () => false,
        ensureUplinkNameIsUnusedByClients: async () => {}, resolveExitEndpoint: async value => ({ address: value }),
        retargetConsoleDns: async () => {},
    };
    registerConfigApply(runtime);
    const calls = [];
    runtime.interfaceRequests = () => ({ apiList: async () => [], apiFetch: async (...args) => calls.push(args), deleteById: async () => {} });
    await runtime.applyExitConfig({ settings: { mtu: '1420' }, addresses: [], peers: [] }, 'wireguard-1', null, true, 'Exitflow', {});
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], '/interface/wireguard');
    assert.equal(calls[0][1], 'PUT');
    assert.equal(calls[0][2].name, 'wireguard-1');
    assert.equal(calls[0][2]['private-key'], undefined);
});

test('SSTP client creation rolls back on a policy failure and reuses its identity on retry', async () => {
    let failing = true;
    const { ctx, get } = fixture({ memberships: [], fail: (method, url) => failing && method === 'PUT' && url === '/ip/firewall/nat' });
    const saved = { ...config(), row: { name: 'sstp-created', '.id': '*A1' } };
    const parsed = ctx.parseSstpForm(fields({ name: 'sstp-created' }), saved, capabilities());
    await assert.rejects(ctx.sstpTransaction(undo => ctx.createSstpRouter(ctx.sstpSession(), saved, parsed.fields, 'secret', undo)));
    assert.equal(get(path).length, 0);
    failing = false;
    await ctx.sstpTransaction(undo => ctx.createSstpRouter(ctx.sstpSession(), saved, parsed.fields, 'secret', undo));
    await ctx.sstpTransaction(undo => ctx.createSstpRouter(ctx.sstpSession(), saved, parsed.fields, 'secret', undo));
    assert.equal(get(path).length, 1);
    assert.equal(get(path)[0].disabled, 'no');
});

test('explicit peer connection uses the existing interface without rewriting its keys', async () => {
    const calls = [];
    const key = 'B'.repeat(43) + '=';
    const ctx = {
        live: { wireguardPath: '/interface/wireguard', wireguardPeersPath: '/interface/wireguard/peers' },
        sstpSessionCurrent: () => true,
        sstpList: async (session, path) => path.startsWith('/interface/wireguard?') ? [{ '.id': '*A', name: 'wireguard-1', 'public-key': key }]
            : path.startsWith('/interface/wireguard/peers?') ? [] : [],
        sstpApi: async (...args) => calls.push(args), sstpRowPath: (base, row) => base + '/' + row['.id'],
        parseExitConfig: () => ({ addresses: [{ address: '10.0.0.2/32', path: '/ip/address' }], peer: { 'public-key': 'C'.repeat(43) + '=' } }),
        parseWireGuardAddress: value => ({ address: value, path: '/ip/address' }),
        chrIpNumber: value => value.split('.').reduce((result, part) => result * 256 + Number(part), 0),
        isIpv4: () => true, isTrue: () => false,
    };
    const connection = createTunnelConnection(ctx);
    ctx.peerDestinationRanges = connection.peerDestinationRanges;
    ctx.readPeerTarget = connection.readPeerTarget;
    const draft = { session: {}, protocol: 'wireguard', target: { '.id': '*A', name: 'wireguard-1' }, node: { id: 'ef-node' },
        connection: { id: 1, host: 'server.example', port: 8443 }, values: { allowed_address: '203.0.113.8/32' } };
    await connection.connectProvisionedLegacyPeer(draft, { config: '' });
    assert.ok(calls.length > 0);
    assert.ok(calls.every(([, path]) => path !== '/interface/wireguard'));
});

test('server registration and removal resolve linked exits through the production registry', async () => {
    const calls = [];
    const exits = [{ id: 'ef12345678', protocol: 'sstp', endpoint: '203.0.113.8', port: 443, label: 'sstp-1' }];
    const servers = [{ id: 1, host: 'server.example', port: 8443, label: 'Server' }];
    const registry = createServerRegistry({
        localDashboard: async (path, body) => {
            if (!body) return { servers };
            if (body.action === 'request') { calls.push(body.request); return { exits }; }
            return { id: 1, info: { host: 'server.example', exits } };
        }, showTab() {},
    });
    await registry.read();
    const plan = await registry.removalPlan({ protocol: 'sstp', name: 'sstp-1', endpoint: '203.0.113.8', port: '443' });
    assert.deepEqual(plan.map(item => item.id), ['ef12345678']);
    assert.equal(calls[0].action, 'list');
});

test('each dashboard profile sends a stable, distinct WireGuard owner', async () => {
    const owners = [];
    const storage = () => {
        const values = new Map();
        return { getItem: key => values.get(key), setItem: (key, value) => values.set(key, value) };
    };
    const registry = ownerStorage => createServerRegistry({
        ownerStorage,
        localDashboard: async (_path, payload) => {
            if (!payload) return { servers: [{ id: 1 }] };
            owners.push(payload.request.dashboard_owner);
            return { exits: [] };
        },
    });
    const firstProfile = storage();
    for (const profile of [firstProfile, firstProfile, storage()]) {
        const current = registry(profile);
        await current.read();
        await current.inventory(1);
    }
    assert.match(owners[0], /^[a-f0-9]{32}$/);
    assert.equal(owners[0], owners[1]);
    assert.notEqual(owners[0], owners[2]);
});

test('server registry registration, refresh and forget use the production bridge', async () => {
    const calls = [];
    let servers = [];
    const registry = createServerRegistry({
        localDashboard: async (path, body) => {
            if (!body) return { servers };
            calls.push(body);
            if (body.action === 'register') {
                servers = [{ id: 2, host: 'server.example', port: 8443, label: body.label }];
                return { id: 2, info: { host: 'server.example', exits: [] } };
            }
            if (body.action === 'request') return { host: 'server.example', exits: [] };
            servers = [];
            return {};
        }, showTab() {},
    });
    const registered = await registry.bridge.register('Server', 'exitflow://test');
    assert.equal(registered.host, 'server.example');
    await registry.bridge.refresh(2);
    await registry.bridge.forget('2');
    assert.deepEqual(registry.bridge.getServers(), []);
    assert.deepEqual(calls.map(call => call.action), ['register', 'request', 'forget']);
    assert.equal(calls.at(-1).id, 2, 'Selected IDs retain their numeric backend contract');
});

test('server edits keep public IDs and selection stable and send numeric backend IDs', async () => {
    const calls = [];
    let servers = [{ id: 1, label: 'Server', host: 'old.example', port: 8443 }];
    let fail = false;
    const registry = createServerRegistry({ showTab() {}, localDashboard: async (path, body) => {
        if (!body) return { servers };
        calls.push(body);
        if (fail) throw new Error('Connection failed');
        servers = [{ ...servers[0], label: body.label, host: body.host || 'link.example', port: body.port || 9443 }];
        return { id: 1, info: { host: servers[0].host, exits: [] } };
    } });
    await registry.read();
    assert.equal(registry.bridge.getServers()[0].id, registry.bridge.getSelected());
    const manual = { label: 'Renamed', host: 'new.example', port: 443 };
    assert.deepEqual(await registry.bridge.update('1', manual), { host: 'new.example', count: 0 });
    assert.deepEqual(calls[0], { ...manual, action: 'update', id: 1 });
    assert.equal(registry.bridge.getSelected(), '1');
    assert.equal(registry.bridge.getServers()[0].host, 'new.example');
    const link = { label: 'Link', link: 'exitflow://replacement' };
    await registry.bridge.update('1', link);
    assert.deepEqual(calls[1], { ...link, action: 'update', id: 1 });
    fail = true;
    await assert.rejects(registry.bridge.update('1', manual), /Connection failed/);
    assert.equal(registry.bridge.getServers()[0].host, 'link.example');
    await assert.rejects(registry.bridge.update('missing', manual), /not found/);
    assert.equal(calls.length, 3);
});

test('server links survive endpoint changes through their stable registration ID', async () => {
    const calls = [];
    const servers = [{ id: 1, host: 'new.example', port: 9443 }, { id: 2, host: 'old.example', port: 8443 }];
    const registry = createServerRegistry({ showTab() {}, localDashboard: async (path, body) => {
        if (!body) return { servers };
        calls.push(body);
        return { exits: [{ id: 'ef12345678', protocol: 'sstp' }] };
    } });
    const plan = await registry.removalPlan({ protocol: 'sstp', serverExit: { serverId: 1, host: 'old.example', port: 8443, id: 'ef12345678' } });
    assert.equal(plan[0].server.id, 1);
    assert.equal(calls[0].id, 1);
});

test('server links survive registration ID changes and unrelated exits remain', async () => {
    const calls = [];
    const servers = [{ id: 99, host: 'server.example', port: 8443 }];
    const registry = createServerRegistry({
        localDashboard: async (path, body) => {
            if (!body) return { servers };
            calls.push(body.request || body);
            return { exits: [{ id: 'ef12345678', protocol: body.request?.protocol || 'sstp' }] };
        }, showTab() {},
    });
    await registry.read();
    const plan = await registry.removalPlan({ protocol: 'sstp', name: 'sstp-1', serverExit: { serverId: 1, host: 'server.example', port: 8443, id: 'ef12345678' } });
    assert.deepEqual(plan.map(item => item.id), ['ef12345678']);
    assert.equal(calls[0].action, 'list');
});

test('missing server registration and failed remote deletion are reported instead of silently removing the router link', async () => {
    const registry = createServerRegistry({ localDashboard: async path => path === 'server-agent' ? { servers: [] } : {}, showTab() {} });
    await assert.rejects(registry.removalPlan({ protocol: 'sstp', name: 'sstp-1', serverExit: { serverId: 1, id: 'ef12345678' } }));
});

test('older server exits match by endpoint, port and owned interface name', async () => {
    const servers = [{ id: 1, host: 'server.example', port: 8443 }];
    const registry = createServerRegistry({
        localDashboard: async (path, body) => !body ? { servers }
            : { exits: [{ id: 'ef12345678', label: 'sstp-1', endpoint: '203.0.113.8', port: 443, protocol: 'sstp' },
                { id: 'ef87654321', label: 'other', endpoint: '203.0.113.8', port: 443, protocol: 'sstp' }] }, showTab() {},
    });
    await registry.read();
    const plan = await registry.removalPlan({ protocol: 'sstp', name: 'sstp-1', endpoint: '203.0.113.8', port: '443' });
    assert.deepEqual(plan.map(item => item.id), ['ef12345678']);
});

test('SSTP deletion removes the linked server exit before deleting the router interface', async (t) => {
    const originalFeedback = window.exitflowFeedback;
    window.exitflowFeedback = { confirm: async () => true };
    t.after(() => { window.exitflowFeedback = originalFeedback; });
    for (const fail of [false, true]) {
    const removed = [];
    const { ctx, get, calls } = fixture({ interfaces: [config()],
        serverExitsForRemoval: async request => [{ id: request.serverExit.id, server: { id: 1 } }],
        removeServerExits: async plan => {
            removed.push(plan[0].id);
            assert.equal(get(path).length, 1);
            assert.equal(get(path)[0].disabled, 'yes');
            if (fail) throw new Error('remote unavailable');
        },
    });
    const saved = { ...config(), row: get(path)[0], serverExit: { serverId: 1, id: 'ef12345678' } };
    if (fail) await assert.rejects(ctx.deleteSstp(ctx.sstpSession(), saved), /remote unavailable/);
    else await ctx.deleteSstp(ctx.sstpSession(), saved);
    assert.deepEqual(removed, ['ef12345678']);
    assert.equal(get(path).length, fail ? 1 : 0);
    assert.equal(calls.some(([method, url]) => method === 'DELETE' && url.startsWith(path + '/')), !fail);
    }
});

test('editing SSTP preserves its server association', () => {
    const { ctx } = fixture();
    const previous = { ...config(), serverExit: { serverId: 1, id: 'ef12345678' } };
    const saved = ctx.parseSstpForm(fields({ name: 'sstp-a', endpoint: '203.0.113.8', port: '443' }), previous, capabilities());
    assert.equal(saved.config.serverExit.id, 'ef12345678');
    assert.equal(JSON.parse(saved.fields.comment.slice('Exitflow SSTP '.length)).serverExit.id, 'ef12345678');
});

test('WireGuard runtime registration preserves new-interface classification and DNS defaults', () => {
    const runtime = { newWireguardInterfaceTag: 'Exitflow WireGuard interface', upstreamInterfaceTag: 'Exitflow WireGuard uplink', upstreamInterfaces: new Set() };
    registerCatalog(runtime);
    const managed = { comment: 'Exitflow WireGuard interface ' + JSON.stringify({ dns: ['9.9.9.9', '149.112.112.112'] }) };
    assert.equal(runtime.isNewWireguardInterface(managed), true);
    assert.equal(runtime.isManagedWireguardInterface({ comment: 'Exitflow WireGuard uplink' }), true);
    assert.equal(runtime.isClientRouteTarget('mv-wg-de-test'), true);
});

test('peer destination ranges reject overlapping production peer destinations', async () => {
    const { service } = fixture();
    const connection = createTunnelConnection({ ...service, live: service.state,
        parseWireGuardAddress: value => ({ address: value, path: '/ip/address' }),
        chrIpNumber: value => value.split('.').reduce((result, part) => result * 256 + Number(part), 0),
    });
    const first = connection.peerDestinationRanges('192.0.2.0/24');
    const second = connection.peerDestinationRanges('192.0.2.16/28');
    assert.ok(first[0].start <= second[0].end && second[0].start <= first[0].end);
});

test('WireGuard snapshot is generated by the production interface module', () => {
    const runtime = {
        wgCatalog: [], interfaceRows: [{ '.id': '*A', name: 'wireguard-1', disabled: 'false' }], interfaceBusy: false,
        monitoring: true, peerTests: new Map(), ifaceModemNote: () => '',
        relayBusy: false, chrDhcpBusy: false, interfacePingAllBusy: false, interfaceStatus: '', ifaceModems: [],
        modemKey: () => '', modemDisplayName: () => '', isNewWireguardInterface: () => true, mullvadUpstream: '',
        peerTrafficTests: new Map(), interfacePings: new Map(), interfacePublicIps: new Map(), ifaceModemPolicy: { byIface: new Map() },
        interfaceDnsByName: new Map(), consoleDnsRecentlyUsed: () => false, interfacePingRecord: () => null,
        interfacePingText: () => '—', publishInterfaces() {}, updateInterfaceCardStats() {},
    };
    registerInterfaceSnapshot(runtime);
    runtime.interfacePingRecord = () => null;
    assert.equal(runtime.interfacesSnapshot().cards[0].isNew, true);
});

test('WireGuard config parser validates production import data', () => {
    const runtime = {};
    registerConfigParser(runtime);
    const key = 'A'.repeat(43) + '=';
    const parsed = runtime.parseExitConfig(`[Interface]\nPrivateKey = ${key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = ${key}\nEndpoint = 203.0.113.8:51820\nAllowedIPs = 0.0.0.0/0`);
    assert.equal(parsed.peer['endpoint-port'], '51820');
    assert.equal(parsed.addresses[0].address, '10.0.0.2/32');
});

test('SSTP helper modules are production factories rather than inline HTML exports', () => {
    assert.equal(typeof createSstpCore, 'function');
    assert.equal(typeof createSstpPolicy, 'function');
    assert.equal(typeof createSstpService, 'function');
    assert.equal(typeof createTunnelConnection, 'function');
    assert.equal(typeof createTunnelProvisioning, 'function');
});

function provisioningFixture({ managed = false, target = false } = {}) {
    const calls = [], writes = [], peers = [], addresses = [], nats = [], groups = [];
    const iface = { '.id': '*A', name: 'wireguard-1', 'public-key': 'B'.repeat(43) + '=',
        ...(managed ? { comment: 'Exitflow WireGuard interface' } : {}) };
    const context = {
        rememberNode() {},
        live: { monitoring: true, tunnelCreating: false, wireguardPath: '/interface/wireguard', wireguardPeersPath: '/interface/wireguard/peers' },
        sstpSessionCurrent: () => true,
        sstpList: async (session, path) => path.startsWith('/interface/wireguard/peers?') ? structuredClone(peers)
            : path.startsWith('/interface/wireguard?') ? [iface]
            : path.startsWith('/ip/address?') ? structuredClone(addresses)
            : path.startsWith('/ip/firewall/nat?') ? structuredClone(nats) : [{ name: iface.name }],
        sstpApi: async (session, path, method, body) => {
            writes.push([path, method, body]);
            const rows = path === '/ip/address' ? addresses : path === '/ip/firewall/nat' ? nats : peers;
            if (method === 'PUT') rows.push({ '.id': '*' + writes.length.toString(16), ...body });
            if (method === 'PATCH') Object.assign(rows.find(row => path.endsWith('/' + row['.id'])), body);
        },
        assertId: value => value, isTrue: value => ['yes', 'true', true].includes(value),
        chrIpNumber: value => value.split('.').reduce((result, part) => result * 256 + Number(part), 0),
        isIpv4: value => /^\d{1,3}(\.\d{1,3}){3}$/.test(value),
        validateInterfaceName: value => value, showWireguardGroup: value => groups.push(value),
        showTab() {}, loadInterfacePanel: async () => {}, showRelayToast() {}, readAgentServers: async () => {},
        isNewWireguardInterface: () => managed,
        agentCall: async request => {
            calls.push(structuredClone(request));
            return request.action === 'create' ? { id: 'ef00000001', address: '203.0.113.8' } : { config: 'config' };
        },
    };
    registerConfigParser(context);
    Object.assign(context, createTunnelConnection(context));
    Object.assign(context, createTunnelProvisioning(context));
    const draft = { protocol: 'wireguard', session: {}, connection: { id: 1, host: 'server.example', port: 8443 },
        addresses: [{ address: '203.0.113.8', interface: 'eth0' }],
        inventory: { create_options: ['wg_optimization'] },
        ...(target ? { target: iface, inventory: { create_options: ['client_public_key'] } } : {}) };
    context.live.tunnelDraft = draft;
    const values = { address: '0', name: '', endpoint: '', allowed_address: '198.51.100.0/24' };
    return { context, draft, values, calls, writes, peers, addresses, nats, groups, iface };
}

test('peer provisioning sends the existing public key and chosen egress and returns to its interface group', async () => {
    for (const managed of [false, true]) {
        const { context, draft, values, calls, groups } = provisioningFixture({ target: true, managed });
        context.connectProvisionedTunnel = async () => {};
        assert.equal(await context.createTunnel(draft, values, () => {}), true);
        assert.equal(calls[0].client_public_key, 'B'.repeat(43) + '=');
        assert.equal(calls[0].address, '203.0.113.8');
        assert.equal(calls[0].interface, 'eth0');
        assert.deepEqual(groups, ['legacy']);
        assert.equal(context.live.tunnelDraft, null);
    }
});

test('overlapping peer destinations fail before creating a Linux exit', async () => {
    const { context, draft, values, peers, calls } = provisioningFixture({ target: true });
    peers.push({ interface: 'wireguard-1', 'allowed-address': '198.51.100.0/24' });
    await assert.rejects(context.createTunnel(draft, values, () => {}));
    assert.equal(calls.length, 0);
    assert.equal(draft.createRequest, undefined);
});

test('adding multiple peers preserves keys, addresses and peers and retries without duplicates', async () => {
    const { context, draft, addresses, peers, nats, writes } = provisioningFixture({ target: true });
    addresses.push({ interface: 'wireguard-1', address: '192.168.44.1/24' });
    for (const [index, allowed] of ['192.0.2.0/24', '198.51.100.0/24'].entries()) {
        draft.node = { id: 'ef0000000' + index, address: '203.0.113.8' };
        draft.values = { allowed_address: allowed };
        const key = (index ? 'D' : 'C').repeat(43) + '=';
        const profile = { config: `[Interface]\nAddress = 10.245.0.${index * 4 + 2}/32\n[Peer]\nPublicKey = ${key}\nEndpoint = 203.0.113.8:51820\nAllowedIPs = 0.0.0.0/0\n` };
        await context.connectProvisionedLegacyPeer(draft, profile);
        await context.connectProvisionedLegacyPeer(draft, profile);
    }
    assert.equal(peers.length, 2);
    assert.equal(addresses.length, 3);
    assert.equal(nats.length, 2);
    assert.deepEqual(nats.map(row => row['to-addresses']), ['10.245.0.2', '10.245.0.6']);
    assert.deepEqual(peers.map(row => row['allowed-address']), ['192.0.2.0/24', '198.51.100.0/24']);
    assert.ok(writes.every(([path]) => !/^\/interface\/wireguard(?:\/\*|$)/.test(path)));
    assert.ok(writes.every(([, method]) => method !== 'DELETE'));
});

test('router failure retains the Linux exit and retry does not provision another exit', async () => {
    const { context, draft, values, calls } = provisioningFixture({ target: true });
    context.connectProvisionedTunnel = async () => { throw new Error('router unavailable'); };
    await assert.rejects(context.createTunnel(draft, values, () => {}), /ef00000001/);
    assert.equal(draft.node.id, 'ef00000001');
    assert.equal(context.live.tunnelDraft, draft);
    let connected = 0;
    context.connectProvisionedTunnel = async () => { connected++; };
    await context.createTunnel(draft, values, () => {});
    assert.equal(connected, 1);
    assert.equal(calls.filter(call => call.action === 'create').length, 1);
    assert.equal(calls[0].port, undefined);
    assert.equal(context.live.tunnelDraft, null);
});

test('lost server responses retry with the same provisioning identity', async () => {
    const { context, draft, values } = provisioningFixture();
    const requests = [];
    context.agentCall = async request => {
        if (request.action === 'export') return { config: 'config' };
        requests.push(structuredClone(request));
        if (requests.length === 1) throw new Error('response lost');
        return { id: 'ef00000001' };
    };
    context.connectProvisionedTunnel = async () => {};
    await assert.rejects(context.createTunnel(draft, values, () => {}), /response lost/);
    assert.match(requests[0].request_id, /^[a-f0-9]{32}$/);
    await context.createTunnel(draft, values, () => {});
    assert.deepEqual(requests[0], requests[1]);
    assert.equal(context.live.tunnelDraft, null);
});

test('server interface creation ignores router listen ports and leaves the router untouched', async () => {
    const { context, draft, calls, writes } = provisioningFixture();
    const routerReads = [];
    context.sstpList = async (session, path) => {
        routerReads.push(path);
        return [{ 'listen-port': '51820' }];
    };
    assert.equal(await context.createTunnel(draft, { listen_port: '51820', port: '51821' }, () => {}), true);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].action, 'create');
    assert.equal(calls[0].server_interface, true);
    assert.equal(calls[0].port, '51821');
    for (const field of ['listen_port', 'address', 'interface', 'endpoint']) {
        assert.equal(Object.hasOwn(calls[0], field), false, `Server interface request excludes ${field}`);
    }
    assert.deepEqual(routerReads, []);
    assert.deepEqual(writes, []);
    assert.equal(context.live.tunnelDraft, null);
});

test('unfinished or malformed server creation never exports or changes RouterOS', async () => {
    for (const result of [{ operation: { id: 'a'.repeat(32), state: 'running' } },
        { id: 'ef00000001', operation: { state: 'running' } },
        { id: 'ef00000001', activation_pending: true }, { id: 'invalid' }]) {
        const { context, draft, values, writes } = provisioningFixture({ target: true });
        const calls = [];
        context.agentCall = async request => { calls.push(request); return result; };
        context.connectProvisionedTunnel = async () => assert.fail('RouterOS must wait for completed creation');
        await assert.rejects(context.createTunnel(draft, values, () => {}), /has not completed/);
        assert.equal(draft.node, undefined);
        assert.equal(calls.length, 1);
        assert.equal(calls[0].action, 'create');
        assert.equal(writes.length, 0);
        assert.ok(draft.createRequest.request_id, 'The same request remains available for recovery');
        assert.equal(context.live.tunnelCreating, false);
    }
});

test('agent registry deadlines release the caller when the local request never settles', async () => {
    const registry = createServerRegistry({ requestTimeout: 5, showTab() {},
        localDashboard: () => new Promise(() => {}) });
    await assert.rejects(registry.read(), /timed out/);
    assert.deepEqual(registry.bridge.getServers(), []);
});

test('late registry reads cannot restore servers removed by a newer read', async () => {
    const pending = [];
    const registry = createServerRegistry({ showTab() {},
        localDashboard: () => new Promise(resolve => pending.push(resolve)) });
    const older = registry.read();
    const newer = registry.read();
    pending[1]({ servers: [] });
    await newer;
    pending[0]({ servers: [{ id: 1, label: 'Forgotten server' }] });
    await older;
    assert.deepEqual(registry.bridge.getServers(), []);
});

function deletionFixture({ servers = [{ id: 1, host: 'server.example', port: 8443 }], exits = [], failRemove = false } = {}) {
    const calls = [];
    const registry = createServerRegistry({ showTab() {}, localDashboard: async (path, body) => {
        if (!body) return { servers };
        calls.push({ request: body.request, serverId: body.id });
        if (body.request.action === 'list') return { exits: structuredClone(exits) };
        if (failRemove) throw new Error('server deletion failed');
        exits.splice(exits.findIndex(node => node.id === body.request.id), 1);
        return { removed: body.request.id };
    } });
    return { registry, calls, exits };
}

test('server links survive registration ID changes and remove only associated exits, once', async () => {
    const { registry, calls, exits } = deletionFixture({ exits: [
        { id: 'ef12345678', protocol: 'sstp' }, { id: 'ef87654321', protocol: 'sstp' } ] });
    const request = { protocol: 'sstp', name: 'sstp-1', serverExit: { serverId: 99, host: 'server.example', port: 8443, id: 'ef12345678' } };
    await registry.remove(await registry.removalPlan(request));
    assert.deepEqual(calls.filter(call => call.request.action === 'remove').map(call => call.request.id), ['ef12345678']);
    assert.deepEqual(exits.map(row => row.id), ['ef87654321']);
    const count = calls.length;
    await registry.remove(await registry.removalPlan(request));
    assert.equal(calls.length, count + 1);
});

test('all WireGuard peer links are deleted once and unrelated exits remain', async () => {
    const { registry, calls, exits } = deletionFixture({ exits: ['ef12345678', 'ef87654321', 'ef11111111'].map(id => ({ id, protocol: 'wireguard' })) });
    const peers = ['ef12345678', 'ef87654321', 'ef12345678'].map(id => ({ comment: 'ExitFlow peer ' + id
        + ' SNAT 203.0.113.8 ' + JSON.stringify({ serverExit: { serverId: 1, host: 'server.example', port: 8443, id } }) }));
    await registry.remove(await registry.removalPlan({ protocol: 'wireguard', name: 'wireguard-1', peers }));
    assert.deepEqual(calls.filter(call => call.request.action === 'remove').map(call => call.request.id), ['ef12345678', 'ef87654321']);
    assert.deepEqual(exits.map(row => row.id), ['ef11111111']);
});

test('missing registration and failed remote deletion preserve the router link', async () => {
    for (const missing of [true, false]) {
        const { registry, calls } = deletionFixture({ servers: missing ? [] : undefined, failRemove: true,
            exits: [{ id: 'ef12345678', protocol: 'sstp' }] });
        await assert.rejects(async () => registry.remove(await registry.removalPlan({ protocol: 'sstp',
            serverExit: { serverId: 1, id: 'ef12345678' } })));
        assert.equal(calls.filter(call => call.request.action === 'remove').length, missing ? 0 : 1);
    }
});

test('an unrelated offline server does not block an older connection but its own offline server does', async () => {
    let allOffline = false;
    const registry = createServerRegistry({ showTab() {}, localDashboard: async (path, body) => {
        if (!body) return { servers: [{ id: 1, host: 'unrelated.example' }, { id: 2, host: '203.0.113.8' }] };
        if (body.id === 1 || allOffline) throw new Error('offline');
        return { exits: [{ id: 'ef12345678', label: 'sstp-1', endpoint: '203.0.113.8', port: 443, protocol: 'sstp' }] };
    } });
    const request = { protocol: 'sstp', name: 'sstp-1', endpoint: '203.0.113.8', port: 443 };
    assert.equal((await registry.removalPlan(request))[0].server.id, 2);
    allOffline = true;
    await assert.rejects(registry.removalPlan(request), /offline/);
});

test('SSTP provisioning preserves the server association with a custom interface name', async () => {
    const { service } = fixture();
    const draft = { session: service.sstpSession(), protocol: 'sstp', name: 'custom-sstp',
        connection: { id: 1, host: 'server.example', port: 8443 }, node: { id: 'ef12345678' },
        values: { name: 'custom-sstp', gateway: '192.168.1.1', uplink: 'ether1', dns: '1.1.1.1' } };
    await service.connectProvisionedTunnel(draft, { config: JSON.stringify({ endpoint: '203.0.113.8', port: 443, user: 'user', password: 'password' }) });
    const saved = [...(await service.readSstp(draft.session)).values()][0];
    assert.equal(saved.row.name, 'custom-sstp');
    assert.equal(saved.serverExit.id, 'ef12345678');
});

test('linked SSTP peer creates one CHR client and reuses it when endpoint and keepalive change', async () => {
    const { service, get } = fixture();
    const draft = { session: service.sstpSession(), protocol: 'sstp', targetKind: 'agent-interface', targetId: 'ef00000001',
        connection: { id: 1, host: 'server.example', port: 8443 }, node: { id: 'ef12345678', label: 'Peer' },
        values: { gateway: '192.168.1.1', uplink: 'ether1', dns: '1.1.1.1' } };
    const profile = { endpoint: '203.0.113.8', port: 443, user: 'user', password: 'secret', keepalive: 60 };
    await service.connectProvisionedTunnel(draft, { config: JSON.stringify(profile) });
    const [first] = [...(await service.readSstp(draft.session)).values()];
    assert.equal(first.serverExit.parent_id, draft.targetId);
    await service.connectProvisionedTunnel({ ...draft, values: {} },
        { config: JSON.stringify({ ...profile, endpoint: '203.0.113.9', port: 8443, keepalive: 80 }) });
    const [updated] = [...(await service.readSstp(draft.session)).values()];
    assert.equal(get(path).length, 1);
    assert.equal(updated.id, first.id);
    assert.equal(updated.row['keepalive-timeout'], '80');
    assert.equal(updated.endpoint, '203.0.113.9');
    assert.equal(updated.port, '8443');
    assert.equal(updated.uplink, 'ether1');
    assert.equal(updated.row['add-default-route'], 'no');
});

test('SSTP provisioning uses each exported CA on direct and CHR-forwarded endpoints and confirms rotation', async () => {
    const hash = async pem => Buffer.from(await crypto.subtle.digest('SHA-256',
        Buffer.from(pem.split('\n')[1], 'base64'))).toString('hex');
    const { service, get, calls } = fixture({ named: true, importedFingerprint: hash });
    const first = { session: service.sstpSession(), protocol: 'sstp', targetKind: 'agent-interface',
        targetId: 'ef00000001', connection: { id: 1, host: 'agent.example', port: 8443 },
        node: { id: 'efbb460788', endpoint: '203.0.113.8', endpoint_port: 443 },
        values: { gateway: '192.168.1.1', uplink: 'ether1', dns: '1.1.1.1' } };
    const exportFor = async (draft, base64) => {
        const ca = '-----BEGIN CERTIFICATE-----\n' + base64 + '\n-----END CERTIFICATE-----\n';
        return { id: draft.node.id, protocol: draft.protocol, parent_id: draft.targetId, ca, ca_sha256: await hash(ca),
            config: JSON.stringify({ endpoint: draft.node.endpoint, port: draft.node.endpoint_port, user: 'user', password: 'secret' }) };
    };
    const original = await exportFor(first, 'AQID');
    await service.connectProvisionedTunnel(first, original);
    const second = { ...first, targetId: 'ef00000002',
        node: { id: 'ef00000003', endpoint: '10.20.30.8', endpoint_port: 8444 } };
    delete second.sstpId;
    const forwarded = await exportFor(second, 'BAUG');
    await service.connectProvisionedTunnel(second, forwarded);
    const [direct, viaChr] = [...(await service.readSstp(first.session)).values()];
    assert.equal(direct.caSha256, original.ca_sha256);
    assert.equal(viaChr.caSha256, forwarded.ca_sha256);
    assert.equal(viaChr.row['connect-to'], '10.20.30.8:8444');
    assert.equal(viaChr.row['verify-server-certificate'], 'yes');
    assert.equal(viaChr.row['verify-server-address-from-certificate'], 'yes');
    assert.ok(calls.filter(call => call[1] === '/certificate/import').every(call => call[2].trusted === 'no'));
    await assert.rejects(service.connectProvisionedTunnel(first, forwarded), /مطابقت ندارد/);
    await assert.rejects(service.connectProvisionedTunnel(first, { ...original, ca_sha256: forwarded.ca_sha256 }),
        /stage=agent-export.*SHA-256 expected=.*actual=/);
    const rotated = await exportFor(first, 'BwgJ');
    const previousFeedback = window.exitflowFeedback;
    let approved = false;
    window.exitflowFeedback = { confirm: async message => {
        assert.match(message, /stage=ca-rotation/);
        assert.ok(message.includes(original.ca_sha256) && message.includes(rotated.ca_sha256));
        assert.ok(!message.includes('secret'));
        return approved;
    } };
    try {
        const before = structuredClone(get(path));
        await assert.rejects(service.connectProvisionedTunnel(first, rotated), /stage=ca-rotation/);
        assert.deepEqual(get(path), before);
        assert.equal(get('/certificate').length, 2);
        approved = true;
        await service.connectProvisionedTunnel(first, rotated);
        const [updated, unaffected] = [...(await service.readSstp(first.session)).values()];
        assert.equal(updated.caSha256, rotated.ca_sha256);
        assert.equal(unaffected.caSha256, forwarded.ca_sha256);
        assert.equal(updated.id, direct.id);
        assert.equal(get('/certificate').length, 3);
    } finally { window.exitflowFeedback = previousFeedback; }
});

test('WireGuard deletion removes server exits first and retains the interface when the server fails', async () => {
    for (const legacy of [false, true]) for (const fail of [false, true]) {
        const removed = [];
        const target = { '.id': '*A', name: 'wireguard-1', comment: legacy ? 'Exitflow WireGuard uplink' : 'Exitflow WireGuard interface' };
        const peer = { '.id': '*B', interface: target.name, comment: 'ExitFlow peer ef12345678 SNAT 203.0.113.8' };
        const runtime = { monitoring: true, busy: false, wireguardPath: '/interface/wireguard', wireguardPeersPath: '/interface/wireguard/peers',
            newWireguardInterfaceTag: 'Exitflow WireGuard interface', uplinkRoutePath: '/ip/route', uplinkStatus: {},
            interfaceToolSession: () => ({}), interfaceRequests: () => ({ apiFetch: async () => {},
                apiList: async path => path.startsWith('/interface/wireguard/peers') ? [peer] : [],
                deleteById: async (path, id) => removed.push(path + '/' + id) }),
            readUplinks: async () => [[target], []], readInterfaceAddresses: async () => [],
            isNewWireguardInterface: () => !legacy, getMullvadUpstream: () => '', setBusy() {}, assertInterfaceSession() {},
            serverExitsForRemoval: async request => { assert.equal(request.peers[0].comment, peer.comment); return [{ id: 'ef12345678' }]; },
            removeServerExits: async () => { removed.push('server'); if (fail) throw new Error('server unavailable'); },
            deleteIfaceModemRule: async () => {}, writeIfaceModemEntry: async () => {}, forgetPeerPing() {}, forgetInterfacePing() {},
            interfacePublicIps: new Map(), peerTrafficTests: new Map(), removeConsoleDns: async () => {}, refreshAll: async () => {}, setPollStatus() {} };
        registerInterfaceRemoval(runtime);
        runtime.confirmPanel = async () => true;
        if (fail) await assert.rejects(runtime.removeUplink(target), /server unavailable/);
        else await runtime.removeUplink(target);
        assert.equal(removed[0], 'server');
        assert.equal(removed.includes('/interface/wireguard/*A'), !fail);
        if (!fail) assert.ok(removed.indexOf('/interface/wireguard/peers/*B') < removed.indexOf('/interface/wireguard/*A'));
    }
});

test('WireGuard DNS metadata preserves explicit DNS, single DNS and legacy defaults', () => {
    const runtime = { newWireguardInterfaceTag: 'Exitflow WireGuard interface', upstreamInterfaceTag: 'Exitflow WireGuard uplink',
        upstreamInterfaces: new Set(), CONSOLE_DNS_SLOTS: [{ upstream: '1.1.1.1' }, { upstream: '1.0.0.1', secondary: true }] };
    registerCatalog(runtime);
    registerDnsModel(runtime);
    for (const dns of [['9.9.9.9', '149.112.112.112'], ['8.8.8.8']]) {
        const iface = { comment: runtime.newWireguardInterfaceTag + ' ' + JSON.stringify({ dns }) };
        assert.equal(runtime.isNewWireguardInterface(iface), true);
        assert.deepEqual(runtime.wireguardDnsSlots(iface).map(slot => slot.upstream), [dns[0], dns[1] || dns[0]]);
    }
    const legacy = { comment: runtime.upstreamInterfaceTag };
    assert.equal(runtime.isNewWireguardInterface(legacy), false);
    assert.equal(runtime.isManagedWireguardInterface(legacy), true);
    assert.deepEqual(runtime.wireguardDnsSlots(legacy).map(slot => slot.upstream), ['1.1.1.1', '1.0.0.1']);
});
