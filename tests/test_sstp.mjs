import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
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
    return { id: suffix, row: { name: suffix === id ? 'sstp-a' : 'sstp-b' },
        endpoint: suffix === id ? '203.0.113.8' : '203.0.113.9', port: '443', gateway: '192.168.1.1',
        uplink: 'ether1', dns: '1.1.1.1', ca: '', lan: ['192.0.2.0/24'], fallback: false };
}

function fixture({ interfaces = [], fail = () => false, memberships = [wg], active = true } = {}) {
    let count = 0;
    const calls = [];
    const rows = new Map([
        [path, interfaces.map(item => ({
            '.id': '*' + (++count).toString(16), name: item.row.name, comment: 'Exitflow SSTP ' + JSON.stringify(item),
            'connect-to': item.endpoint, port: item.port, 'add-default-route': 'false', running: 'true'
        }))],
        [list, memberships.map(row => ({ ...row }))],
        [mangle, [{ '.id': '*B0', chain: 'output', action: 'mark-routing', 'new-routing-mark': 'relay', comment: 'relay' }]],
        ['/routing/table', [{ '.id': '*C0', name: 'mv-wg-de-test', fib: 'true' }]],
        ['/ip/firewall/filter', [{ '.id': '*D0', chain: 'forward', action: 'fasttrack-connection', comment: 'existing' }]],
        ['/interface', [{ name: 'ether1', type: 'ether' }]],
        ['/ip/address', [{ interface: 'ether1', address: '192.168.1.5/24' }]]
    ]);
    const get = resource => {
        if (!rows.has(resource)) rows.set(resource, []);
        return rows.get(resource);
    };
    const ctx = vm.createContext({
        crypto: webcrypto, document: { getElementById: () => ({}) }, monitoring: true,
        latestClientRows: [{ ip, mac: 'A0:B1:C2:D3:E4:F5' }],
        interfaceToolConnected: () => true, getBaseUrl: () => 'router', getAuthHeaders: () => ({}),
        isTrue: value => [true, 'true', 'yes'].includes(value),
        isIpv4: address => /^\d{1,3}(\.\d{1,3}){3}$/.test(address) && address.split('.').every(part => +part <= 255),
        chrIpNumber: address => address.split('.').reduce((result, part) => result * 256 + Number(part), 0),
        chrFormatIp: value => [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join('.'),
        GAME_LAN_PREFIXES: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '255.255.255.255/32'],
        asList: value => Array.isArray(value) ? value : value ? [value] : [],
        asId: value => value?.['.id'], isInternalId: value => /^\*\w+$/.test(value), assertId: value => value,
        ipOnly: value => value?.split('/')[0], sameIp: (value, wanted) => value?.split('/')[0] === wanted,
        isClientRouteTarget: value => String(value).startsWith('mv-wg-'),
        isClientAddressList: value => /^(ef-sstp-|mv-wg-)/.test(value), peerFromGameList: value => value.startsWith('game-mv-wg-'),
        safeComment: value => 'UI: ' + value, flushClientConnections: async () => 1,
        parseRouteGateway: row => {
            const [gateway, iface] = (row['immediate-gw'] || row.gateway || '').split('%');
            return { gateway, iface };
        },
        apiFetch: async (url, method, data) => {
            calls.push([method, url, data]);
            if (fail(method, url, data)) throw new Error('HTTP 400: simulated sensitive error');
            const resource = url.split('?')[0];
            const base = resource.replace(/\/(?:\*[a-f0-9]+|move)$/i, '');
            const items = get(base);
            const selector = resource.slice(base.length + 1);
            if (method === 'GET') return structuredClone(items);
            if (method === 'PUT') {
                const item = { '.id': '*' + (++count).toString(16), ...data };
                if (base === route && item.gateway?.includes('%')) item.active = active ? 'true' : 'false';
                items.push(item);
                return { '.id': item['.id'] };
            }
            if (method === 'POST' && selector === 'move') {
                const from = items.findIndex(row => row['.id'] === data.numbers);
                const [item] = items.splice(from, 1);
                const to = items.findIndex(row => row['.id'] === data.destination);
                items.splice(to < 0 ? items.length : to, 0, item);
                return [];
            }
            const index = items.findIndex(row => row['.id'] === selector);
            if (index < 0) throw new Error('HTTP 404');
            if (method === 'DELETE') items.splice(index, 1);
            if (method === 'PATCH') Object.assign(items[index], data);
            return null;
        }
    });
    const module = html.slice(html.indexOf("    const SSTP_PATH ="), html.indexOf("    const CLIENT_MODEM_PREFIX"));
    vm.runInContext(module, ctx);
    return { ctx, get, calls, run: source => vm.runInContext(source, ctx) };
}

test('SSTP rules isolate multiple exits and precede existing relay output and FastTrack', async () => {
    const { ctx, get, run } = fixture();
    ctx.first = config();
    ctx.second = { ...config(otherId), fallback: true };
    await run('sstpTransaction(undo => sstpEnsurePath(sstpSession(), first, undo, true))');
    await run('sstpTransaction(undo => sstpEnsurePath(sstpSession(), second, undo, true))');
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
    await run('sstpTransaction(undo => sstpEnsurePath(sstpSession(), second, undo))');
    assert.equal(get(route).length, before);
});

test('failed provisioning and unresolved upstream roll back SSTP tables without touching WireGuard', async () => {
    for (const options of [{ active: false }, { fail: (method, url) => method === 'PUT' && url === '/ip/firewall/nat' }]) {
        const { ctx, get, run } = fixture(options);
        ctx.first = config();
        await assert.rejects(run('sstpTransaction(undo => sstpEnsurePath(sstpSession(), first, undo, true))'),
            error => !error.message.includes('sensitive'));
        assert.equal(get(route).length, 0);
        assert.deepEqual(get('/routing/table').map(row => row.name), [wg.list]);
        assert.deepEqual(get(list), [wg]);
        assert.equal(get(mangle).length, 1);
    }
});

test('device reassignment moves between WireGuard, two SSTP exits, and direct', async () => {
    const { ctx, get, run } = fixture({ interfaces: [config(), config(otherId)] });
    Object.assign(ctx, { ip, id, otherId });
    for (const target of [id, otherId, wg.list, id, '']) {
        ctx.target = target;
        await run('sstpChangeAssignment(ip, target, "console")');
        assert.deepEqual(get(list).map(row => row.list), target ? [target] : []);
        assert.equal(get(v6).length, target.startsWith('ef-sstp-') ? 1 : 0);
    }
});

test('assignment failure preserves existing WireGuard row and removes the IPv6 guard', async () => {
    const { ctx, get, run } = fixture({
        interfaces: [config()], fail: (method, url) => method === 'DELETE' && url === list + '/' + wg['.id']
    });
    Object.assign(ctx, { ip, id });
    await assert.rejects(run('sstpChangeAssignment(ip, id, "console")'));
    assert.deepEqual(get(list), [wg]);
    assert.equal(get(v6).length, 0);
});

test('SSTP list and configuration use a pinned endpoint, safe TLS defaults, and no secret in comments', async () => {
    const { ctx, calls, run } = fixture({ interfaces: [config()] });
    ctx.sample = new Map(Object.entries({
        name: 'sstp-test', user: 'test', password: 'sample-password', endpoint: 'server.example',
        gateway: '192.168.1.1', uplink: 'ether1', dns: '1.1.1.1', auth: 'mschap2', verify: true,
        port: '4443', mtu: '1460', mru: '1460', keepalive: '60', lan: '192.0.2.8/32'
    }));
    const result = run("parseSstpForm(sample, null, { endpoint: '203.0.113.8', uplinks: [{name: 'ether1'}], cas: [] })");
    assert.equal(result.fields['connect-to'], '203.0.113.8:4443');
    assert.equal(result.fields['add-default-route'], 'no');
    assert.equal(result.fields['verify-server-certificate'], 'yes');
    assert.equal(result.fields['verify-server-address-from-certificate'], 'yes');
    assert.ok(!result.fields.comment.includes('sample-password'));
    await run('readSstp(sstpSession())');
    assert.ok(calls.every(([, url]) => !url.includes('password')));
});

test('SSTP detects the directly connected active main route and prefers its distance', () => {
    const { ctx, run } = fixture();
    ctx.routes = [
        { 'dst-address': '0.0.0.0/0', active: 'true', 'routing-table': 'main', gateway: '192.168.1.1', distance: '1' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '10.0.0.1', 'immediate-gw': '10.0.0.1%ether2', distance: '2' },
        { 'dst-address': '0.0.0.0/0', active: 'true', 'routing-table': 'vpn', gateway: '192.168.1.2' },
        { 'dst-address': '0.0.0.0/0', active: 'false', gateway: '192.168.1.3' },
        { 'dst-address': '0.0.0.0/0', active: 'true', disabled: 'true', gateway: '192.168.1.4' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '172.16.0.1' }
    ];
    ctx.addresses = [{ interface: 'ether1', address: '192.168.1.5/24' }, { interface: 'ether2', address: '10.0.0.5/24' }];
    ctx.uplinks = [{ name: 'ether1' }, { name: 'ether2' }];
    assert.equal(run('sstpPathChoices(routes, addresses, uplinks).length'), 2);
    assert.equal(run('sstpPreferredPath(sstpPathChoices(routes, addresses, uplinks)).uplink'), 'ether1');
    assert.equal(run('sstpPreferredPath(sstpPathChoices(routes, addresses, uplinks), "ether2").gateway'), '10.0.0.1');
    ctx.routes[1].distance = '1';
    assert.equal(run('sstpPreferredPath(sstpPathChoices(routes, addresses, uplinks))'), null);
});

test('SSTP leaves ambiguous, tunnel-only, and multipath gateways for manual selection', () => {
    const { ctx, run } = fixture();
    ctx.routes = [
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '192.168.1.1' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '192.168.1.1%sstp-existing' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: '192.168.1.1%ether1,192.168.1.2%ether2' },
        { 'dst-address': '0.0.0.0/0', active: 'true', gateway: 'pppoe-out1' }
    ];
    ctx.addresses = [{ interface: 'ether1', address: '192.168.1.5/24' }, { interface: 'ether2', address: '192.168.1.6/24' }];
    ctx.uplinks = [{ name: 'ether1' }, { name: 'ether2' }];
    assert.equal(run('sstpPathChoices(routes, addresses, uplinks).length'), 0);
    assert.equal(run('sstpPreferredPath([])'), null);
    assert.equal(run('sstpPreferredPath([{uplink: "ether1", gateway: "192.168.1.1", distance: 1}, '
        + '{uplink: "ether1", gateway: "192.168.1.1", distance: 1}]).gateway'), '192.168.1.1');
});

test('SSTP editor generates an unused name and path, but preserves saved settings when editing', async () => {
    for (const editing of [false, true]) {
        const { ctx, get, run } = fixture({ interfaces: editing ? [config()] : [] });
        get('/system/resource').push({ version: '7.25.2' });
        get('/interface').push({ name: 'sstp-1', type: 'sstp-out' }, { name: 'sstp-2', type: 'sstp-out' });
        get(route).push({ 'dst-address': '0.0.0.0/0', active: 'true', gateway: '192.168.1.1', 'routing-table': 'main' });
        const nodes = new Map();
        ctx.document.getElementById = key => {
            if (!nodes.has(key)) nodes.set(key, {});
            return nodes.get(key);
        };
        ctx.Option = class { constructor(text, value) { this.text = text; this.value = value; } };
        ctx.setText = (node, text) => { node.textContent = text; };
        const fields = new Map();
        const namedItem = name => {
            if (!fields.has(name)) fields.set(name, { value: '', checked: false,
                replaceChildren() { this.value = ''; } });
            return fields.get(name);
        };
        Object.assign(run('sstpForm'), { elements: { namedItem }, reset() { fields.clear(); } });
        let opened = false;
        run('sstpEditor').showModal = () => { opened = true; };
        if (editing) {
            const saved = { ...config(), gateway: '192.168.1.254', dns: '9.9.9.9', fallback: true };
            get(path)[0].comment = 'Exitflow SSTP ' + JSON.stringify(saved);
            Object.assign(get(path)[0], { authentication: 'mschap2', 'max-mtu': '1400', 'max-mru': '1400',
                'keepalive-timeout': '90', 'verify-server-certificate': 'true', 'verify-server-address-from-certificate': 'true' });
            await run('readSstp(sstpSession()).then(result => { sstpInterfaces = result; })');
        }
        await run(`openSstpEditor(${editing ? JSON.stringify(id) : ''})`);
        assert.equal(opened, true);
        assert.equal(namedItem('name').value, editing ? 'sstp-a' : 'sstp-3');
        assert.equal(namedItem('name').readOnly, editing);
        assert.equal(namedItem('password').required, !editing);
        assert.equal(namedItem('gateway').value, editing ? '192.168.1.254' : '192.168.1.1');
        assert.equal(namedItem('uplink').value, 'ether1');
        assert.equal(nodes.get('sstpAdvanced').open, false);
        assert.equal(nodes.get('sstpAdvanced').hidden, !editing);
        assert.equal(nodes.get('sstpAliasField').hidden, !editing);
        assert.equal(nodes.get('sstpUplinkField').hidden, !editing);
        assert.equal(nodes.get('sstpGatewayField').hidden, !editing);
        if (editing) {
            assert.equal(namedItem('mtu').value, '1400');
            assert.equal(namedItem('dns').value, '9.9.9.9');
            assert.equal(namedItem('fallback').checked, true);
        }
        namedItem('uplink').onchange();
        assert.equal(namedItem('gateway').value, '192.168.1.1');
    }
});

test('new WireGuard creation opens an empty manual interface without server provisioning', async () => {
    const fields = new Map(['name', 'mtu'].map(name => [name, {}]));
    let opened = false;
    let peers;
    const ctx = vm.createContext({
        monitoring: true, readUplinks: async () => [[{ name: 'wireguard-1' }]],
        interfaceEditTarget: {}, configureInterfaceEditor: creating => assert.equal(creating, true),
        interfaceEditMode: {}, interfaceEditForm: { elements: { namedItem: name => fields.get(name) } },
        interfacePeerEditors: { replaceChildren: (...items) => { peers = items; } },
        paintInterfaceEditMode() {}, interfaceEditor: { showModal() { opened = true; } }
    });
    vm.runInContext(html.slice(html.indexOf('    async function openNewWireguardInterface('),
        html.indexOf('    async function openInterfaceEditor(')), ctx);
    await vm.runInContext('openNewWireguardInterface()', ctx);
    assert.equal(opened, true);
    assert.equal(ctx.interfaceEditTarget, null);
    assert.equal(ctx.interfaceEditMode.value, 'manual');
    assert.equal(fields.get('name').value, 'wireguard-2');
    assert.deepEqual(peers, []);
    assert.ok(html.includes("openTunnelCreate('sstp')"));
});

test('empty interface configuration creates no peer, address, or server request', async () => {
    const calls = [];
    const ctx = vm.createContext({
        wireguardPath: '/interface/wireguard', wireguardPeersPath: '/interface/wireguard/peers',
        uplinkRoutePath: '/ip/route', uplinkRoutesQuery: '', upstreamInterfaceTag: 'Exitflow',
        apiList: async () => [], getMullvadUpstream: () => '', availableWireGuardPort: () => '51820',
        apiFetch: async (...args) => calls.push(args)
    });
    vm.runInContext(html.slice(html.indexOf('    async function applyExitConfig('),
        html.indexOf('    const panelConfirmDialog =')), ctx);
    await vm.runInContext("applyExitConfig({settings: {mtu: '1420'}, addresses: [], peers: []}, 'wireguard-1', null, true)", ctx);
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], '/interface/wireguard');
    assert.equal(calls[0][1], 'PUT');
    assert.equal(calls[0][2].name, 'wireguard-1');
    assert.equal(calls[0][2]['private-key'], undefined);
});

test('SSTP client creation rolls back on a policy failure and reuses its identity on retry', async () => {
    let failing = true;
    const { ctx, get, run } = fixture({ memberships: [], fail: (method, url) =>
        failing && method === 'PUT' && url === '/ip/firewall/nat' });
    ctx.first = config();
    ctx.fields = { name: 'sstp-created', comment: 'Exitflow SSTP ' + JSON.stringify(ctx.first),
        'connect-to': ctx.first.endpoint, 'add-default-route': 'no' };
    await assert.rejects(run('sstpTransaction(undo => createSstpRouter(sstpSession(), first, fields, "secret", undo))'));
    assert.equal(get(path).length, 0);
    failing = false;
    await run('sstpTransaction(undo => createSstpRouter(sstpSession(), first, fields, "secret", undo))');
    await run('sstpTransaction(undo => createSstpRouter(sstpSession(), first, fields, "secret", undo))');
    assert.equal(get(path).length, 1);
    assert.equal(get(path)[0].disabled, 'no');
});

function provisioningFixture() {
    const nodes = new Map();
    const node = key => {
        if (!nodes.has(key)) nodes.set(key, { value: '', disabled: false, textContent: '',
            addEventListener() {}, replaceChildren() {}, getAttribute(name) { return this[name]; },
            setAttribute(name, value) { this[name] = value; }, focus() { this.focused = true; } });
        return nodes.get(key);
    };
    const namedItem = key => node('field:' + key);
    Object.assign(node('tunnelCreateForm'), { elements: { namedItem }, querySelectorAll: () => [], reset() {} });
    Object.assign(node('tunnelCreateDialog'), { showModal() { this.open = true; }, close() { this.open = false; } });
    const tabs = ['new', 'legacy'].map(group => Object.assign(node(group + 'Tab'), {
        dataset: { wireguardTab: group }, 'aria-controls': group + 'Panel'
    }));
    const calls = [];
    const ctx = vm.createContext({ document: { getElementById: node, querySelectorAll: () => tabs },
        crypto: webcrypto, atob, Uint8Array,
        setText: (element, text) => { element.textContent = text; },
        FormData: class { constructor() { return new Map(Object.entries({ server: '1', address: '0',
            name: '', endpoint: '', port: '', mtu: '', dns: '', client_address: '', listen_port: '', allowed_address: '0.0.0.0/0' })); } },
        interfaceToolConnected: () => true, validateInterfaceName: name => name,
        sstpList: async () => [], agentCall: async request => {
            calls.push(request);
            return request.action === 'create' ? { id: 'ef-wg-test', label: 'wireguard-1' } : { config: 'config' };
        }, showWireguardGroup() {}, showTab() {}, loadInterfacePanel: async () => {}, refreshSstp: async () => {},
        showRelayToast() {}
    });
    vm.runInContext(html.slice(html.indexOf('    function provisionedServerExit('),
        html.indexOf('    function peerServerExit(')), ctx);
    vm.runInContext(html.slice(html.indexOf('    const tunnelCreateDialog ='),
        html.indexOf('    function bindServerAgents(')), ctx);
    return { ctx, node, tabs, calls, run: source => vm.runInContext(source, ctx) };
}

function peerProvisioningFixture() {
    const fixture = provisioningFixture();
    const { ctx, run } = fixture;
    const BaseFormData = ctx.FormData;
    ctx.FormData = class extends BaseFormData {
        constructor() {
            const values = super();
            for (const key of ['dns', 'mtu', 'listen_port']) values.delete(key);
            return values;
        }
    };
    const publicKey = 'B'.repeat(43) + '=';
    const target = { '.id': '*A', name: 'wireguard-1', 'public-key': publicKey };
    const peers = [];
    const addresses = [];
    const nats = [];
    const writes = [];
    Object.assign(ctx, {
        wireguardPath: '/interface/wireguard', wireguardPeersPath: '/interface/wireguard/peers',
        isIpv4: value => /^\d{1,3}(\.\d{1,3}){3}$/.test(value) && value.split('.').every(item => +item <= 255),
        chrIpNumber: value => value.split('.').reduce((result, part) => result * 256 + Number(part), 0),
        isTrue: value => ['yes', 'true', true].includes(value), target,
        assertId: value => value,
        isNewWireguardInterface: iface => iface.comment?.startsWith('Exitflow WireGuard interface'),
        sstpList: async (session, path) => {
            if (path.startsWith('/interface/wireguard/peers?')) return structuredClone(peers);
            if (path.startsWith('/interface/wireguard?')) return [target];
            if (path.startsWith('/ip/address?')) return structuredClone(addresses);
            if (path.startsWith('/ip/firewall/nat?')) return structuredClone(nats);
            return [{ name: target.name }];
        },
        sstpApi: async (session, path, method, data) => {
            writes.push([path, method, data]);
            if (method === 'PUT') {
                const row = { '.id': '*' + writes.length, ...data };
                if (path === '/ip/address') addresses.push(row);
                if (path === '/ip/firewall/nat') nats.push(row);
                if (path === '/interface/wireguard/peers') peers.push(row);
            }
        }
    });
    vm.runInContext(html.slice(html.indexOf('    function parseWireGuardAddress('),
        html.indexOf('    function validateInterfaceName(')), ctx);
    run(`tunnelDraft = { protocol: 'wireguard', session: {}, connection: { id: 1 }, target,
        inventory: { create_options: ['client_public_key'] },
        addresses: [{ address: '203.0.113.8', interface: 'eth0' }] };`);
    return { ...fixture, target, peers, addresses, nats, writes };
}

test('explicit peer provisioning sends the existing public key and chosen egress IP', async () => {
    const { ctx, calls, run } = peerProvisioningFixture();
    ctx.connected = 0;
    await run('connectProvisionedTunnel = async () => { connected++; }; createTunnel();');
    assert.equal(calls[0].client_public_key, 'B'.repeat(43) + '=');
    assert.equal(calls[0].address, '203.0.113.8');
    assert.equal(calls[0].interface, 'eth0');
    assert.equal(ctx.connected, 1);
});

test('peer provisioning returns to the target interface group', async () => {
    for (const managed of [false, true]) {
        const { ctx, tabs, target, run } = peerProvisioningFixture();
        if (managed) target.comment = 'Exitflow WireGuard interface';
        await run('connectProvisionedTunnel = async () => {}; createTunnel();');
        assert.equal(tabs.find(tab => tab['aria-selected'] === 'true').dataset.wireguardTab, managed ? 'new' : 'legacy');
        assert.equal(run('tunnelDraft'), null);
    }
});

test('new WireGuard interface cards open peer management', async () => {
    const element = () => ({
        dataset: {}, children: [], nodes: new Map(),
        append(...items) { this.children.push(...items); },
        replaceChildren(...items) { this.children = items; },
        querySelector(selector) {
            if (!this.nodes.has(selector)) this.nodes.set(selector, element());
            return this.nodes.get(selector);
        },
        before() {}, setAttribute() {},
        getAttribute(name) { return this[name]; },
        addEventListener(event, handler) { this[event] = handler; }
    });
    const newCards = element();
    const legacyCards = element();
    const opened = [];
    const interfaces = [
        { name: 'new-wg', comment: 'new' },
        { name: 'legacy-wg' },
        { name: 'mv-wg-de-test', comment: 'new' },
        { name: 'disabled-wg', disabled: 'true', comment: 'new' }
    ];
    const ctx = vm.createContext({
        document: { createElement: element }, interfaces, mullvadUpstream: '',
        wireguardNewCards: newCards, wireguardLegacyCards: legacyCards,
        isTrue: value => value === 'true', isNewWireguardInterface: iface => iface.comment === 'new',
        relayIcon: (label, icon, style, action) => {
            const button = element();
            button.dataset.icon = icon;
            button.setAttribute('aria-label', label);
            button['aria-label'] = label;
            button.addEventListener('click', action);
            return button;
        },
        fillIfaceModemSelect() {}, ifaceModemNote() {},
        paintUplinkDns() {}, interfaceDnsByName: new Map(), updateInterfaceCardStats() {},
        runInterfaceAction: action => action(), openTunnelCreate: (protocol, target) => opened.push([protocol, target]),
        openWireguardPeerManager: target => opened.push(['manage', target])
    });
    vm.runInContext(html.slice(html.indexOf('    function renderInterfaceCards('),
        html.indexOf('    function interfacePingRecord(')), ctx);
    vm.runInContext('renderInterfaceCards(interfaces)', ctx);
    const cards = [...newCards.children, ...legacyCards.children];
    assert.equal(cards.length, interfaces.length);
    for (const iface of interfaces) {
        const card = cards.find(card => card.dataset.uplinkInterface === iface.name);
        const add = card.querySelector('footer').children.find(button => button.dataset.icon === 'peers');
        if (iface.comment === 'new') {
            assert.ok(add, iface.name);
            await add.click();
            assert.deepEqual(opened.at(-1), ['manage', iface]);
            assert.match(add.getAttribute('aria-label'), /مدیریت peer/);
        } else {
            assert.equal(add, undefined, iface.name);
        }
    }
    assert.match(html, /id="wireguardPeerManager"/);
    assert.match(html, /name="allowed-address"/);
    assert.match(html, /name="public-key"/);
    assert.match(html, /name="persistent-keepalive"/);
    assert.match(html, /name="endpoint-address"/);
    assert.match(html, /async function removeWireguardPeer\(/);
});

test('server registration, refresh and forget work without the manual node board', async () => {
    const nodes = new Map();
    const node = key => {
        if (!nodes.has(key)) nodes.set(key, {
            value: '', textContent: '',
            addEventListener(event, handler) { this[event] = handler; },
            querySelector() { return node(key + ':button'); },
            replaceChildren(...items) { this.children = items; }, reset() {}
        });
        return nodes.get(key);
    };
    const calls = [];
    const pending = [];
    const servers = [];
    const info = { host: 'server.example', exits: [] };
    const ctx = vm.createContext({
        document: { getElementById: key => {
            assert.doesNotMatch(key, /^agentNode|^agentTls|^agentLabel|^agentEndpoint/);
            return node(key);
        } },
        Option: class { constructor(label, value) { this.label = label; this.value = value; } },
        setText: (element, text) => { element.textContent = text; },
        FormData: class { constructor() { return new Map([['label', 'Server'], ['link', 'exitflow://test']]); } },
        localDashboard: async (path, data) => {
            if (!data) return { servers };
            calls.push(data);
            if (data.action === 'register') {
                servers.push({ id: 1, host: info.host, label: data.label });
                return { id: 1, info };
            }
            if (data.action === 'forget') servers.length = 0;
            return info;
        }
    });
    const run = source => vm.runInContext(source, ctx);
    run(html.slice(html.indexOf('    const agentServerForm ='), html.indexOf('    const tunnelCreateDialog =')));
    ctx.runAgent = action => { const result = action(); pending.push(result); return result; };
    run('runAgent = globalThis.runAgent;');
    run(html.slice(html.indexOf('    function bindServerAgents('), html.indexOf('    const SSTP_PATH =')));
    run('bindServerAgents()');
    node('agentServerForm').submit({ preventDefault() {} });
    await Promise.all(pending);
    assert.match(node('agentStatus').textContent, /server\.example/);
    assert.equal(node('agentRefresh').disabled, false);
    node('agentRefresh').click();
    await Promise.all(pending);
    assert.equal(calls.at(-1).request.action, 'list');
    node('agentForget').click();
    await Promise.all(pending);
    assert.equal(calls.at(-1).action, 'forget');
    assert.equal(node('agentRefresh').disabled, true);
    assert.doesNotMatch(html, /id="agentNodePanel"|id="agentNodes"|id="agentNodeDialog"/);
});

function deletionFixture({ servers = [{ id: 1, host: 'server.example', port: 8443 }], exits = [], failRemove = false } = {}) {
    const calls = [];
    const ctx = vm.createContext({
        localDashboard: async () => ({ servers }),
        agentCall: async (request, server) => {
            calls.push({ request, server });
            if (request.action === 'list') return { exits: structuredClone(exits) };
            if (failRemove) throw new Error('server deletion failed');
            exits.splice(exits.findIndex(node => node.id === request.id), 1);
            return { removed: request.id };
        }
    });
    vm.runInContext(html.slice(html.indexOf('    function provisionedServerExit('),
        html.indexOf('    function agentPeerSlots(')), ctx);
    return { ctx, calls, run: source => vm.runInContext(source, ctx) };
}

test('server links survive registration ID changes and remove only associated exits', async () => {
    const { ctx, calls, run } = deletionFixture({ exits: [
        { id: 'ef12345678', protocol: 'sstp' }, { id: 'ef87654321', protocol: 'sstp' }
    ] });
    ctx.connection = { serverId: 99, host: 'server.example', port: 8443, id: 'ef12345678' };
    await run(`serverExitsForRemoval({protocol: 'sstp', name: 'sstp-1', serverExit: connection}).then(removeServerExits)`);
    assert.deepEqual(calls.filter(call => call.request.action === 'remove').map(call => call.request.id), ['ef12345678']);
    const count = calls.length;
    await run(`serverExitsForRemoval({protocol: 'sstp', name: 'sstp-1', serverExit: connection}).then(removeServerExits)`);
    assert.equal(calls.length, count + 1);
});

test('all WireGuard peer links are deleted once and unrelated exits remain', async () => {
    const { ctx, calls, run } = deletionFixture({ exits: [
        { id: 'ef12345678', protocol: 'wireguard' }, { id: 'ef87654321', protocol: 'wireguard' },
        { id: 'ef11111111', protocol: 'wireguard' }
    ] });
    ctx.peers = ['ef12345678', 'ef87654321', 'ef12345678'].map(id => ({
        comment: 'ExitFlow peer ' + id + ' SNAT 203.0.113.8 ' + JSON.stringify({ serverExit: {
            serverId: 1, host: 'server.example', port: 8443, id
        } })
    }));
    await run("serverExitsForRemoval({protocol: 'wireguard', name: 'wireguard-1', peers}).then(removeServerExits)");
    assert.deepEqual(calls.filter(call => call.request.action === 'remove').map(call => call.request.id), ['ef12345678', 'ef87654321']);
});

test('missing server registration and a failed remote deletion are reported instead of silently removing the router link', async () => {
    for (const missing of [true, false]) {
        const { ctx, calls, run } = deletionFixture({ servers: missing ? [] : undefined,
            exits: [{ id: 'ef12345678', protocol: 'sstp' }], failRemove: true });
        ctx.link = { serverId: 1, id: 'ef12345678' };
        await assert.rejects(run("serverExitsForRemoval({protocol: 'sstp', serverExit: link}).then(removeServerExits)"));
        assert.equal(calls.filter(call => call.request.action === 'remove').length, missing ? 0 : 1);
    }
});

test('older connections are matched by endpoint, port and owned name before server removal', async () => {
    const { calls, run } = deletionFixture({ exits: [
        { id: 'ef12345678', label: 'sstp-1', endpoint: '203.0.113.8', port: 443, protocol: 'sstp' },
        { id: 'ef87654321', label: 'other', endpoint: '203.0.113.8', port: 443, protocol: 'sstp' }
    ] });
    await run("serverExitsForRemoval({protocol: 'sstp', name: 'sstp-1', endpoint: '203.0.113.8', port: '443'}).then(removeServerExits)");
    assert.deepEqual(calls.filter(call => call.request.action === 'remove').map(call => call.request.id), ['ef12345678']);
});

test('an unrelated offline server does not block removing an older connection', async () => {
    const { ctx, run } = deletionFixture({ servers: [
        { id: 1, host: 'unrelated.example', port: 8443 }, { id: 2, host: '203.0.113.8', port: 8443 }
    ] });
    ctx.agentCall = async (request, server) => {
        if (server.id === 1) throw new Error('unrelated offline');
        return { exits: [{ id: 'ef12345678', label: 'sstp-1', endpoint: '203.0.113.8', port: 443, protocol: 'sstp' }] };
    };
    const plan = await run("serverExitsForRemoval({protocol: 'sstp', name: 'sstp-1', endpoint: '203.0.113.8', port: 443})");
    assert.equal(plan.length, 1);
    assert.equal(plan[0].server.id, 2);
    ctx.agentCall = async () => { throw new Error('offline'); };
    await assert.rejects(run("serverExitsForRemoval({protocol: 'sstp', name: 'sstp-1', endpoint: '203.0.113.8', port: 443})"));
});

test('SSTP deletion removes the linked server exit before deleting the router interface', async () => {
    for (const fail of [false, true]) {
        const { ctx, get, calls, run } = fixture({ interfaces: [config()] });
        const remoteCalls = [];
        Object.assign(ctx, { window: { confirm: () => true },
            serverExitsForRemoval: async request => {
                assert.equal(request.serverExit.id, 'ef12345678');
                return [{ id: 'ef12345678', server: { id: 1 } }];
            },
            removeServerExits: async plan => {
                remoteCalls.push(plan[0].id);
                assert.equal(get(path).length, 1);
                assert.equal(get(path)[0].disabled, 'yes');
                if (fail) throw new Error('remote unavailable');
            }
        });
        ctx.saved = { ...config(), row: get(path)[0], serverExit: { serverId: 1, id: 'ef12345678' } };
        if (fail) await assert.rejects(run('deleteSstp(sstpSession(), saved)'), /remote unavailable/);
        else await run('deleteSstp(sstpSession(), saved)');
        assert.deepEqual(remoteCalls, ['ef12345678']);
        assert.equal(get(path).length, fail ? 1 : 0);
        assert.equal(calls.some(([method, url]) => method === 'DELETE' && url.startsWith(path + '/')), !fail);
    }
});

test('editing SSTP preserves its server association', () => {
    const { ctx, run } = fixture();
    ctx.previous = { ...config(), serverExit: { serverId: 1, id: 'ef12345678' } };
    ctx.data = new Map(Object.entries({ name: 'sstp-a', user: 'user', endpoint: '203.0.113.8',
        gateway: '192.168.1.1', uplink: 'ether1', dns: '1.1.1.1', auth: 'mschap2',
        port: '443', mtu: '1460', mru: '1460', keepalive: '60' }));
    const saved = run("parseSstpForm(data, previous, {uplinks: [{name: 'ether1'}], cas: []})");
    assert.equal(saved.config.serverExit.id, 'ef12345678');
    assert.equal(JSON.parse(saved.fields.comment.slice('Exitflow SSTP '.length)).serverExit.id, 'ef12345678');
});

test('saving an imported SSTP connection keeps the server link after choosing a custom name', async () => {
    const { ctx, run } = fixture();
    ctx.FormData = class { constructor() { return new Map(Object.entries({
        name: 'custom-sstp', user: 'user', password: 'password', endpoint: '203.0.113.8',
        gateway: '192.168.1.1', uplink: 'ether1', dns: '1.1.1.1', auth: 'mschap2', verify: true,
        port: '443', mtu: '1460', mru: '1460', keepalive: '60'
    })); } };
    ctx.sstpCapabilities = async () => ({ uplinks: [{ name: 'ether1' }], cas: [] });
    ctx.createSstpRouter = async (session, config, fields) => { ctx.savedFields = fields; };
    ctx.refreshSstp = async () => {};
    ctx.sstpStatus = () => {};
    Object.assign(run('sstpForm'), { elements: { namedItem: () => ({ value: '' }) } });
    run('sstpEditor').close = () => {};
    await run("sstpEditorServerExit = {serverId: 1, id: 'ef12345678'}; saveSstp()");
    const saved = JSON.parse(ctx.savedFields.comment.slice('Exitflow SSTP '.length));
    assert.equal(saved.serverExit.id, 'ef12345678');
    assert.equal(ctx.savedFields.name, 'custom-sstp');
});

test('WireGuard deletion removes server exits first and retains the interface when the server fails', async () => {
    for (const { fail, legacy } of [
        { fail: false, legacy: false }, { fail: true, legacy: false },
        { fail: false, legacy: true }, { fail: true, legacy: true }
    ]) {
        const removed = [];
        const target = { '.id': '*A', name: 'wireguard-1', comment: legacy ? 'Exitflow WireGuard uplink' : 'Exitflow WireGuard interface' };
        const peer = { '.id': '*B', interface: target.name, comment: 'ExitFlow peer ef12345678 SNAT 203.0.113.8' };
        const ctx = vm.createContext({ target, monitoring: true, busy: false,
            wireguardPath: '/interface/wireguard', wireguardPeersPath: '/interface/wireguard/peers',
            newWireguardInterfaceTag: 'Exitflow WireGuard interface', uplinkRoutePath: '/ip/route', uplinkStatus: {},
            readUplinks: async () => [[target], []],
            apiList: async path => path.startsWith('/interface/wireguard/peers') ? [peer] : [],
            readInterfaceAddresses: async () => [],
            isNewWireguardInterface: () => !legacy, getMullvadUpstream: () => '',
            confirmPanel: async () => true, setBusy: () => {},
            serverExitsForRemoval: async request => {
                assert.equal(request.peers[0].comment, peer.comment);
                return [{ id: 'ef12345678' }];
            },
            removeServerExits: async () => { removed.push('server'); if (fail) throw new Error('server unavailable'); },
            deleteById: async (path, id) => { removed.push(path + '/' + id); },
            deleteIfaceModemRule: async () => {}, writeIfaceModemEntry: async () => {},
            forgetPeerPing() {}, forgetInterfacePing() {},
            interfacePublicIps: new Map(), peerTrafficTests: new Map(), removeConsoleDns: async () => {},
            refreshAll: async () => {}, setPollStatus() {}
        });
        vm.runInContext(html.slice(html.indexOf('    async function removeUplink('),
            html.indexOf('    function interfaceToolSession(')), ctx);
        if (fail) await assert.rejects(vm.runInContext('removeUplink(target)', ctx), /server unavailable/);
        else await vm.runInContext('removeUplink(target)', ctx);
        assert.equal(removed[0], 'server');
        assert.equal(removed.includes('/interface/wireguard/*A'), !fail);
        if (!fail) assert.ok(removed.indexOf('/interface/wireguard/peers/*B') < removed.indexOf('/interface/wireguard/*A'));
    }
});

test('overlapping peer destinations fail before creating a Linux exit', async () => {
    const { peers, calls, node, run } = peerProvisioningFixture();
    peers.push({ '.id': '*P', interface: 'wireguard-1', 'allowed-address': '192.0.2.0/24' });
    await run('createTunnel()');
    assert.equal(calls.length, 0);
    assert.match(node('tunnelCreateStatus').textContent, /هم‌پوشانی/);
});

test('adding multiple peers preserves interface keys, addresses and peers and retries without duplicates', async () => {
    const { ctx, peers, addresses, nats, writes, run } = peerProvisioningFixture();
    addresses.push({ interface: 'wireguard-1', address: '192.168.44.1/24' });
    const serverKey = 'C'.repeat(43) + '=';
    const profile = (address, key) => `[Interface]\nAddress = ${address}/32\n[Peer]\nPublicKey = ${key}\nEndpoint = 203.0.113.8:51820\nAllowedIPs = 0.0.0.0/0\n`;
    for (const [index, allowed] of ['192.0.2.0/24', '198.51.100.0/24'].entries()) {
        ctx.profile = { config: profile('10.245.0.' + (index * 4 + 2), index ? 'D'.repeat(43) + '=' : serverKey) };
        ctx.nodeId = 'ef0000000' + index;
        ctx.allowed = allowed;
        await run('tunnelDraft.node = {id: nodeId}; tunnelDraft.values = {allowed_address: allowed}; connectProvisionedPeer(tunnelDraft, profile)');
        await run('connectProvisionedPeer(tunnelDraft, profile)');
    }
    assert.equal(peers.length, 2);
    assert.equal(addresses.length, 3);
    assert.equal(nats.length, 2);
    assert.deepEqual(nats.map(row => row['to-addresses']), ['10.245.0.2', '10.245.0.6']);
    assert.deepEqual(peers.map(row => row['allowed-address']), ['192.0.2.0/24', '198.51.100.0/24']);
    assert.ok(writes.every(([path]) => !/^\/interface\/wireguard(?:\/\*|$)/.test(path)));
    assert.equal(writes.filter(([, method]) => method === 'DELETE').length, 0);
});

test('WireGuard subtabs show one content panel and maintain keyboard focus', () => {
    const { tabs, node, run } = provisioningFixture();
    run('showWireguardGroup("legacy", true)');
    assert.equal(node('newPanel').hidden, true);
    assert.equal(node('legacyPanel').hidden, false);
    assert.equal(tabs[0]['aria-selected'], 'false');
    assert.equal(tabs[0].tabIndex, -1);
    assert.equal(tabs[1]['aria-selected'], 'true');
    assert.equal(tabs[1].focused, true);
});

test('a router failure retains the Linux exit and retry does not create another server exit', async () => {
    const { ctx, node, calls, run } = provisioningFixture();
    await run(`tunnelDraft = { protocol: 'wireguard', session: {}, connection: { id: 1 },
        addresses: [{ address: '203.0.113.8', interface: 'eth0' }] };
        connectProvisionedTunnel = async () => { throw new Error('router unavailable'); };
        createTunnel();`);
    assert.equal(calls.filter(call => call.action === 'create').length, 1);
    assert.equal(node('tunnelCreateSave').textContent, 'تلاش مجدد اتصال روتر');
    assert.ok(node('tunnelCreateStatus').textContent.includes('ef-wg-test'));
    assert.equal(run('tunnelDraft.node.id'), 'ef-wg-test');
    ctx.connected = 0;
    await run('connectProvisionedTunnel = async () => { connected++; }; createTunnel();');
    assert.equal(calls.filter(call => call.action === 'create').length, 1);
    assert.equal(ctx.connected, 1);
    assert.equal(run('tunnelDraft'), null);
    assert.equal(calls[0].port, undefined);
});

test('a lost server response is retried with the same provisioning identity', async () => {
    const { ctx, node, run } = provisioningFixture();
    const requests = [];
    ctx.agentCall = async request => {
        if (request.action === 'export') return { config: 'config' };
        requests.push(structuredClone(request));
        if (requests.length === 1) throw new Error('response lost');
        return { id: 'recovered-exit', label: request.label };
    };
    await run(`tunnelDraft = { protocol: 'wireguard', session: {}, connection: { id: 1 },
        addresses: [{ address: '203.0.113.8', interface: 'eth0' }] };
        connectProvisionedTunnel = async () => {}; createTunnel();`);
    assert.ok(node('tunnelCreateStatus').textContent.includes('response lost'));
    assert.match(requests[0].request_id, /^[a-f0-9]{32}$/);
    await run('createTunnel()');
    assert.deepEqual(requests[0], requests[1]);
    assert.equal(run('tunnelDraft'), null);
});

test('router listen port conflicts fail before Linux exit provisioning', async () => {
    const { ctx, calls, node, run } = provisioningFixture();
    ctx.FormData = class { constructor() { return new Map(Object.entries({ server: '1', address: '0',
        name: '', endpoint: '', dns: '', listen_port: '51820' })); } };
    ctx.wireguardPath = '/interface/wireguard';
    ctx.sstpList = async (session, path) => path.startsWith('/interface/wireguard') ? [{ 'listen-port': '51820' }] : [];
    await run(`tunnelDraft = { protocol: 'wireguard', session: {}, connection: { id: 1 },
        addresses: [{ address: '203.0.113.8', interface: 'eth0' }] }; createTunnel();`);
    assert.equal(calls.length, 0);
    assert.ok(node('tunnelCreateStatus').textContent.includes('Listen Port'));
    assert.equal(run('tunnelDraft.createRequest'), undefined);
});

test('SSTP CA import trusts only the exact exported certificate and removes its temporary file', async () => {
    const { ctx, run } = provisioningFixture();
    const pem = '-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n';
    const fingerprint = Buffer.from(await webcrypto.subtle.digest('SHA-256', new Uint8Array([1, 2, 3]))).toString('hex');
    for (const matching of [true, false]) {
        const calls = [];
        let imported = false;
        ctx.pem = pem;
        ctx.isTrue = value => ['true', 'yes', true].includes(value);
        ctx.sstpRowPath = (path, row) => path + '/' + row['.id'];
        ctx.sstpList = async (session, path) => path.startsWith('/file') ? [{ '.id': '*F', name: calls[0][2].name }]
            : imported ? [{ '.id': '*C', name: 'server-ca', authority: 'true', trusted: 'false',
                fingerprint: matching ? fingerprint : 'different' }] : [];
        ctx.sstpApi = async (session, path, method, body) => {
            calls.push([path, method, body]);
            if (path === '/certificate/import') imported = true;
        };
        if (matching) assert.equal(await run('importTunnelCa({}, pem)'), 'server-ca');
        else await assert.rejects(run('importTunnelCa({}, pem)'));
        assert.ok(calls.some(([path, method, body]) => path === '/file/remove' && method === 'POST'
            && body.numbers === calls[0][2].name));
        assert.equal(calls.some(([path, method]) => path === '/certificate/*C' && method === 'PATCH'), matching);
    }
});

test('WireGuard DNS settings survive router metadata and preserve legacy classification', () => {
    const ctx = vm.createContext({ isIpv4: value => /^\d{1,3}(\.\d{1,3}){3}$/.test(value) });
    vm.runInContext(html.slice(html.indexOf('    const upstreamInterfaceTag ='),
        html.indexOf('    const upstreamRouteTag =')), ctx);
    vm.runInContext(html.slice(html.indexOf('    const CONSOLE_DNS_SLOTS ='),
        html.indexOf('    const CONSOLE_DNS_ANCHOR =')), ctx);
    const run = source => vm.runInContext(source, ctx);
    ctx.iface = { comment: 'Exitflow WireGuard interface ' + JSON.stringify({ dns: ['9.9.9.9', '149.112.112.112'] }) };
    assert.equal(run('isNewWireguardInterface(iface)'), true);
    assert.deepEqual(Array.from(run('wireguardDnsSlots(iface)'), slot => slot.upstream), ['9.9.9.9', '149.112.112.112']);
    ctx.iface = { comment: 'Exitflow WireGuard interface ' + JSON.stringify({ dns: ['8.8.8.8'] }) };
    assert.deepEqual(Array.from(run('wireguardDnsSlots(iface)'), slot => slot.upstream), ['8.8.8.8', '8.8.8.8']);
    ctx.iface = { comment: 'Exitflow WireGuard uplink' };
    assert.equal(run('isNewWireguardInterface(iface)'), false);
    assert.equal(run('isManagedWireguardInterface(iface)'), true);
    assert.deepEqual(Array.from(run('wireguardDnsSlots(iface)'), slot => slot.upstream), ['1.1.1.1', '1.0.0.1']);
});
