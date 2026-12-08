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

test('new WireGuard creation opens server provisioning while the existing editor stays available', async () => {
    const opened = [];
    const ctx = vm.createContext({
        openTunnelCreate: async protocol => opened.push(protocol)
    });
    vm.runInContext(html.slice(html.indexOf('    async function openNewWireguardInterface('),
        html.indexOf('    async function openInterfaceEditor(')), ctx);
    await vm.runInContext('openNewWireguardInterface()', ctx);
    assert.deepEqual(opened, ['wireguard']);
    assert.ok(html.includes("openTunnelCreate('sstp')"));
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
            name: '', endpoint: '', port: '', mtu: '', dns: '', client_address: '', listen_port: '' })); } },
        interfaceToolConnected: () => true, validateInterfaceName: name => name,
        sstpList: async () => [], agentCall: async request => {
            calls.push(request);
            return request.action === 'create' ? { id: 'ef-wg-test', label: 'wireguard-1' } : { config: 'config' };
        }, showWireguardGroup() {}, showTab() {}, loadInterfacePanel: async () => {}, refreshSstp: async () => {},
        showRelayToast() {}
    });
    vm.runInContext(html.slice(html.indexOf('    const tunnelCreateDialog ='),
        html.indexOf('    function bindServerAgents(')), ctx);
    return { ctx, node, tabs, calls, run: source => vm.runInContext(source, ctx) };
}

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
        assert.ok(calls.some(([path, method]) => path === '/file/*F' && method === 'DELETE'));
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
