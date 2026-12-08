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
