import { webcrypto } from 'node:crypto';
import { createServerRegistry } from '../frontend/src/features/server-agents/registry.js';
import { createSstpService } from '../frontend/src/features/sstp/service.js';
import { asId, asList, assertId, ipOnly, isInternalId, isIpv4, isTrue, safeComment, sameIp } from '../frontend/src/shared/router/utilities.js';

if (!globalThis.crypto?.subtle) Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
if (!globalThis.window) globalThis.window = { addEventListener() {}, dispatchEvent() {}, confirm: () => true };
if (!globalThis.Event) globalThis.Event = class Event { constructor(type) { this.type = type; } };
if (!globalThis.CustomEvent) globalThis.CustomEvent = class CustomEvent extends Event {
    constructor(type, init = {}) { super(type); this.detail = init.detail; }
};

export function createSstpFixture({ interfaces = [], memberships = [], fail = () => false, active = true,
    existing = [], shape = row => ({ '.id': row['.id'] }), rowId = null, named = false,
    fileId, certificateId, trusted = false, fingerprint = '', serverExitsForRemoval = null,
    removeServerExits = null, importedFingerprint = fingerprint } = {}) {
    const sstpPath = '/interface/sstp-client';
    const rows = new Map([
        [sstpPath, structuredClone(existing)],
        ['/ip/firewall/address-list', structuredClone(memberships)],
        ['/ip/firewall/mangle', [{ '.id': '*B0', chain: 'output', action: 'mark-routing', 'new-routing-mark': 'relay', comment: 'relay' }]],
        ['/routing/table', [{ '.id': '*C0', name: 'mv-wg-de-test', fib: 'true' }]],
        ['/ip/firewall/filter', [{ '.id': '*D0', chain: 'forward', action: 'fasttrack-connection', comment: 'existing' }]],
        ['/interface', [{ '.id': '*I0', name: 'ether1', type: 'ether' }, ...interfaces.map((item, index) => ({
            '.id': '*I' + (index + 1), name: item.row?.name || item.name,
            comment: item.row ? 'Exitflow SSTP ' + JSON.stringify(item) : item.comment, type: item.type || 'sstp-out',
            'connect-to': item.endpoint, port: item.port, 'add-default-route': 'false', running: 'true',
        }))]],
        ['/ip/address', [{ interface: 'ether1', address: '192.168.1.5/24' }]],
        ['/routing/rule', []], ['/ip/route', []], ['/ip/firewall/nat', []], ['/ipv6/firewall/filter', []],
        ['/log', []], ['/file', []], ['/certificate', []], ['/system/resource', [{ version: '7.25.2' }]],
    ]);
    const calls = [];
    let count = 0;
    const get = resource => {
        if (!rows.has(resource)) rows.set(resource, []);
        return rows.get(resource);
    };
    const resources = [...rows.keys()].sort((left, right) => right.length - left.length);
    const failRequest = (method, url, body) => {
        if (fail(method, url, body)) throw new Error('HTTP 400: simulated sensitive error');
    };
    const apiFetch = async (url, method = 'GET', body = null) => {
        calls.push([method, url, body]);
        const resource = url.split('?')[0];
        if (resource === '/ping') {
            return [{ sent: body.count, received: body.count, 'avg-rtt': '3ms' }];
        }
        if (resource === '/file/remove') {
            failRequest(method, resource, body);
            const files = get('/file');
            const index = files.findIndex(row => row.name === body.numbers);
            if (index < 0) throw new Error('HTTP 400: file not found');
            files.splice(index, 1);
            return null;
        }
        if (resource === '/certificate/import') {
            get('/certificate').push({ ...(certificateId === undefined ? {} : { '.id': certificateId }),
                name: get('/certificate').length ? 'CA / #?% ' + (get('/certificate').length + 1) : 'CA / #?%',
                fingerprint: typeof importedFingerprint === 'function'
                    ? await importedFingerprint(get('/file').find(row => row.name === body['file-name'])?.contents)
                    : importedFingerprint,
                'key-usage': 'key-cert-sign,crl-sign', trusted: body.trusted || 'yes' });
            failRequest(method, resource, body);
            return null;
        }
        const base = resources.find(value => resource === value || resource.startsWith(value + '/'));
        if (!base) throw new Error('HTTP 404: unknown resource');
        const items = get(base);
        if (method === 'GET') {
            failRequest(method, resource, body);
            return structuredClone(items);
        }
        if (method === 'PUT') {
            const id = base === '/file' ? fileId : rowId === '__generated__' ? '*' + (++count).toString(16) : rowId;
            const row = { ...body, ...(id == null ? {} : { '.id': id }) };
            if (base === '/ip/route' && row.gateway?.includes('%')) row.active = active ? 'true' : 'false';
            items.push(row);
            const result = shape(row);
            failRequest(method, resource, body);
            return result;
        }
        if (resource === base + '/move') {
            failRequest(method, resource, body);
            const from = items.findIndex(row => row['.id'] === body.numbers);
            const [item] = items.splice(from, 1);
            const to = items.findIndex(row => row['.id'] === body.destination);
            items.splice(to < 0 ? items.length : to, 0, item);
            return [];
        }
        const selector = decodeURIComponent(resource.slice(base.length + 1));
        const index = items.findIndex(row => row['.id'] === selector || (named && row.name === selector));
        if (index < 0) throw new Error('HTTP 404: row not found');
        failRequest(method, resource, body);
        if (method === 'PATCH') Object.assign(items[index], body);
        else if (method === 'DELETE') items.splice(index, 1);
        else throw new Error('HTTP 405: unsupported method');
        return null;
    };

    const servers = [];
    const localDashboard = async (path, body) => {
        if (path === 'server-agent') {
            if (!body) return { servers };
            if (body.action === 'register') {
                const server = { id: 1, host: 'server.example', port: 8443, label: body.label };
                servers.push(server);
                return { id: server.id, info: { host: server.host, exits: [] } };
            }
            if (body.action === 'forget') servers.splice(0);
            if (body.action === 'request') return { exits: [] };
        }
        return {};
    };
    const registry = createServerRegistry({ localDashboard, showTab() {} });
    if (trusted) get('/certificate').push({ name: 'existing CA', fingerprint, authority: 'yes', trusted: 'yes' });
    const shared = {
        monitoring: true, busy: false, clientConnectionGeneration: 0,
        GAME_LAN_PREFIXES: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '255.255.255.255/32'],
        latestClientRows: [{ ip: '192.168.10.50', mac: 'A0:B1:C2:D3:E4:F5' }], wgCatalog: [],
        navigationSnapshot: { tab: 'sstp' }, wireguardPath: '/interface/wireguard',
        wireguardPeersPath: '/interface/wireguard/peers', newWireguardInterfaceTag: 'Exitflow WireGuard interface',
    };
    const hooks = {
        getBaseUrl: () => 'router', getAuthHeaders: () => ({ Authorization: 'test' }),
        interfaceToolConnected: () => true, apiFetch, asList, isInternalId, assertId, asId, isIpv4,
        chrIpNumber: address => address.split('.').reduce((result, part) => result * 256 + Number(part), 0),
        chrFormatIp: value => [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join('.'),
        isClientRouteTarget: value => /^mv-wg-[A-Za-z0-9._-]+$/.test(String(value || '')),
        isTrue,
        parseRouteGateway: row => {
            const [gateway, iface] = (row['immediate-gw'] || row.gateway || '').split('%');
            return { gateway, iface };
        },
        sameIp, isClientAddressList: value => /^(ef-sstp-|mv-wg-)/.test(value),
        peerFromGameList: value => value.startsWith('game-mv-wg-'), flushClientConnections: async () => 1,
        makeLeaseStatic: async () => {}, ipOnly, safeComment, localDashboard,
        serverExitsForRemoval: serverExitsForRemoval || (async () => []),
        removeServerExits: removeServerExits || (async () => []), clientsForPeer: () => [],
        formatBytes: value => String(value), formatAge: value => String(value), summarizePing: ([row]) => ({ sent: Number(row.sent), received: Number(row.received), avg: row['avg-rtt'] }),
        pingMilliseconds: () => null, showTab() {}, openAddClientModal() {}, setBusy() {},
        showRelayToast() {}, showWireguardGroup() {}, loadInterfacePanel: async () => {},
        parseExitConfig: () => ({ addresses: [], peer: {}, settings: {} }),
        isNewWireguardInterface: () => false, applyExitConfig: async () => {}, parseWireGuardAddress: () => null,
        validateInterfaceName: name => name,
        parseModemKey: value => {
            const [gateway, iface] = value.split('%');
            return isIpv4(gateway) && iface ? { gateway, iface } : null;
        },
    };
    const service = createSstpService({ live: shared, hooks, registry });
    const ctx = { ...service, ...hooks, live: service.state, registry, get, calls };
    return { ctx, service, session: service.sstpSession(), get, calls, registry };
}
