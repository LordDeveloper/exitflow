import { isTrue, isIpv4, endpointParts, ipOnly, assertId, asList } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.availableWireGuardPort = function availableWireGuardPort(interfaces) {
    const used = new Set(interfaces.map(iface => Number(iface['listen-port'])));
    for (let port = 49152; port <= 65535; port += 1) {
        if (!used.has(port)) return String(port);
    }
    throw new Error('پورت محلی آزاد برای WireGuard پیدا نشد');
};

runtime.setPeerDisabledState = async function setPeerDisabledState(ifaceName, disable, ifaces, session = runtime.interfaceToolSession(null)) {
    const { apiFetch, apiList } = runtime.interfaceRequests(session);
    ifaces ??= await apiList('/interface/wireguard?.proplist=.id,name,listen-port');
    const target = ifaces.find((item) => item.name === ifaceName);
    if (!target || !target['.id']) {
        throw new Error(`اینترفیس ${ifaceName} در روتر پیدا نشد`);
    }
    const changes = { disabled: disable ? 'true' : 'false' };
    if (!disable && ifaceName.startsWith('mv-wg-')) {
        const port = Number(target['listen-port']);
        if (!port || ifaces.some(iface => iface.name !== ifaceName && Number(iface['listen-port']) === port)) {
            changes['listen-port'] = runtime.availableWireGuardPort(ifaces);
        }
    }
    await apiFetch(`/interface/wireguard/${assertId(target['.id'])}`, 'PATCH', changes);
    Object.assign(target, changes);
};

runtime.bounceWireGuardInterface = async function bounceWireGuardInterface(ifaceName, session = runtime.interfaceToolSession(null)) {
    const { apiList, deleteById } = runtime.interfaceRequests(session);
    await runtime.setPeerDisabledState(ifaceName, true, undefined, session);
    await new Promise((r) => setTimeout(r, 900));
    await runtime.setPeerDisabledState(ifaceName, false, undefined, session);
    if (ifaceName.startsWith('mv-wg-')) {
        await runtime.ensurePeerDataPath(ifaceName, session).catch(() => { runtime.assertInterfaceSession(session); });
    }
    // Drop stale handshake connections so the peer negotiates again immediately.
    try {
        const peers = await apiList('/interface/wireguard/peers?.proplist=interface,endpoint-address,current-endpoint-address');
        const epIps = peers
            .filter((p) => p.interface === ifaceName)
            .map((p) => ipOnly(p['current-endpoint-address'] || p['endpoint-address'] || ''))
            .filter(isIpv4);
        if (epIps.length) {
            const conns = await apiList('/ip/firewall/connection?.proplist=.id,dst-address');
            const stale = conns.filter((c) => c['.id'] && epIps.includes(ipOnly(c['dst-address'])));
            for (const c of stale) {
                await deleteById('/ip/firewall/connection', c['.id']).catch(() => { runtime.assertInterfaceSession(session); });
            }
        }
    } catch { runtime.assertInterfaceSession(session); /* optional handshake flush */ }
    runtime.resetSpeedWindow();
};

runtime.restartAfterModemChange = async function restartAfterModemChange(iface, session, portBefore = iface['listen-port']) {
    if (isTrue(iface.disabled)) return;
    const path = '/interface/wireguard/' + assertId(iface['.id']);
    const router = (endpoint, method, body) => runtime.apiFetch(endpoint, method, body, 12000, session);
    await router(path, 'PATCH', { disabled: 'true' });
    try {
        // Clear only UDP handshake records sourced from this router and this interface's ports.
        const ports = new Set([String(portBefore || ''), String(iface['listen-port'] || '')]);
        ports.delete('');
        ports.delete('0');
        if (ports.size) {
            try {
                const [peers, addresses, connections] = await Promise.all([
                    router(runtime.wireguardPeersPath + '?.proplist=interface,endpoint-address,current-endpoint-address'),
                    router('/ip/address?.proplist=address'),
                    router('/ip/firewall/connection?.proplist=.id,protocol,src-address,dst-address')
                ]).then(results => results.map(asList));
                const endpoints = new Set(peers.filter(peer => peer.interface === iface.name)
                    .flatMap(peer => [peer['endpoint-address'], peer['current-endpoint-address']]).filter(isIpv4));
                const local = new Set(addresses.map(row => ipOnly(row.address)));
                for (const row of connections) {
                    const src = endpointParts(row['src-address']);
                    if (row['.id'] && runtime.isUdpProtocol(row.protocol) && ports.has(src.port) && local.has(src.ip)
                        && endpoints.has(ipOnly(row['dst-address']))) {
                        await router('/ip/firewall/connection/' + assertId(row['.id']), 'DELETE').catch(() => {});
                    }
                }
            } catch { /* The restart can proceed without an optional connection cleanup. */ }
        }
        await new Promise(resolve => setTimeout(resolve, 900));
    } finally {
        await router(path, 'PATCH', { disabled: 'false' });
    }
};
}
