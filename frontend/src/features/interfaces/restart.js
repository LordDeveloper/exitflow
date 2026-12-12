import { isTrue, isIpv4, endpointParts, ipOnly, assertId } from '../../shared/router/utilities.js';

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

runtime.restartAfterModemChanges = async function restartAfterModemChanges(changes, session) {
    const { apiFetch, apiList, deleteById } = runtime.interfaceRequests(session);
    const enabled = changes.filter(({ iface }) => !isTrue(iface.disabled));
    if (!enabled.length) return [];
    const failed = [];
    const patch = (iface, disabled) => apiFetch('/interface/wireguard/' + assertId(iface['.id']), 'PATCH', { disabled });
    const stopped = await Promise.all(enabled.map(async change => {
        try {
            await patch(change.iface, 'true');
            return change;
        } catch (error) {
            failed.push(change.iface.name + ' · ' + error.message);
            return null;
        }
    }));
    try {
        if (stopped.some(Boolean)) {
            const [peers, addresses, connections] = await Promise.all([
                apiList(runtime.wireguardPeersPath + '?.proplist=interface,endpoint-address,current-endpoint-address,endpoint-port,current-endpoint-port'),
                apiList('/ip/address?.proplist=address'),
                apiList('/ip/firewall/connection?.proplist=.id,protocol,src-address,dst-address')
            ]);
            const local = new Set(addresses.map(row => ipOnly(row.address)));
            const paths = new Set();
            for (const { iface, portBefore } of stopped.filter(Boolean)) {
                const ports = new Set([String(portBefore || ''), String(iface['listen-port'] || '')]);
                ports.delete('');
                ports.delete('0');
                for (const peer of peers.filter(row => row.interface === iface.name)) {
                    for (const field of ['endpoint', 'current-endpoint']) {
                        const ip = peer[field + '-address'];
                        const port = Number(peer[field + '-port']);
                        if (isIpv4(ip) && port > 0) {
                            for (const sourcePort of ports) paths.add(sourcePort + '/' + ip + '/' + port);
                        }
                    }
                }
            }
            await Promise.all(connections.filter(row => {
                const src = endpointParts(row['src-address']);
                const dst = endpointParts(row['dst-address']);
                return row['.id'] && runtime.isUdpProtocol(row.protocol) && local.has(src.ip)
                    && paths.has(src.port + '/' + dst.ip + '/' + dst.port);
            }).map(row => deleteById('/ip/firewall/connection', row['.id']).catch(() => undefined)));
        }
    } catch { /* Continue restoring interfaces if optional connection cleanup fails. */ }
    finally {
        await Promise.all(stopped.filter(Boolean).map(async ({ iface }) => {
            try { await patch(iface, 'false'); }
            catch (error) { failed.push(iface.name + ' · ' + error.message); }
        }));
    }
    runtime.assertInterfaceSession(session);
    return failed;
};

runtime.restartAfterModemChange = async function restartAfterModemChange(iface, session, portBefore = iface['listen-port']) {
    const failed = await runtime.restartAfterModemChanges([{ iface, portBefore }], session);
    if (failed.length) throw new Error(failed[0]);
};
}
