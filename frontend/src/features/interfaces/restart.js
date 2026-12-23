import { isServerNodeInterface } from '../server-agents/routing.js';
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
    ifaces ??= await apiList('/interface/wireguard?.proplist=.id,name,listen-port,comment');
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
    if (runtime.consoleDnsConfiguration?.(target)?.mode === 'smart') {
        await runtime.applySingleInterfaceDns(target, session);
    }
};

runtime.bounceWireGuardInterface = async function bounceWireGuardInterface(ifaceName, session = runtime.interfaceToolSession(null)) {
    const { apiList } = runtime.interfaceRequests(session);
    const ifaces = await apiList(runtime.wireguardPath + '?.proplist=.id,name,disabled,listen-port');
    const iface = ifaces.find(row => row.name === ifaceName);
    if (!iface) throw new Error('اینترفیس WireGuard روی روتر پیدا نشد.');
    const failed = await runtime.restartAfterModemChanges([{ iface, portBefore: iface['listen-port'] }], session, { enableDisabled: true, ifaces });
    if (failed.length) throw new Error(failed[0]);
    if (ifaceName.startsWith('mv-wg-')) {
        await runtime.ensurePeerDataPath(ifaceName, session).catch(() => { runtime.assertInterfaceSession(session); });
    }
    runtime.resetSpeedWindow();
};

runtime.restartWireguardInterfaces = async function restartWireguardInterfaces(session) {
    const [interfaces] = await runtime.readUplinks(session, { includeRoutes: false });
    const targets = interfaces.filter(iface => iface.name && !isTrue(iface.disabled)
        && !/^mv-wg-/i.test(iface.name) && !isServerNodeInterface(iface));
    if (!targets.length) throw new Error('اینترفیس WireGuard فعالی برای راه‌اندازی مجدد وجود ندارد.');
    const failed = await runtime.restartAfterModemChanges(
        targets.map(iface => ({ iface, portBefore: iface['listen-port'] })), session
    );
    runtime.resetSpeedWindow();
    if (failed.length) throw new Error(failed.join(' | '));
};

runtime.restartAfterModemChanges = async function restartAfterModemChanges(changes, session, { enableDisabled = false, ifaces = null } = {}) {
    const { apiFetch, apiList, deleteById } = runtime.interfaceRequests(session);
    const enabled = changes.filter(({ iface }) => enableDisabled || !isTrue(iface.disabled));
    if (!enabled.length) return [];
    const failed = [];
    // Snapshot learned endpoints before disabling the interface clears them.
    const endpointSnapshot = await Promise.all([
        apiList(runtime.wireguardPeersPath + '?.proplist=interface,endpoint-address,current-endpoint-address,endpoint-port,current-endpoint-port'),
        apiList('/ip/address?.proplist=address')
    ]);
    const patch = (iface, disabled) => apiFetch('/interface/wireguard/' + assertId(iface['.id']), 'PATCH', { disabled });
    const stopped = await Promise.all(enabled.map(async change => {
        try {
            if (!isTrue(change.iface.disabled)) await patch(change.iface, 'true');
            return change;
        } catch (error) {
            failed.push(change.iface.name + ' · ' + error.message);
            return null;
        }
    }));
    const stoppedInterfaces = stopped.filter(Boolean);
    const settled = stoppedInterfaces.length ? new Promise(resolve => setTimeout(resolve, 900)) : Promise.resolve();
    try {
        if (stoppedInterfaces.length) {
            const [peers, addresses] = endpointSnapshot;
            const connections = await apiList('/ip/firewall/connection?.proplist=.id,protocol,src-address,src-port,dst-address,dst-port');
            const local = new Set(addresses.map(row => ipOnly(row.address)));
            const paths = new Map();
            for (const { iface, portBefore, retiredSource } of stoppedInterfaces) {
                const ports = new Set([String(portBefore || ''), String(iface['listen-port'] || '')]);
                ports.delete('');
                ports.delete('0');
                for (const peer of peers.filter(row => row.interface === iface.name)) {
                    for (const field of ['endpoint', 'current-endpoint']) {
                        const ip = peer[field + '-address'];
                        const port = Number(peer[field + '-port']);
                        if (isIpv4(ip) && port > 0) {
                            for (const sourcePort of ports) {
                                const key = sourcePort + '/' + ip + '/' + port;
                                const retired = paths.get(key) || new Set();
                                if (isIpv4(retiredSource)) retired.add(retiredSource);
                                paths.set(key, retired);
                            }
                        }
                    }
                }
            }
            await Promise.all(connections.filter(row => {
                const src = endpointParts(row['src-address']);
                const dst = endpointParts(row['dst-address']);
                // RouterOS exposes ports separately on newer versions; older
                // versions include them in address:port. Keep both formats.
                const sourcePort = row['src-port'] ?? src.port;
                const destinationPort = row['dst-port'] ?? dst.port;
                const retired = paths.get(sourcePort + '/' + dst.ip + '/' + destinationPort);
                return row['.id'] && runtime.isUdpProtocol(row.protocol) && retired
                    && (local.has(src.ip) || retired.has(src.ip));
            }).map(row => deleteById('/ip/firewall/connection', row['.id'])));
        }
    } catch (error) { failed.push('پاک‌سازی اتصال قبلی WireGuard · ' + error.message); }
    finally {
        await settled;
        await Promise.all(stoppedInterfaces.map(async ({ iface }) => {
            try {
                if (ifaces) await runtime.setPeerDisabledState(iface.name, false, ifaces, session);
                else await patch(iface, 'false');
            }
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
