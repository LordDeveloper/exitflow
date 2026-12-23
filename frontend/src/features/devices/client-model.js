import { isNodeOnlyPeer, isServerNodeInterface } from '../server-agents/routing.js';
import { isTrue, cleanHost, ipOnly, sameIp } from '../../shared/router/utilities.js';
import { parseRosDuration, formatAge } from '../../shared/router/formatting.js';
import { SSTP_ID } from '../sstp/constants.js';

export function register(runtime) {
runtime.leaseHost = function leaseHost(lease, fallback) {
    return lease['host-name'] || lease.comment || fallback || 'دستگاه ناشناس';
};

runtime.listsForIp = function listsForIp(ip) {
    const names = [];
    runtime.addressLists.forEach((row) => {
        if (sameIp(row.address, ip) && names.indexOf(row.list) === -1) names.push(row.list);
    });
    return names;
};

runtime.clientsForPeer = function clientsForPeer(peerName) {
    const seen = new Set();
    const clients = [];
    runtime.addressLists.forEach((row) => {
        if (row.list !== peerName) return;
        const ip = ipOnly(row.address);
        if (!ip || seen.has(ip)) return;
        seen.add(ip);
        const lease = runtime.dhcpLeases.find((item) => item.address && ipOnly(item.address) === ip);
        clients.push({
            ip,
            host: lease ? runtime.leaseHost(lease, ip) : (cleanHost(row.comment) || ip)
        });
    });
    return clients;
};

runtime.gameSplitClients = function gameSplitClients(peerName, existing) {
    const seen = new Set((existing || []).map((item) => item.ip));
    const clients = [];
    runtime.gameSplitRoutes.forEach((peer, ip) => {
        if (peer !== peerName || seen.has(ip)) return;
        const lease = runtime.dhcpLeases.find((item) => item.address && ipOnly(item.address) === ip);
        clients.push({ ip, host: lease ? runtime.leaseHost(lease, ip) : ip });
    });
    return clients;
};

runtime.handshakeInfo = function handshakeInfo(peers) {
    let rx = 0;
    let best = null;
    const enabled = (peers || []).filter(peer => !isTrue(peer.disabled));
    enabled.forEach((peer) => {
        rx += Number(peer.rx != null ? peer.rx : peer['rx-byte']) || 0;
        const rawValue = peer['last-handshake'] != null ? peer['last-handshake'] : peer['last-handshake-time'];
        if (rawValue == null || String(rawValue).trim() === '' || /^(never|none)$/i.test(String(rawValue).trim())) return;
        const raw = String(rawValue).trim();
        const age = parseRosDuration(raw);
        const received = Number(peer.rx ?? peer['rx-byte']) || 0;
        const ok = age != null && age <= runtime.HANDSHAKE_FRESH_SEC && received > 0;
        if (!best || (ok && !best.ok) || (ok === best.ok && age != null && (best.age == null || age < best.age))) {
            best = { raw, age, peer, endpoint: runtime.endpointOf(peer), rx: received, ok };
        }
    });
    const endpoint = (best && best.endpoint) || runtime.endpointOf(enabled.find((peer) => runtime.endpointOf(peer)) || null);
    const configuredEndpoint = runtime.endpointOf(best?.peer, true)
        || runtime.endpointOf(enabled.find(peer => runtime.endpointOf(peer, true)), true)
        || runtime.endpointOf((peers || []).find(peer => runtime.endpointOf(peer, true)), true);
    if (!best || best.age == null) {
        return { ok: false, text: 'بدون هندشیک', endpoint, configuredEndpoint, rx };
    }
    if (best.rx <= 0) {
        return { ok: false, text: 'Rx = 0', ageText: formatAge(best.age), endpoint, configuredEndpoint, rx };
    }
    if (best.age > runtime.HANDSHAKE_FRESH_SEC) {
        return { ok: false, text: 'هندشیک منقضی ' + formatAge(best.age), ageText: formatAge(best.age) + ' · منقضی', endpoint, configuredEndpoint, rx };
    }
    return { ok: true, text: 'هندشیک ' + formatAge(best.age), ageText: formatAge(best.age), endpoint, configuredEndpoint, rx };
};

runtime.lastPeerPing = function lastPeerPing(name) {
    const test = runtime.peerTests.get(name);
    if (!test || test.state !== 'ok') return null;
    return runtime.pingMilliseconds(test.avg);
};

runtime.comparePeersByPing = function comparePeersByPing(a, b) {
    const availability = Number(Boolean(a.disabled)) - Number(Boolean(b.disabled));
    if (availability) return availability;
    const aPing = runtime.lastPeerPing(a.name);
    const bPing = runtime.lastPeerPing(b.name);
    if (aPing == null || bPing == null) {
        if (aPing == null && bPing == null) return runtime.peerLabel(a).localeCompare(runtime.peerLabel(b), 'en');
        return aPing == null ? 1 : -1;
    }
    // Lower ping first.
    return (aPing - bPing) || runtime.peerLabel(a).localeCompare(runtime.peerLabel(b), 'en');
};

runtime.peerMeta = function peerMeta(wg) {
    if (wg?.modem) return 'مودم · ' + wg.endpoint;
    const handshake = (wg && wg.handshake) || 'بدون هندشیک';
    const base = wg && wg.disabled ? ('غیرفعال · ' + handshake) : handshake;
    const ping = wg && runtime.lastPeerPing(wg.name);
    return ping == null ? base : base + ' · پینگ ' + Number(ping.toFixed(1)) + ' ms';
};

runtime.pickerPeerOptions = function pickerPeerOptions() {
    const peersByName = new Map(runtime.wgInterfaces.map(peer => [peer.name, peer]));
    for (const iface of runtime.interfaceRows || []) {
        if (!runtime.isExitIfaceName(iface.name) || isNodeOnlyPeer(iface) || isServerNodeInterface(iface)) continue;
        peersByName.set(iface.name, {
            name: iface.name, comment: iface.comment,
            ...peersByName.get(iface.name), disabled: isTrue(iface.disabled)
        });
    }
    const peers = [...peersByName.values()].filter(peer => !peer.disabled).sort(runtime.comparePeersByPing);
    const exits = peers.filter((peer) => runtime.isExitIfaceName(peer.name));
    const relays = peers.filter((peer) => !runtime.isExitIfaceName(peer.name));
    const modems = runtime.ifaceModems.map(modem => ({
        name: runtime.CLIENT_MODEM_PREFIX + runtime.modemKey(modem), comment: runtime.modemDisplayName(modem),
        endpoint: modem.gateway, modem: true
    }));
    return modems.concat(exits, relays);
};

runtime.clientRouteKey = function clientRouteKey(row) {
    return runtime.gameSplitRoutes.get(row.ip) || runtime.listsForIp(row.ip)[0] || '';
};

runtime.clientRoutePrefix = function clientRoutePrefix(key) {
    if (!key) return '';
    if (SSTP_ID.test(key)) return 'مسیر قدیمی';
    if (runtime.clientModemKey(key)) return 'مودم';
    return runtime.isExitIfaceName(key) ? 'تونل خروجی' : 'رله';
};

runtime.clientRouteLabel = function clientRouteLabel(key) {
    if (!key) return 'اینترنت عادی';
    if (SSTP_ID.test(key)) return 'مسیر قدیمی · ' + key;
    const modemId = runtime.clientModemKey(key);
    if (modemId) {
        const modem = runtime.modemByKey(runtime.ifaceModems, modemId);
        return modem ? runtime.modemDisplayName(modem) : modemId.replace('%', ' · ');
    }
    if (runtime.isExitIfaceName(key)) return runtime.uplinkDisplayName?.(key) || key;
    const wg = runtime.wgInterfaces.find((item) => item.name === key)
        || runtime.wgCatalog.find((item) => item.name === key);
    const comment = String(wg?.comment || '').trim();
    return runtime.describePeer(key, comment) || key;
};
}
