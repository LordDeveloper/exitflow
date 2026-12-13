import { assertId, isIpv4, isTrue } from '../../shared/router/utilities.js';

const prefix = 'Exitflow WG endpoint: ';
const path = '/ip/route';

const pending = new WeakMap();
export function syncEndpointRoutes(runtime, ...args) {
    const next = (pending.get(runtime) || Promise.resolve()).catch(() => {}).then(() => reconcile(runtime, ...args));
    pending.set(runtime, next);
    return next;
}

async function reconcile(runtime, session, modems, policy, pruneOnly = false) {
    const { apiList, apiFetch, deleteById } = runtime.interfaceRequests(session);
    const [peers, routes] = await Promise.all([
        apiList('/interface/wireguard/peers?.proplist=interface,endpoint-address,current-endpoint-address'),
        apiList('/ip/route?routing-table=main&.proplist=.id,routing-table,dst-address,gateway,pref-src,check-gateway,active,disabled,blackhole,comment')
    ]);
    const main = routes.filter(row => row['routing-table'] === 'main');
    const owned = main.filter(row => row.comment === prefix + row['dst-address'] && row['dst-address']?.endsWith('/32'));
    const references = new Set();
    const desired = new Map();
    for (const peer of peers) {
        const ip = isIpv4(peer['endpoint-address']) ? peer['endpoint-address'] : peer['current-endpoint-address'];
        if (!isIpv4(ip) || ip === '0.0.0.0') continue;
        references.add(ip + '/32');
        if (pruneOnly || /^mv-wg-/i.test(peer.interface)) continue;
        const { modem } = runtime.resolvedIfaceModem(peer.interface, modems, policy);
        if (modem && !modem.disabled && modem.chrAddress) desired.set(ip, modem);
    }
    for (const [ip, selected] of desired) {
        const dst = ip + '/32';
        const rows = owned.filter(row => row['dst-address'] === dst);
        if (main.some(row => !owned.includes(row) && isTrue(row.active) && !isTrue(row.disabled)
            && !isTrue(row.blackhole) && runtime.prefixContainsIp(row['dst-address'], ip))) {
            for (const row of rows) await deleteById(path, row['.id']);
            continue;
        }
        const current = rows[0];
        const available = modems.filter(m => !m.disabled && m.chrAddress);
        const gatewayOf = m => m.gateway + '%' + m.iface;
        const previous = available.find(m => gatewayOf(m) === current?.gateway);
        const modem = previous && isTrue(current.active) ? previous :
            available.find(m => m === selected && gatewayOf(m) !== current?.gateway)
            || available.find(m => gatewayOf(m) !== current?.gateway) || selected;
        const fields = { 'check-gateway': 'ping', gateway: gatewayOf(modem), 'pref-src': modem.chrAddress, disabled: 'no' };
        if (!current) await apiFetch(path, 'PUT', { ...fields, 'routing-table': 'main', 'dst-address': dst, comment: prefix + dst });
        else if (current['check-gateway'] !== 'ping' || current.gateway !== fields.gateway || current['pref-src'] !== modem.chrAddress || isTrue(current.disabled))
            await apiFetch(path + '/' + assertId(current['.id']), 'PATCH', fields);
        for (const extra of rows.slice(1)) await deleteById(path, extra['.id']);
    }
    for (const row of owned) if (!references.has(row['dst-address'])) await deleteById(path, row['.id']);
}
