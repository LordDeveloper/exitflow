import { isTrue, ipOnly, normPrefix, assertId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.ensureRouterDefaultViaModem = async function ensureRouterDefaultViaModem(modem, { repairOnly = false } = {}, session = runtime.interfaceToolSession(null)) {
    const { apiFetch, apiList } = runtime.interfaceRequests(session);
    if (!modem?.gateway || !modem.iface || !modem.chrAddress) return;
    if (!repairOnly) await runtime.ensureModemPath(modem, session);
    const [routes, ifaces] = await Promise.all([
        apiList('/ip/route?.proplist=.id,dst-address,routing-table,gateway,pref-src,active,disabled,comment,distance'),
        repairOnly ? [] : apiList('/interface?.proplist=name')
    ]);
    const names = new Set(ifaces.map(row => row.name));
    const wantGateway = modem.gateway + '%' + modem.iface;
    const mains = routes.filter(row => normPrefix(row['dst-address']) === '0.0.0.0/0'
        && (row['routing-table'] || 'main') === 'main' && !isTrue(row.disabled) && row['.id']);
    for (const route of repairOnly ? [] : mains) {
        if (route.comment === 'Internet via modem') continue;
        const raw = String(route.gateway || '').split(',')[0].trim();
        const parsed = runtime.parseRouteGateway(route);
        const viaIface = parsed?.iface || (!raw.includes('%') && !/^\d/.test(raw) ? raw : '');
        if (viaIface && !names.has(viaIface)) {
            await apiFetch('/ip/route/' + assertId(route['.id']), 'PATCH', { disabled: 'yes' });
        } else if (isTrue(route.active) && String(route.distance || '1') === '1') {
            await apiFetch('/ip/route/' + assertId(route['.id']), 'PATCH', { distance: '5' });
        }
    }
    const ours = routes.find(row => row.comment === 'Internet via modem' && row['.id']
        && normPrefix(row['dst-address']) === '0.0.0.0/0' && (row['routing-table'] || 'main') === 'main');
    const body = {
        'dst-address': '0.0.0.0/0', gateway: wantGateway, 'pref-src': modem.chrAddress,
        distance: '1', comment: 'Internet via modem', disabled: 'no'
    };
    if (!ours) {
        try {
            await apiFetch('/ip/route', 'PUT', body);
        } catch (error) {
            if (!/unknown|argument|pref/i.test(error.message)) throw error;
            delete body['pref-src'];
            await apiFetch('/ip/route', 'PUT', body);
        }
    } else {
        const same = !isTrue(ours.disabled) && String(ours.gateway || '') === wantGateway && ipOnly(ours['pref-src'] || '') === modem.chrAddress
            && String(ours.distance || '1') === '1' && isTrue(ours.active);
        if (!same) {
            try {
                await apiFetch('/ip/route/' + assertId(ours['.id']), 'PATCH', body);
            } catch (error) {
                if (!/unknown|argument|pref/i.test(error.message)) throw error;
                await apiFetch('/ip/route/' + assertId(ours['.id']), 'PATCH', {
                    gateway: wantGateway, distance: '1', comment: 'Internet via modem', disabled: 'no'
                });
            }
        }
    }
};

runtime.deleteIfaceModemRule = async function deleteIfaceModemRule(name, mangles, session = runtime.interfaceToolSession(null)) {
    const { apiList, deleteById } = runtime.interfaceRequests(session);
    const rows = mangles || await apiList('/ip/firewall/mangle?.proplist=.id,comment');
    for (const row of rows) {
        if (row.comment === runtime.IFACE_MODEM_RULE + name && row['.id']) await deleteById('/ip/firewall/mangle', row['.id']);
    }
    const nats = await apiList('/ip/firewall/nat?.proplist=.id,comment');
    for (const row of nats) {
        if (row.comment === runtime.IFACE_MODEM_RULE + 'WireGuard SNAT ' + name && row['.id']) {
            await deleteById('/ip/firewall/nat', row['.id']);
        }
    }
};
}
