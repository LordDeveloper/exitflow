import { isTrue, isIpv4, ipOnly, normPrefix, assertId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.syncConsoleDnsClients = async function syncConsoleDnsClients(existing, session = null) {
    const router = runtime.deviceRequests.bind(session);
    const { apiFetch, apiList, deleteById } = router;
    const addRouterRow = async (path, body) => {
        try { return await apiFetch(path, 'PUT', body); }
        catch (error) { router.assertCurrent(); if (!/already/i.test(error.message)) throw error; return null; }
    };
    const rows = existing || await apiList('/ip/firewall/address-list?.proplist=.id,list,address,comment,disabled');
    const wanted = new Set();
    for (const row of rows) {
        if (isTrue(row.disabled) || !runtime.isClientAddressList(row.list) || runtime.clientModemKey?.(row.list)) continue;
        const ip = ipOnly(row.address);
        if (isIpv4(ip)) wanted.add(ip);
    }
    const mine = rows.filter(row => row.list === runtime.CONSOLE_DNS_VPN_LIST);
    const anchor = mine.find(row => row.comment === 'Exitflow console-dns anchor');
    if (!anchor) {
        await addRouterRow('/ip/firewall/address-list', {
            list: runtime.CONSOLE_DNS_VPN_LIST,
            address: runtime.CONSOLE_DNS_ANCHOR,
            comment: 'Exitflow console-dns anchor',
            disabled: 'yes'
        });
    } else if (!isTrue(anchor.disabled) && anchor['.id']) {
        await apiFetch('/ip/firewall/address-list/' + assertId(anchor['.id']), 'PATCH', { disabled: 'yes' });
    }
    const have = new Map();
    for (const row of mine) {
        if (row.comment === 'Exitflow console-dns anchor') continue;
        const ip = ipOnly(row.address);
        if (!wanted.has(ip)) {
            if (row['.id']) await deleteById('/ip/firewall/address-list', row['.id']);
            continue;
        }
        have.set(ip, row);
    }
    for (const ip of wanted) {
        const row = have.get(ip);
        if (!row) {
            await addRouterRow('/ip/firewall/address-list', {
                list: runtime.CONSOLE_DNS_VPN_LIST,
                address: ip,
                comment: 'Exitflow console-dns client'
            });
        } else if (isTrue(row.disabled) && row['.id']) {
            await apiFetch('/ip/firewall/address-list/' + assertId(row['.id']), 'PATCH', { disabled: 'no' });
        }
    }
};

runtime.deleteConsoleDnsRules = async function deleteConsoleDnsRules(name, kept, onlyPaths, session = runtime.interfaceToolSession(null)) {
    const { apiList, deleteById } = runtime.interfaceRequests(session);
    const comments = new Set(runtime.consoleDnsComments(name));
    const paths = onlyPaths || ['/ip/firewall/mangle', '/ip/firewall/nat', '/ip/firewall/filter', '/ip/firewall/raw'];
    const groups = await Promise.all(paths.map(path => apiList(path + '?.proplist=.id,comment')));
    for (const [index, rows] of groups.entries()) {
        for (const row of rows) {
            if (!comments.has(row.comment) || !row['.id'] || (kept && kept.has(row['.id']))) continue;
            await deleteById(paths[index], row['.id']);
        }
    }
};

runtime.ensureConsoleDnsBridge = async function ensureConsoleDnsBridge(session = runtime.interfaceToolSession(null)) {
    const { apiList } = runtime.interfaceRequests(session);
    const bridges = await apiList('/interface/bridge?.proplist=.id,name');
    if (bridges.some(row => row.name === runtime.CONSOLE_DNS_BRIDGE)) return;
    const body = { name: runtime.CONSOLE_DNS_BRIDGE, comment: 'Exitflow console-dns' };
    try {
        await runtime.addRouterRow('/interface/bridge', { ...body, 'protocol-mode': 'none' }, session);
    } catch (error) {
        runtime.assertInterfaceSession(session);
        if (!/unknown|argument|protocol/i.test(error.message)) throw error;
        await runtime.addRouterRow('/interface/bridge', body, session);
    }
};

runtime.ensureConsoleDnsExit = async function ensureConsoleDnsExit(name, snapshot, session = runtime.interfaceToolSession(null)) {
    await runtime.ensureFibTable(name, session);
    const hasRule = snapshot.rules.some(rule => (rule['routing-mark'] || '') === name
        && (rule.table || rule['routing-table'] || '') === name && !isTrue(rule.disabled));
    if (!hasRule) {
        await runtime.addRouterRow('/routing/rule', {
            action: 'lookup-only-in-table',
            table: name,
            'routing-mark': name,
            comment: 'lookup ' + name
        }, session);
        snapshot.rules.push({ 'routing-mark': name, table: name, disabled: 'false' });
    }
    const defaults = snapshot.routes.filter(route => (route['routing-table'] || '') === name
        && normPrefix(route['dst-address']) === '0.0.0.0/0' && !isTrue(route.disabled));
    if (!defaults.length) {
        await runtime.addRouterRow('/ip/route', {
            'dst-address': '0.0.0.0/0',
            gateway: name,
            'routing-table': name,
            comment: 'default via ' + name
        }, session);
        snapshot.routes.push({ 'routing-table': name, 'dst-address': '0.0.0.0/0', disabled: 'false' });
    }
    const hasNat = snapshot.nats.some(rule => rule.chain === 'srcnat' && rule.action === 'masquerade'
        && rule['out-interface'] === name && !isTrue(rule.disabled)
        && !rule['src-address'] && !rule['src-address-list']);
    if (!hasNat) {
        await runtime.addRouterRow('/ip/firewall/nat', {
            chain: 'srcnat',
            action: 'masquerade',
            'out-interface': name,
            comment: 'nat ' + name
        }, session);
        snapshot.nats.push({ chain: 'srcnat', action: 'masquerade', 'out-interface': name, disabled: 'false' });
    }
};

runtime.dnsRule = function dnsRule(rows, comment, predicate) {
    return rows.find(row => row.comment === comment && !isTrue(row.disabled) && predicate(row));
};
}
