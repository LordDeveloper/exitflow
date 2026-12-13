import { isTrue, ipOnly, normPrefix, assertId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.ensureModemEgress = async function ensureModemEgress(modem, cache, session = runtime.interfaceToolSession(null)) {
    const { apiFetch, apiList } = runtime.interfaceRequests(session);
    const moveBefore = async (path, rows, row, matches) => {
        if (!row?.['.id']) throw new Error('قانون مودم خروجی روی روتر پیدا نشد.');
        const position = rows.findIndex(item => item['.id'] === row['.id']);
        const anchor = rows.findIndex(item => !isTrue(item.disabled) && matches(item));
        if (anchor < 0 || position <= anchor) return;
        await apiFetch(path + '/move', 'POST', {
            numbers: assertId(row['.id']), destination: assertId(rows[anchor]['.id'])
        });
        rows.splice(position, 1);
        rows.splice(anchor, 0, row);
    };
    const addPinned = async (path, body) => {
        try { return await apiFetch(path, 'PUT', body); }
        catch (error) { if (!/already/i.test(error.message)) throw error; return null; }
    };
    const table = runtime.modemTableName(modem.gateway);
    const gateway = modem.gateway + '%' + modem.iface;
    const routesPath = '/ip/route?.proplist=.id,dst-address,routing-table,gateway,immediate-gw,pref-src,disabled,dynamic,comment';
    const rulesPath = '/routing/rule?.proplist=.id,action,table,routing-table,routing-mark,src-address,comment,disabled';
    const natsPath = '/ip/firewall/nat?.proplist=.id,chain,action,out-interface,routing-mark,to-addresses,disabled,src-address,dst-address,comment,protocol,src-port,dst-port,out-interface-list,src-address-list,dst-address-list';
    [cache.routes, cache.rules, cache.nats] = await Promise.all([
        cache.routes ?? apiList(routesPath),
        cache.rules ?? apiList(rulesPath),
        cache.nats ?? (modem.chrAddress ? apiList(natsPath) : []),
        runtime.ensureFibTable(table, session)
    ]);
    const defaults = cache.routes.filter(row => row['routing-table'] === table
        && normPrefix(row['dst-address']) === '0.0.0.0/0');
    const owned = row => ['Exitflow iface modem: ', 'Exitflow DHCP Internet: ']
        .some(prefix => row.comment === prefix + modem.gateway);
    const route = defaults.find(row => owned(row) && !isTrue(row.disabled))
        || defaults.find(row => row.gateway === gateway && !isTrue(row.disabled)) || defaults.find(owned);
    if (defaults.some(row => row !== route && !owned(row) && !isTrue(row.disabled)) || (route && isTrue(route.dynamic))) {
        throw new Error('مسیر پیش‌فرض جدول مودم با یک مسیر خارج از مدیریت ExitFlow تداخل دارد.');
    }
    const routeBody = {
        'dst-address': '0.0.0.0/0', gateway, 'routing-table': table,
        comment: 'Exitflow iface modem: ' + modem.gateway, disabled: 'no'
    };
    if (modem.chrAddress) routeBody['pref-src'] = modem.chrAddress;
    if (!route) {
        try {
            await apiFetch('/ip/route', 'PUT', routeBody);
        } catch (error) {
            if (!routeBody['pref-src'] || !/unknown|argument|pref/i.test(error.message)) throw error;
            delete routeBody['pref-src'];
            await apiFetch('/ip/route', 'PUT', routeBody);
        }
        cache.routes.push({ 'routing-table': table, 'dst-address': '0.0.0.0/0', gateway, disabled: 'false', dynamic: 'false' });
    } else {
        const parsed = runtime.parseRouteGateway(route);
        const pinned = route.gateway === gateway && parsed?.gateway === modem.gateway && parsed?.iface === modem.iface;
        const source = ipOnly(route['pref-src'] || '');
        if (owned(route) && (!pinned || isTrue(route.disabled) || (modem.chrAddress && source !== modem.chrAddress))) {
            const patch = { gateway, disabled: 'no', comment: routeBody.comment };
            if (modem.chrAddress) patch['pref-src'] = modem.chrAddress;
            try {
                await apiFetch('/ip/route/' + assertId(route['.id']), 'PATCH', patch);
            } catch (error) {
                if (!patch['pref-src'] || !/unknown|argument|pref/i.test(error.message)) throw error;
                await apiFetch('/ip/route/' + assertId(route['.id']), 'PATCH', { gateway, disabled: 'no' });
            }
            route.gateway = gateway;
            route.disabled = 'no';
        }
    }
    for (const duplicate of defaults.filter(row => row !== route && owned(row) && !isTrue(row.dynamic))) {
        await apiFetch('/ip/route/' + assertId(duplicate['.id']), 'DELETE');
        cache.routes.splice(cache.routes.indexOf(duplicate), 1);
    }
    const markComment = 'Exitflow iface modem mark: ' + table;
    const ownedRules = cache.rules.filter(row => row.comment === markComment);
    let rule = ownedRules.at(-1)
        || cache.rules.find(row => !row['src-address'] && (row['routing-mark'] || '') === table
            && (row.table || row['routing-table'] || '') === table);
    const ruleBody = {
        action: 'lookup', table, 'routing-mark': table, comment: markComment, disabled: 'no'
    };
    if (!rule) {
        await addPinned('/routing/rule', ruleBody);
        cache.rules = await apiList(rulesPath);
        rule = cache.rules.find(row => !row['src-address'] && (row['routing-mark'] || '') === table
            && (row.table || row['routing-table'] || '') === table);
    } else if (rule.action !== 'lookup' || isTrue(rule.disabled) || rule.comment !== markComment
        || rule['routing-mark'] !== table || (rule.table || rule['routing-table']) !== table) {
        await apiFetch('/routing/rule/' + assertId(rule['.id']), 'PATCH', ruleBody);
    }
    await moveBefore('/routing/rule', cache.rules, rule, row => !row['routing-mark'] || row['routing-mark'] === table);
    for (const duplicate of ownedRules.filter(row => row['.id'] !== rule['.id'])) {
        await apiFetch('/routing/rule/' + assertId(duplicate['.id']), 'DELETE');
        cache.rules = cache.rules.filter(row => row['.id'] !== duplicate['.id']);
    }
    if (!modem.chrAddress) return table;
    const natComment = 'Exitflow modem egress: ' + modem.gateway;
    const nats = cache.nats.filter(row => row.comment === natComment);
    const staleMatch = row => ['src-address', 'dst-address', 'protocol', 'src-port', 'dst-port',
        'out-interface-list', 'src-address-list', 'dst-address-list'].some(key => row[key]);
    const nat = nats.find(row => !staleMatch(row));
    // Shared LAN: masquerade would pick one primary address and the other modems would drop the packet.
    const natBody = {
        chain: 'srcnat', action: 'src-nat', 'routing-mark': table, 'out-interface': modem.iface,
        'to-addresses': modem.chrAddress, comment: natComment, disabled: 'no'
    };
    if (!nat) {
        await apiFetch('/ip/firewall/nat', 'PUT', natBody);
        cache.nats = await apiList(natsPath);
    } else if (nat['.id'] && (nat.chain !== 'srcnat' || nat.action !== 'src-nat' || nat['routing-mark'] !== table
        || nat['out-interface'] !== modem.iface || nat['to-addresses'] !== modem.chrAddress || isTrue(nat.disabled))) {
        await apiFetch('/ip/firewall/nat/' + assertId(nat['.id']), 'PATCH', natBody);
    }
    const placed = cache.nats.find(row => row.comment === natComment && !staleMatch(row));
    await moveBefore('/ip/firewall/nat', cache.nats, placed, row => row.chain === 'srcnat'
        && !String(row.comment || '').startsWith(runtime.IFACE_MODEM_RULE + 'WireGuard SNAT ')
        && (!row['out-interface'] || row['out-interface'] === modem.iface)
        && (!row['routing-mark'] || row['routing-mark'] === table));
    for (const duplicate of nats.filter(row => row['.id'] !== placed['.id'])) {
        await apiFetch('/ip/firewall/nat/' + assertId(duplicate['.id']), 'DELETE');
        cache.nats = cache.nats.filter(row => row['.id'] !== duplicate['.id']);
    }
    return table;
};
}
