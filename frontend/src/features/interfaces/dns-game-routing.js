import { isTrue, assertId, asId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.ensureDnsGameRoute = async function ensureDnsGameRoute(name, session = runtime.interfaceToolSession(null)) {
    const { apiFetch, apiList, deleteById } = runtime.interfaceRequests(session);
    await runtime.ensureAddressPrefixes(runtime.GAME_LAN_LIST, runtime.GAME_LAN_PREFIXES, 'Exitflow game lan', session);
    await runtime.ensureAddressPrefixes(runtime.GAME_SERVER_LIST, runtime.GAME_SERVER_PREFIXES, 'Exitflow game server', session);
    const sourceList = runtime.dnsGameList(name);
    const specs = [
        { protocol: 'udp', 'dst-port': runtime.GAME_UDP_PORTS, 'dst-address-list': '!' + runtime.GAME_LAN_LIST, 'new-routing-mark': name, comment: 'Exitflow dns game udp ' + name },
        { 'dst-address-list': runtime.GAME_SERVER_LIST, 'new-routing-mark': name, comment: 'Exitflow dns game servers ' + name }
    ];
    const mangles = await apiList('/ip/firewall/mangle?.proplist=.id,chain,src-address-list,comment,disabled');
    for (const row of mangles) {
        if (row.comment === 'Exitflow dns game tcp ' + name && row['.id']) await deleteById('/ip/firewall/mangle', row['.id']);
    }
    for (const spec of specs) {
        const existing = mangles.find(row => row.chain === 'prerouting' && row.comment === spec.comment && !isTrue(row.disabled));
        if (existing) {
            if (existing['src-address-list'] !== sourceList && existing['.id']) {
                await apiFetch('/ip/firewall/mangle/' + assertId(existing['.id']), 'PATCH', { 'src-address-list': sourceList });
            }
            continue;
        }
        const created = await runtime.addRouterRow('/ip/firewall/mangle', Object.assign({
            chain: 'prerouting',
            action: 'mark-routing',
            'src-address-list': sourceList,
            'dst-address-type': '!local',
            passthrough: 'no'
        }, spec), session);
        const createdId = asId(created);
        if (createdId) {
            try { await runtime.moveItem('/ip/firewall/mangle', createdId, session); } catch { runtime.assertInterfaceSession(session); }
        }
    }
    const filters = await apiList('/ip/firewall/filter?.proplist=.id,chain,action,src-address-list,comment,disabled');
    for (const row of filters) {
        if (row.comment === 'Exitflow dns game bypass tcp ' + name && row['.id']) await deleteById('/ip/firewall/filter', row['.id']);
    }
    const fast = filters.findIndex(row => row.chain === 'forward' && row.action === 'fasttrack-connection' && !isTrue(row.disabled));
    for (const spec of specs) {
        const comment = spec.comment.replace('Exitflow dns game ', 'Exitflow dns game bypass ');
        const existing = filters.find(row => row.chain === 'forward' && row.action === 'accept' && row.comment === comment && !isTrue(row.disabled));
        if (existing) {
            if (existing['src-address-list'] !== sourceList && existing['.id']) {
                await apiFetch('/ip/firewall/filter/' + assertId(existing['.id']), 'PATCH', { 'src-address-list': sourceList });
            }
            const index = filters.findIndex(row => row['.id'] === existing['.id']);
            if (fast !== -1 && index > fast && existing['.id']) {
                try { await runtime.moveItem('/ip/firewall/filter', existing['.id'], session); } catch { runtime.assertInterfaceSession(session); }
            }
            continue;
        }
        const match = {};
        if (spec.protocol) match.protocol = spec.protocol;
        if (spec['dst-port']) match['dst-port'] = spec['dst-port'];
        if (spec['dst-address-list']) match['dst-address-list'] = spec['dst-address-list'];
        const created = await runtime.addRouterRow('/ip/firewall/filter', Object.assign({
            chain: 'forward',
            action: 'accept',
            'src-address-list': sourceList,
            comment
        }, match), session);
        const createdId = asId(created);
        if (createdId) {
            try { await runtime.moveItem('/ip/firewall/filter', createdId, session); } catch { runtime.assertInterfaceSession(session); }
        }
    }
};

runtime.retargetConsoleDns = async function retargetConsoleDns(oldName, newName, session = runtime.interfaceToolSession(null)) {
    const { apiFetch, apiList } = runtime.interfaceRequests(session);
    if (!oldName || oldName === newName) return;
    const [addresses, lists] = await Promise.all([
        apiList('/ip/address?.proplist=.id,comment'),
        apiList('/ip/firewall/address-list?.proplist=.id,list,comment')
    ]);
    for (const secondary of [false, true]) {
        const oldComment = runtime.consoleDnsComment(oldName, secondary);
        const newComment = runtime.consoleDnsComment(newName, secondary);
        for (const row of addresses) {
            if (row.comment === oldComment && row['.id']) {
                await apiFetch('/ip/address/' + assertId(row['.id']), 'PATCH', { comment: newComment });
            }
        }
        for (const row of lists) {
            if (row.list === runtime.CONSOLE_DNS_VIP_LIST && row.comment === oldComment && row['.id']) {
                await apiFetch('/ip/firewall/address-list/' + assertId(row['.id']), 'PATCH', { comment: newComment });
            }
        }
    }
    await runtime.deleteConsoleDnsRules(oldName, undefined, undefined, session);
    await runtime.deleteDnsGameRules(oldName, 'all', session);
    runtime.consoleDnsSignature = '';
};
}
