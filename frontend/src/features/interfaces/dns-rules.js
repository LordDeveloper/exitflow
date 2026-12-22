import { isTrue, isIpv4, ipOnly, assertId, asId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.ensureMarkedDnsRules = async function ensureMarkedDnsRules(name, slots, snapshot, session = runtime.interfaceToolSession(null)) {
    const { apiFetch } = runtime.interfaceRequests(session);
    const mark = runtime.consoleDnsMark(name);
    const comment = runtime.consoleDnsComment(name);
    for (const slot of slots) {
        for (const protocol of ['udp', 'tcp']) {
            if (!runtime.dnsRule(snapshot.mangles, slot.comment, row => row.chain === 'prerouting' && row.action === 'mark-connection' && row.protocol === protocol && ipOnly(row['dst-address']) === slot.ip)) {
                await runtime.addRouterRow('/ip/firewall/mangle', {
                    chain: 'prerouting',
                    action: 'mark-connection',
                    protocol,
                    'dst-address': slot.ip,
                    'dst-port': '53',
                    'src-address-list': '!' + runtime.CONSOLE_DNS_VPN_LIST,
                    'new-connection-mark': mark,
                    passthrough: 'yes',
                    comment: slot.comment
                }, session);
            }
            if (!runtime.dnsRule(snapshot.mangles, slot.comment, row => row.chain === 'prerouting' && row.action === 'mark-routing' && row.protocol === protocol && ipOnly(row['dst-address']) === slot.ip)) {
                await runtime.addRouterRow('/ip/firewall/mangle', {
                    chain: 'prerouting',
                    action: 'mark-routing',
                    protocol,
                    'dst-address': slot.ip,
                    'dst-port': '53',
                    'src-address-list': '!' + runtime.CONSOLE_DNS_VPN_LIST,
                    'new-routing-mark': name,
                    passthrough: 'yes',
                    comment: slot.comment
                }, session);
            }
            const existing = runtime.dnsRule(snapshot.nats, slot.comment, row => row.chain === 'dstnat' && row.action === 'dst-nat' && row.protocol === protocol && ipOnly(row['dst-address']) === slot.ip);
            if (existing && existing['to-addresses'] !== slot.upstream && existing['.id']) {
                await apiFetch('/ip/firewall/nat/' + assertId(existing['.id']), 'PATCH', { 'to-addresses': slot.upstream });
            }
            if (!existing) {
                await runtime.addRouterRow('/ip/firewall/nat', {
                    chain: 'dstnat',
                    action: 'dst-nat',
                    protocol,
                    'dst-address': slot.ip,
                    'dst-port': '53',
                    'connection-mark': mark,
                    'src-address-list': '!' + runtime.CONSOLE_DNS_VPN_LIST,
                    'to-addresses': slot.upstream,
                    'to-ports': '53',
                    comment: slot.comment
                }, session);
            }
        }
    }
    let filter = runtime.dnsRule(snapshot.filters, comment, row => row.chain === 'forward' && row.action === 'accept');
    if (!filter) {
        const created = await runtime.addRouterRow('/ip/firewall/filter', {
            chain: 'forward',
            action: 'accept',
            'connection-mark': mark,
            comment
        }, session);
        const createdId = asId(created);
        if (createdId) {
            try { await runtime.moveItem('/ip/firewall/filter', createdId, session); } catch { runtime.assertInterfaceSession(session); }
        }
    } else {
        const index = snapshot.filters.findIndex(row => row['.id'] === filter['.id']);
        const fast = snapshot.filters.findIndex(row => row.chain === 'forward' && row.action === 'fasttrack-connection' && !isTrue(row.disabled));
        if (fast !== -1 && index > fast && filter['.id']) {
            try { await runtime.moveItem('/ip/firewall/filter', filter['.id'], session); } catch { runtime.assertInterfaceSession(session); }
        }
    }
};

runtime.ensureConsoleDnsAddress = async function ensureConsoleDnsAddress(name, addresses, secondary, session = runtime.interfaceToolSession(null), requested) {
    const { apiFetch, deleteById } = runtime.interfaceRequests(session);
    const comment = runtime.consoleDnsComment(name, secondary);
    const owned = addresses.filter(row => row.comment === comment && isIpv4(ipOnly(row.address)));
    const keeper = owned[0];
    for (const extra of owned.slice(1)) {
        if (extra['.id']) await deleteById('/ip/address', extra['.id']);
    }
    if (keeper) {
        const ip = ipOnly(keeper.address);
        if (!requested || ip === requested) return ip;
        const address = requested + '/32';
        await apiFetch('/ip/address/' + assertId(keeper['.id']), 'PATCH', { address });
        keeper.address = address;
        return requested;
    }
    const used = new Set(addresses.map(row => ipOnly(row.address)));
    let ip = requested || '';
    for (let host = 1; !ip && host <= 254; host += 1) {
        const candidate = runtime.CONSOLE_DNS_NET + host;
        if (!used.has(candidate)) {
            ip = candidate;
            break;
        }
    }
    if (!ip) throw new Error('بازه 172.31.253.0/24 برای DNS کنسول پر شده است.');
    await runtime.addRouterRow('/ip/address', {
        address: ip + '/32',
        interface: runtime.CONSOLE_DNS_BRIDGE,
        comment
    }, session);
    addresses.push({ address: ip + '/32', comment, interface: runtime.CONSOLE_DNS_BRIDGE });
    return ip;
};

runtime.ensureConsoleDnsVip = async function ensureConsoleDnsVip(name, ip, lists, comment = runtime.consoleDnsComment(name), session = runtime.interfaceToolSession(null)) {
    const { apiFetch, deleteById } = runtime.interfaceRequests(session);
    const rows = lists.filter(row => row.list === runtime.CONSOLE_DNS_VIP_LIST && row.comment === comment);
    const keeper = rows.find(row => ipOnly(row.address) === ip) || rows[0];
    for (const extra of rows) {
        if (extra !== keeper && extra['.id']) await deleteById('/ip/firewall/address-list', extra['.id']);
    }
    if (!keeper) {
        await runtime.addRouterRow('/ip/firewall/address-list', {
            list: runtime.CONSOLE_DNS_VIP_LIST,
            address: ip,
            comment
        }, session);
        lists.push({ list: runtime.CONSOLE_DNS_VIP_LIST, address: ip, comment, disabled: 'false' });
        return;
    }
    const patch = {};
    if (ipOnly(keeper.address) !== ip) patch.address = ip;
    if (isTrue(keeper.disabled)) patch.disabled = 'no';
    if (Object.keys(patch).length && keeper['.id']) {
        await apiFetch('/ip/firewall/address-list/' + assertId(keeper['.id']), 'PATCH', patch);
    }
};

runtime.ensureDirectOnlyDnsDrops = async function ensureDirectOnlyDnsDrops(raws, session = runtime.interfaceToolSession(null)) {
    for (const protocol of ['udp', 'tcp']) {
        const existing = raws.find(row => row.comment === 'Exitflow console-dns direct-only'
            && row.protocol === protocol && !isTrue(row.disabled));
        if (existing) continue;
        const created = await runtime.addRouterRow('/ip/firewall/raw', {
            chain: 'prerouting',
            action: 'drop',
            protocol,
            'dst-port': '53',
            'dst-address-list': runtime.CONSOLE_DNS_VIP_LIST,
            'src-address-list': runtime.CONSOLE_DNS_VPN_LIST,
            comment: 'Exitflow console-dns direct-only'
        }, session);
        const createdId = asId(created);
        if (createdId) {
            try { await runtime.moveItem('/ip/firewall/raw', createdId, session); } catch { runtime.assertInterfaceSession(session); }
        }
    }
};

runtime.ensureDnsDown = async function ensureDnsDown(comment, ip, raws, session = runtime.interfaceToolSession(null)) {
    for (const protocol of ['udp', 'tcp']) {
        if (raws.some(row => row.comment === comment && row.protocol === protocol && row.action === 'drop' && ipOnly(row['dst-address']) === ip && !isTrue(row.disabled))) continue;
        await runtime.addRouterRow('/ip/firewall/raw', {
            chain: 'prerouting',
            action: 'drop',
            protocol,
            'dst-address': ip,
            'dst-port': '53',
            comment
        }, session);
    }
};
}
