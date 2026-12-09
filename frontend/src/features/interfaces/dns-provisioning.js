import { isTrue, isIpv4, ipOnly } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.ensureConsoleDns = async function ensureConsoleDns(interfaces) {
    const uplinks = interfaces.filter(iface => iface.name && !/^mv-wg-/i.test(iface.name));
    await runtime.syncConsoleDnsClients();
    await runtime.ensureConsoleDnsBridge();
    const [addresses, lists, mangles, nats, filters, raws, routes, rules, peers] = await Promise.all([
        runtime.apiList('/ip/address?.proplist=.id,address,interface,comment,disabled'),
        runtime.apiList('/ip/firewall/address-list?.proplist=.id,list,address,comment,disabled'),
        runtime.apiList('/ip/firewall/mangle?.proplist=.id,chain,action,protocol,dst-address,dst-port,src-address-list,new-routing-mark,new-connection-mark,comment,disabled'),
        runtime.apiList('/ip/firewall/nat?.proplist=.id,chain,action,protocol,dst-address,dst-port,src-address,src-address-list,out-interface,to-addresses,connection-mark,comment,disabled'),
        runtime.apiList('/ip/firewall/filter?.proplist=.id,chain,action,connection-mark,comment,disabled'),
        runtime.apiList('/ip/firewall/raw?.proplist=.id,chain,action,protocol,dst-address,dst-port,comment,disabled'),
        runtime.apiList('/ip/route?.proplist=.id,dst-address,gateway,routing-table,disabled'),
        runtime.apiList('/routing/rule?.proplist=.id,action,table,routing-table,routing-mark,disabled'),
        runtime.apiList('/interface/wireguard/peers?.proplist=interface,allowed-address,disabled')
    ]);
    const snapshot = { routes, rules, nats, mangles, filters };
    const result = new Map();
    for (const iface of uplinks) {
        const disabled = isTrue(iface.disabled);
        try {
            const slots = [];
            for (const slot of runtime.wireguardDnsSlots(iface)) {
                const ip = await runtime.ensureConsoleDnsAddress(iface.name, addresses, slot.secondary);
                const comment = runtime.consoleDnsComment(iface.name, slot.secondary);
                await runtime.ensureConsoleDnsVip(iface.name, ip, lists, comment);
                slots.push({ ...slot, ip, comment });
            }
            const ips = slots.map(slot => slot.ip);
            if (disabled) {
                for (const slot of slots) await runtime.ensureDnsDown(slot.comment, slot.ip, raws);
                await runtime.deleteConsoleDnsRules(iface.name, null, ['/ip/firewall/mangle', '/ip/firewall/nat', '/ip/firewall/filter']);
                await runtime.deleteDnsGameRules(iface.name, 'route');
                result.set(iface.name, { ips, ip: ips[0], state: 'off', detail: 'اینترفیس خاموش است و این DNS جواب نمی‌دهد' });
                continue;
            }
            const comments = new Set(slots.map(slot => slot.comment));
            for (const row of raws) {
                if (comments.has(row.comment) && row.action === 'drop' && row['.id']) {
                    await runtime.deleteById('/ip/firewall/raw', row['.id']);
                }
            }
            await runtime.ensureConsoleDnsExit(iface.name, snapshot);
            await runtime.ensureMarkedDnsRules(iface.name, slots, snapshot);
            await runtime.ensureDnsGameJoin(iface.name, slots);
            await runtime.ensureDnsGameRoute(iface.name);
            const detail = runtime.tunnelDnsWarning(peers, iface.name, slots);
            result.set(iface.name, { ips, ip: ips[0], state: detail ? 'warn' : 'ready', detail });
        } catch (error) {
            result.set(iface.name, { state: 'error', detail: error.message });
        }
    }
    await runtime.ensureDirectOnlyDnsDrops(raws);
    const names = new Set(uplinks.map(iface => iface.name));
    const staleComment = comment => {
        const match = /^Exitflow dns ([A-Za-z0-9_.-]+)(?: secondary)?$/.exec(comment || '');
        return match && !names.has(match[1]);
    };
    for (const row of addresses) {
        if (staleComment(row.comment) && row['.id']) await runtime.deleteById('/ip/address', row['.id']);
    }
    for (const row of lists) {
        if (row.list === runtime.CONSOLE_DNS_VIP_LIST && staleComment(row.comment) && row['.id']) {
            await runtime.deleteById('/ip/firewall/address-list', row['.id']);
        }
    }
    for (const [path, rows] of [
        ['/ip/firewall/mangle', mangles],
        ['/ip/firewall/nat', nats],
        ['/ip/firewall/filter', filters],
        ['/ip/firewall/raw', raws]
    ]) {
        for (const row of rows) {
            if (staleComment(row.comment) && row['.id']) await runtime.deleteById(path, row['.id']);
        }
    }
    return result;
};

runtime.loadSavedConsoleDns = async function loadSavedConsoleDns(interfaces, router, session = runtime.interfaceToolSession(null)) {
    const { apiList } = runtime.interfaceRequests(session);
    const addresses = await apiList('/ip/address?.proplist=address,comment,disabled').catch(() => []);
    runtime.assertInterfaceSession(session);
    if (!runtime.monitoring || runtime.getBaseUrl() !== router) return;
    runtime.interfaceDnsByName = new Map(interfaces.map(iface => {
        const tags = new Set(runtime.consoleDnsComments(iface.name));
        const ips = addresses.filter(row => tags.has(row.comment) && !isTrue(row.disabled))
            .map(row => ipOnly(row.address)).filter(isIpv4);
        return [iface.name, { ips, ip: ips[0], state: isTrue(iface.disabled) ? 'off' : ips.length ? 'ready' : 'missing' }];
    }));
    runtime.publishInterfaces();
};

runtime.provisionConsoleDns = async function provisionConsoleDns(interfaces, router) {
    const uplinks = interfaces.filter(iface => iface.name && !/^mv-wg-/i.test(iface.name));
    const signature = 'dns5|' + uplinks.map(iface => iface.name + ':' + (isTrue(iface.disabled) ? '0' : '1')
        + ':' + runtime.wireguardDnsSlots(iface).map(slot => slot.upstream).join(',')).sort().join('|');
    if (signature === runtime.consoleDnsSignature) return true;
    const ticket = ++runtime.consoleDnsTicket;
    const current = () => ticket === runtime.consoleDnsTicket && runtime.monitoring && runtime.getBaseUrl() === router;
    const paint = runtime.publishInterfaces;
    for (const iface of uplinks) {
        if (!runtime.interfaceDnsByName.get(iface.name)?.ips?.length) {
            runtime.interfaceDnsByName.set(iface.name, { state: 'pending' });
        }
    }
    paint();
    try {
        const map = await runtime.ensureConsoleDns(interfaces);
        if (!current()) return false;
        runtime.interfaceDnsByName = map;
        paint();
        if ([...map.values()].some(info => info.state === 'error')) {
            runtime.uplinkStatus.textContent = 'ساخت DNS بعضی اینترفیس‌ها کامل نشد. کارت همان اینترفیس جزئیات را نشان می‌دهد.';
            return false;
        }
        runtime.consoleDnsSignature = signature;
        return true;
    } catch (error) {
        if (!current()) return false;
        for (const iface of uplinks) {
            const previous = runtime.interfaceDnsByName.get(iface.name);
            if (previous?.state === 'pending') {
                runtime.interfaceDnsByName.set(iface.name, { state: 'error', detail: error.message });
            }
        }
        paint();
        runtime.uplinkStatus.textContent = 'DNS کنسول: ' + error.message;
        return false;
    }
};
}
