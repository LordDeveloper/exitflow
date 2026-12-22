import { isTrue, isIpv4, ipOnly } from '../../shared/router/utilities.js';
import { isNodeOnlyPeer, isServerNodeInterface } from '../server-agents/routing.js';

export function register(runtime) {
runtime.ensureConsoleDns = async function ensureConsoleDns(interfaces, session = runtime.interfaceToolSession(null), onlyName) {
    const { apiList, deleteById } = runtime.interfaceRequests(session);
    const uplinks = interfaces.filter(iface => iface.name && !/^mv-wg-/i.test(iface.name)
        && !isNodeOnlyPeer(iface) && !isServerNodeInterface(iface));
    await runtime.syncConsoleDnsClients(undefined, session);
    await runtime.ensureConsoleDnsBridge(session);
    const [addresses, lists, mangles, nats, filters, raws, routes, rules, peers] = await Promise.all([
        apiList('/ip/address?.proplist=.id,address,interface,comment,disabled'),
        apiList('/ip/firewall/address-list?.proplist=.id,list,address,comment,disabled'),
        apiList('/ip/firewall/mangle?.proplist=.id,chain,action,protocol,dst-address,dst-port,src-address-list,new-routing-mark,new-connection-mark,comment,disabled'),
        apiList('/ip/firewall/nat?.proplist=.id,chain,action,protocol,dst-address,dst-port,src-address,src-address-list,out-interface,to-addresses,connection-mark,comment,disabled'),
        apiList('/ip/firewall/filter?.proplist=.id,chain,action,connection-mark,comment,disabled'),
        apiList('/ip/firewall/raw?.proplist=.id,chain,action,protocol,dst-address,dst-port,comment,disabled'),
        apiList('/ip/route?.proplist=.id,dst-address,gateway,routing-table,disabled'),
        apiList('/routing/rule?.proplist=.id,action,table,routing-table,routing-mark,disabled'),
        apiList('/interface/wireguard/peers?.proplist=interface,allowed-address,disabled')
    ]);
    const snapshot = { routes, rules, nats, mangles, filters };
    const result = new Map();
    for (const iface of uplinks) {
        if (onlyName && iface.name !== onlyName) continue;
        const disabled = isTrue(iface.disabled);
        try {
            const slots = [];
            for (const slot of runtime.wireguardDnsSlots(iface)) {
                const ip = await runtime.ensureConsoleDnsAddress(iface.name, addresses, slot.secondary, session);
                const comment = runtime.consoleDnsComment(iface.name, slot.secondary);
                await runtime.ensureConsoleDnsVip(iface.name, ip, lists, comment, session);
                slots.push({ ...slot, ip, comment });
            }
            const ips = slots.map(slot => slot.ip);
            if (disabled) {
                for (const slot of slots) await runtime.ensureDnsDown(slot.comment, slot.ip, raws, session);
                await runtime.deleteConsoleDnsRules(iface.name, null, ['/ip/firewall/mangle', '/ip/firewall/nat', '/ip/firewall/filter'], session);
                await runtime.deleteDnsGameRules(iface.name, 'route', session);
                result.set(iface.name, { ips, ip: ips[0], state: 'off', detail: 'اینترفیس خاموش است و این DNS جواب نمی‌دهد' });
                continue;
            }
            const comments = new Set(slots.map(slot => slot.comment));
            for (const row of raws) {
                if (comments.has(row.comment) && row.action === 'drop' && row['.id']) {
                    await deleteById('/ip/firewall/raw', row['.id']);
                }
            }
            await runtime.ensureConsoleDnsExit(iface.name, snapshot, session);
            await runtime.ensureMarkedDnsRules(iface.name, slots, snapshot, session);
            await runtime.ensureDnsGameJoin(iface.name, slots, session);
            await runtime.ensureDnsGameRoute(iface.name, session);
            const detail = runtime.tunnelDnsWarning(peers, iface.name, slots);
            result.set(iface.name, { ips, ip: ips[0], state: detail ? 'warn' : 'ready', detail });
        } catch (error) {
            runtime.assertInterfaceSession(session);
            result.set(iface.name, { state: 'error', detail: error.message });
        }
    }
    await runtime.ensureDirectOnlyDnsDrops(raws, session);
    if (onlyName) return result;
    const names = new Set(uplinks.map(iface => iface.name));
    const staleComment = comment => {
        const match = /^Exitflow dns ([A-Za-z0-9_.-]+)(?: secondary)?$/.exec(comment || '');
        return match && !names.has(match[1]);
    };
    for (const row of addresses) {
        if (staleComment(row.comment) && row['.id']) await deleteById('/ip/address', row['.id']);
    }
    for (const row of lists) {
        if (row.list === runtime.CONSOLE_DNS_VIP_LIST && staleComment(row.comment) && row['.id']) {
            await deleteById('/ip/firewall/address-list', row['.id']);
        }
    }
    for (const [path, rows] of [
        ['/ip/firewall/mangle', mangles],
        ['/ip/firewall/nat', nats],
        ['/ip/firewall/filter', filters],
        ['/ip/firewall/raw', raws]
    ]) {
        for (const row of rows) {
            if (staleComment(row.comment) && row['.id']) await deleteById(path, row['.id']);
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
        const ips = runtime.consoleDnsComments(iface.name).map(comment => ipOnly(
            addresses.find(row => row.comment === comment && !isTrue(row.disabled))?.address
        )).filter(isIpv4);
        return [iface.name, { ips, ip: ips[0], state: isTrue(iface.disabled) ? 'off' : ips.length ? 'ready' : 'missing' }];
    }));
    runtime.publishInterfaces();
};

runtime.provisionConsoleDns = async function provisionConsoleDns(interfaces, router, session = runtime.interfaceToolSession(null)) {
    runtime.assertInterfaceSession(session);
    const uplinks = interfaces.filter(iface => iface.name && !/^mv-wg-/i.test(iface.name)
        && !isNodeOnlyPeer(iface) && !isServerNodeInterface(iface));
    const signature = 'dns5|' + uplinks.map(iface => iface.name + ':' + (isTrue(iface.disabled) ? '0' : '1')
        + ':' + runtime.wireguardDnsSlots(iface).map(slot => slot.upstream).join(',')).sort().join('|');
    if (signature === runtime.consoleDnsSignature) return true;
    const ticket = ++runtime.consoleDnsTicket;
    const current = () => ticket === runtime.consoleDnsTicket && runtime.interfaceToolConnected(session) && runtime.getBaseUrl() === router;
    const paint = runtime.publishInterfaces;
    for (const iface of uplinks) {
        if (!runtime.interfaceDnsByName.get(iface.name)?.ips?.length) {
            runtime.interfaceDnsByName.set(iface.name, { state: 'pending' });
        }
    }
    paint();
    try {
        const map = await runtime.ensureConsoleDns(interfaces, session);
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
