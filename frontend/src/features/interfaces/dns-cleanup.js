import { isTrue, ipOnly } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.removeConsoleDns = async function removeConsoleDns(name, session = runtime.interfaceToolSession(null)) {
    const { apiList, deleteById } = runtime.interfaceRequests(session);
    await runtime.deleteConsoleDnsRules(name, undefined, undefined, session);
    const [addresses, lists] = await Promise.all([
        apiList('/ip/address?.proplist=.id,comment'),
        apiList('/ip/firewall/address-list?.proplist=.id,list,comment')
    ]);
    const comments = new Set(runtime.consoleDnsComments(name));
    for (const row of addresses) {
        if (comments.has(row.comment) && row['.id']) await deleteById('/ip/address', row['.id']);
    }
    for (const row of lists) {
        if (row.list === runtime.CONSOLE_DNS_VIP_LIST && comments.has(row.comment) && row['.id']) {
            await deleteById('/ip/firewall/address-list', row['.id']);
        }
    }
    runtime.interfaceDnsByName.delete(name);
    runtime.consoleDnsSignature = '';
    try { await runtime.deleteDnsGameRules(name); } catch (error) { /* removal of the game path is retried with the next provisioning pass */ }
    try { await runtime.syncConsoleDnsClients(); } catch (error) { /* the next provisioning pass rebuilds the client list */ }
};

runtime.dnsGameList = function dnsGameList(name) {
    return 'gdns-' + name;
};

runtime.isDnsGameComment = function isDnsGameComment(comment, name, kind = 'all') {
    const text = String(comment || '');
    if (!text.startsWith('Exitflow dns game ') || !text.endsWith(' ' + name)) return false;
    const join = text.includes(' join ');
    if (kind === 'join') return join;
    if (kind === 'route') return !join;
    return true;
};

runtime.deleteDnsGameRules = async function deleteDnsGameRules(name, kind = 'all') {
    const [mangles, filters, lists] = await Promise.all([
        runtime.apiList('/ip/firewall/mangle?.proplist=.id,comment'),
        runtime.apiList('/ip/firewall/filter?.proplist=.id,comment'),
        kind === 'route' ? Promise.resolve([]) : runtime.apiList('/ip/firewall/address-list?.proplist=.id,list')
    ]);
    for (const row of mangles) {
        if (row['.id'] && runtime.isDnsGameComment(row.comment, name, kind)) await runtime.deleteById('/ip/firewall/mangle', row['.id']);
    }
    for (const row of filters) {
        if (row['.id'] && runtime.isDnsGameComment(row.comment, name, kind)) await runtime.deleteById('/ip/firewall/filter', row['.id']);
    }
    if (kind === 'route') return;
    for (const row of lists) {
        if (row.list === runtime.dnsGameList(name) && row['.id']) await runtime.deleteById('/ip/firewall/address-list', row['.id']);
    }
};

runtime.ensureDnsGameJoin = async function ensureDnsGameJoin(name, slots) {
    const comment = 'Exitflow dns game join ' + name;
    const mangles = await runtime.apiList('/ip/firewall/mangle?.proplist=.id,action,protocol,dst-address,comment,disabled');
    for (const slot of slots) {
        for (const protocol of ['udp', 'tcp']) {
            const existing = mangles.find(row => row.comment === comment && row.action === 'add-src-to-address-list'
                && row.protocol === protocol && ipOnly(row['dst-address']) === slot.ip && !isTrue(row.disabled));
            if (existing) continue;
            await runtime.addRouterRow('/ip/firewall/mangle', {
                chain: 'prerouting',
                action: 'add-src-to-address-list',
                'address-list': runtime.dnsGameList(name),
                'address-list-timeout': '04:00:00',
                protocol,
                'dst-address': slot.ip,
                'dst-port': '53',
                'src-address-list': '!' + runtime.CONSOLE_DNS_VPN_LIST,
                passthrough: 'yes',
                comment
            });
        }
    }
};
}
