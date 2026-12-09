import { isTrue, isIpv4, ipOnly, assertId, asList } from '../../shared/router/utilities.js';
import { parseRosDuration } from '../../shared/router/formatting.js';

export function register(runtime) {
runtime.wireguardPeerManagerApiList = async function wireguardPeerManagerApiList(session, path) {
    try {
        return asList(await runtime.apiFetch(path, 'GET', null, 12000, session));
    } catch (error) {
        if (!String(path).includes('?.proplist=') || !/400|404|unknown/i.test(error.message)) throw error;
        return asList(await runtime.apiFetch(String(path).split('?')[0], 'GET', null, 12000, session));
    }
};

runtime.readInterfacePeers = async function readInterfacePeers(target, session = runtime.interfaceToolSession(target)) {
    if (!runtime.monitoring) throw new Error('ابتدا به روتر وصل شوید.');
    const [iface, peers] = await Promise.all([
        runtime.readToolInterface(session),
        runtime.wireguardPeerManagerApiList(session, runtime.wireguardPeersPath + '?.proplist=.id,interface,comment,public-key,endpoint-address,endpoint-port,allowed-address,persistent-keepalive,disabled')
    ]);
    if (!iface || !runtime.isNewWireguardInterface(iface) || !runtime.interfaceToolConnected(session)) {
        throw new Error('اینترفیس جدید پیدا نشد یا دیگر قابل مدیریت نیست.');
    }
    return peers.filter(peer => peer.interface === iface.name).map(runtime.publicInterfacePeer);
};

runtime.publicInterfacePeer = function publicInterfacePeer(peer) {
    const fields = ['.id', 'comment', 'interface', 'public-key', 'endpoint-address', 'endpoint-port', 'allowed-address', 'persistent-keepalive', 'disabled'];
    return { ...Object.fromEntries(fields.map(key => [key, String(peer[key] ?? '')])),
        keepaliveSeconds: String(Math.round(parseRosDuration(peer['persistent-keepalive']) || 0)) };
};

runtime.removeWireguardPeer = async function removeWireguardPeer(target, peer) {
    if (!await runtime.confirmPanel('این peer از اینترفیس ' + target.name + ' حذف شود؟', {
        title: 'حذف peer', acceptLabel: 'حذف peer', destructive: true,
        items: [String(peer['public-key'] || '').slice(0, 24) + '…']
    })) return;
    {
        if (!runtime.interfaceToolConnected(target.session)) throw new Error('اتصال به روتر تغییر کرده است.');
        const current = (await runtime.wireguardPeerManagerApiList(target.session, runtime.wireguardPeersPath + '?.proplist=.id,interface,comment,public-key,endpoint-port,endpoint-address,allowed-address'))
            .find(row => row['.id'] === peer['.id'] && row.interface === target.name
                && row['public-key'] === peer['public-key']);
        if (!current) throw new Error('peer تغییر کرده است؛ فهرست را دوباره باز کنید.');
        const managed = String(current.comment || '').startsWith('ExitFlow peer ');
        const comment = current.comment || '';
        const natRows = await runtime.wireguardPeerManagerApiList(target.session,
            '/ip/firewall/nat?.proplist=.id,comment,out-interface,chain,action,dst-address,to-addresses,disabled');
        const addresses = managed
            ? await runtime.wireguardPeerManagerApiList(target.session, '/ip/address?.proplist=.id,interface,address,comment,dynamic,disabled')
            : [];
        const sources = new Set(addresses.filter(row => row.interface === target.name && row.comment === comment
            && !isTrue(row.dynamic)).map(row => ipOnly(row.address)));
        if (managed && !sources.size) throw new Error('قانون خروجی این peer قابل شناسایی نیست؛ peer حفظ شد.');
        const destinations = String(current['allowed-address'] || '').split(',').filter(Boolean);
        const nats = natRows.filter(row => row.comment === comment && comment.startsWith('ExitFlow peer ')
            && row['out-interface'] === target.name && row.chain === 'srcnat' && row.action === 'src-nat'
            && sources.has(row['to-addresses']) && destinations.includes(row['dst-address']));
        let serverExits = [];
        if (managed) {
            serverExits = await runtime.serverExitsForRemoval({ protocol: 'wireguard', name: target.name, peers: [current] });
            await runtime.removeServerExits(serverExits);
        }
        for (const nat of nats) {
            if (!runtime.interfaceToolConnected(target.session)) throw new Error('اتصال به روتر تغییر کرده است.');
            await runtime.apiFetch('/ip/firewall/nat/' + assertId(nat['.id']), 'DELETE', null, 12000, target.session);
        }
        if (!runtime.interfaceToolConnected(target.session)) throw new Error('اتصال به روتر تغییر کرده است.');
        await runtime.apiFetch(runtime.wireguardPeersPath + '/' + assertId(current['.id']), 'DELETE', null, 12000, target.session);
        if (managed) {
            const removedNatIds = new Set(nats.map(row => row['.id']));
            for (const address of addresses.filter(row => row.interface === target.name
                && row.comment === comment && !isTrue(row.dynamic)
                && !natRows.some(nat => !removedNatIds.has(nat['.id'])
                    && nat['to-addresses'] === ipOnly(row.address)))) {
                if (!runtime.interfaceToolConnected(target.session)) throw new Error('اتصال به روتر تغییر کرده است.');
                await runtime.apiFetch('/ip/address/' + assertId(address['.id']), 'DELETE', null, 12000, target.session);
            }
        }
        void runtime.loadWireguardSection().catch(error => runtime.setPollStatus(error.message));
    }
};

runtime.saveInterfacePeer = async function saveInterfacePeer(target, wireguardPeerManagerRows, wireguardPeerEditing, values) {
    const data = { get: key => values[key], has: key => Boolean(values[key]) };
    {
        if (!runtime.interfaceToolConnected(target.session)) throw new Error('اتصال به روتر تغییر کرده است.');
        const key = String(data.get('public-key') || '').trim();
        if (!/^[A-Za-z0-9+/]{43}=$/.test(key)) throw new Error('Public key نامعتبر است.');
        const endpoint = String(data.get('endpoint-address') || '').trim();
        const port = String(data.get('endpoint-port') || '0');
        if (endpoint && !endpoint.includes(':') && !/^[a-z0-9.-]+$/i.test(endpoint)) throw new Error('Endpoint address نامعتبر است.');
        if (endpoint.includes(':')) runtime.parseWireGuardAddress(endpoint.replace(/^\[|\]$/g, ''), false);
        if (endpoint && !Number(port)) throw new Error('برای Endpoint یک پورت معتبر وارد کنید.');
        if (!/^\d{1,5}$/.test(port) || Number(port) > 65535) throw new Error('Endpoint port نامعتبر است.');
        const allowed = String(data.get('allowed-address') || '').split(/[\s,]+/).filter(Boolean)
            .map(value => runtime.parseWireGuardAddress(value, false).address);
        if (!allowed.length) throw new Error('حداقل یک Allowed IP وارد کنید.');
        const allowedV4 = allowed.filter(value => !value.includes(':')).flatMap(runtime.peerDestinationRanges);
        const otherPeers = wireguardPeerManagerRows.filter(peer => peer['.id'] !== wireguardPeerEditing?.['.id']);
        for (const peer of otherPeers) {
            const ranges = String(peer['allowed-address'] || '').split(',').filter(value => value && !value.includes(':'))
                .flatMap(runtime.peerDestinationRanges);
            if (ranges.some(existing => allowedV4.some(candidate => candidate.start <= existing.end && existing.start <= candidate.end))) {
                throw new Error('Allowed IPها با peer دیگری روی این اینترفیس هم‌پوشانی دارند.');
            }
        }
        const keepalive = String(data.get('persistent-keepalive') || '0');
        if (!/^\d{1,5}$/.test(keepalive) || Number(keepalive) > 65535) throw new Error('Persistent Keepalive نامعتبر است.');
        const patch = { 'public-key': key, 'endpoint-address': endpoint.replace(/^\[|\]$/g, ''), 'endpoint-port': port,
            'allowed-address': [...new Set(allowed)].join(','), 'persistent-keepalive': keepalive + 's',
            disabled: data.has('disabled') ? 'yes' : 'no' };
        const psk = String(data.get('preshared-key') || '').trim();
        if (psk && !/^[A-Za-z0-9+/]{43}=$/.test(psk)) throw new Error('Preshared key نامعتبر است.');
        if (psk && data.has('clear-preshared-key')) throw new Error('حذف یا جایگزینی Preshared key را انتخاب کنید.');
        if (psk) patch['preshared-key'] = psk;
        else if (data.has('clear-preshared-key')) patch['preshared-key'] = '';
        if (endpoint && !isIpv4(endpoint) && !endpoint.includes(':')) {
            const resolved = await runtime.resolveExitEndpoint(endpoint, target.session);
            if (resolved.useIp) patch['endpoint-address'] = resolved.address;
        }
        if (wireguardPeerEditing) {
            if (wireguardPeerEditing['public-key'] !== key && String(wireguardPeerEditing.comment || '').startsWith('ExitFlow peer ')) {
                throw new Error('Public key این peer مدیریت‌شده را نمی‌توان تغییر داد؛ آن را حذف و دوباره بسازید.');
            }
            runtime.assertInterfaceSession(target.session);
            await runtime.apiFetch(runtime.wireguardPeersPath + '/' + assertId(wireguardPeerEditing['.id']), 'PATCH', patch, 12000, target.session);
        } else {
            runtime.assertInterfaceSession(target.session);
            await runtime.apiFetch(runtime.wireguardPeersPath, 'PUT', { ...patch, interface: target.name }, 12000, target.session);
        }
    }
};
}
