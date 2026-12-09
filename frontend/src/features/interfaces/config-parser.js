import { isIpv4 } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.parseWireGuardAddress = function parseWireGuardAddress(value, prefixRequired = true) {
    const match = value.match(/^([^/]+)(?:\/(\d{1,3}))?$/);
    if (!match || (prefixRequired && match[2] == null)) throw new Error('آدرس IP یا پیشوند نامعتبر است.');
    let ip = match[1];
    const ipv6 = ip.includes(':');
    if (ipv6 && /^[0-9a-f:.]+$/i.test(ip)) {
        try {
            ip = new URL('http://[' + ip + ']').hostname.slice(1, -1);
        } catch {
            throw new Error('آدرس IPv6 نامعتبر است.');
        }
    } else if (!isIpv4(ip)) {
        throw new Error('آدرس IP نامعتبر است.');
    }
    const prefix = Number(match[2] ?? (ipv6 ? 128 : 32));
    if (prefix > (ipv6 ? 128 : 32)) throw new Error('پیشوند IP نامعتبر است.');
    return { address: ip + '/' + prefix, path: ipv6 ? '/ipv6/address' : '/ip/address' };
};

runtime.parseExitConfig = function parseExitConfig(text, requirePrivateKey = true) {
    let section;
    const sections = new Map();
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.split('#', 1)[0].trim();
        if (!line || line.startsWith(';')) continue;
        const header = line.match(/^\[(Interface|Peer)\]$/i);
        if (header) {
            const name = header[1].toLowerCase();
            if (sections.has(name)) throw new Error('کانفیگ باید یک Interface و یک Peer داشته باشد.');
            section = new Map();
            sections.set(name, section);
            continue;
        }
        const field = line.match(/^([a-z]+)\s*=\s*(.+)$/i);
        if (!section || !field) throw new Error('ساختار فایل کانفیگ WireGuard نامعتبر است.');
        const key = field[1].toLowerCase();
        if (section.has(key) && !['address', 'allowedips'].includes(key)) {
            throw new Error('یک فیلد در کانفیگ تکرار شده است.');
        }
        section.set(key, section.has(key) ? section.get(key) + ',' + field[2] : field[2]);
    }
    const iface = sections.get('interface');
    const peer = sections.get('peer');
    const privateKey = iface?.get('privatekey');
    const publicKey = peer?.get('publickey');
    const psk = peer?.get('presharedkey');
    const validKey = key => /^[A-Za-z0-9+/]{43}=$/.test(key || '');
    if (((requirePrivateKey || privateKey != null) && !validKey(privateKey)) || !validKey(publicKey) || (psk != null && !validKey(psk))) {
        throw new Error('کلیدهای WireGuard در کانفیگ ناقص یا نامعتبرند.');
    }
    const parseList = (value, required) => {
        if (!value) throw new Error('Address و AllowedIPs در کانفیگ الزامی هستند.');
        return value.split(',').map(item => runtime.parseWireGuardAddress(item.trim(), required));
    };
    const addresses = [...new Map(parseList(iface.get('address'), true).map(row => [row.address, row])).values()];
    const allowed = parseList(peer.get('allowedips'), false).map(row => row.address);
    const endpoint = peer.get('endpoint')?.match(/^(?:\[([0-9a-f:.]+)\]|([a-z0-9.-]+)):(\d{1,5})$/i);
    const port = Number(endpoint?.[3]);
    if (!endpoint || port < 1 || port > 65535) throw new Error('Endpoint یا پورت آن نامعتبر است.');
    const host = endpoint[1] || endpoint[2];
    if (endpoint[1]) runtime.parseWireGuardAddress(host, false);
    const settings = privateKey ? { 'private-key': privateKey } : {};
    for (const [field, property, minimum] of [['listenport', 'listen-port', 1], ['mtu', 'mtu', 68]]) {
        const value = iface.get(field);
        if (value == null) continue;
        if (!/^\d{1,5}$/.test(value) || Number(value) < minimum || Number(value) > 65535) {
            throw new Error('ListenPort یا MTU نامعتبر است.');
        }
        settings[property] = value;
    }
    const keepalive = peer.get('persistentkeepalive') ?? '0';
    if (!/^\d{1,5}$/.test(keepalive) || Number(keepalive) > 65535) {
        throw new Error('PersistentKeepalive نامعتبر است.');
    }
    return {
        settings, addresses, host, dns: iface.get('dns')?.split(',').map(value => value.trim()).filter(isIpv4),
        peer: {
            'public-key': publicKey, 'preshared-key': psk || '',
            'endpoint-address': host, 'endpoint-port': String(port),
            'allowed-address': allowed.join(','), 'persistent-keepalive': keepalive + 's'
        }
    };
};

runtime.validateInterfaceName = function validateInterfaceName(name) {
    if (!/^[A-Za-z0-9_.-]{1,63}$/.test(name) || /^(mv-wg-|main$|mv2tr$)/i.test(name)) {
        throw new Error('نام اینترفیس نامعتبر یا رزروشده است.');
    }
    return name;
};

runtime.interfaceRequests = function interfaceRequests(session) {
    return runtime.interfaceRequestService.bind(session);
};
}
