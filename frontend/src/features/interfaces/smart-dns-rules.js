import { isIpv4 } from '../../shared/router/utilities.js';

/**
 * Build the owned rules for a CHR Smart DNS container. Paths are returned in
 * RouterOS evaluation order. The caller must install the guards before NAT.
 */
export function smartDnsRules({ peer, veth, owner = veth, container, gateway, addresses, eligible, lan, blocked, upstream }) {
    if (![peer, veth, owner, eligible].every(value => typeof value === 'string' && /^[a-z\d_.-]+$/i.test(value))) {
        throw new Error('Invalid Smart DNS interface or address-list name.');
    }
    const ips = [container, gateway, ...addresses];
    if (addresses.length < 1 || addresses.length > 2 || !ips.every(isIpv4) || new Set(ips).size !== ips.length) {
        throw new Error('Smart DNS requires distinct IPv4 addresses.');
    }

    const clientMark = 'ef-sdns-' + veth;
    const upstreamMark = 'ef-sni-' + veth;
    if (clientMark.length > 32) throw new Error('Smart DNS veth name is too long.');
    const lanMatch = lan ? { 'in-interface': lan } : {};
    const inContainer = { 'in-interface': veth, 'src-address': container };
    const proxyTraffic = { ...inContainer, protocol: 'tcp', 'dst-port': '443' };
    const dnsOut = upstream ? ['udp', 'tcp'].map(protocol => ({
        ...inContainer, protocol, 'dst-address': upstream, 'dst-port': '53'
    })) : [];
    const groups = [
        ['/ip/firewall/raw', []],
        ['/ip/firewall/mangle', [
            { ...proxyTraffic, chain: 'prerouting', action: 'mark-connection',
                'connection-state': 'new', 'new-connection-mark': upstreamMark, passthrough: 'yes' },
            { ...proxyTraffic, chain: 'prerouting', action: 'mark-routing',
                'connection-mark': upstreamMark, 'new-routing-mark': peer, passthrough: 'no' },
        ]],
        ['/ip/firewall/filter', [
            { ...proxyTraffic, chain: 'input', action: 'drop' },
            { ...proxyTraffic, chain: 'forward', action: 'drop', 'out-interface': '!' + peer },
            { chain: 'forward', action: 'accept', 'connection-mark': upstreamMark,
                'in-interface': veth, 'out-interface': peer },
            { chain: 'forward', action: 'accept', 'connection-mark': upstreamMark,
                'in-interface': peer, 'out-interface': veth, 'connection-state': 'established,related' },
            { ...lanMatch, chain: 'forward', action: 'accept', 'connection-mark': clientMark,
                'out-interface': veth, 'dst-address': container, 'src-address-list': eligible },
            { chain: 'forward', action: 'accept', 'connection-mark': clientMark,
                'in-interface': veth, 'src-address': container, 'dst-address-list': eligible,
                'connection-state': 'established,related' },
            ...dnsOut.map(match => ({ ...match, chain: 'forward', action: 'accept' })),
            ...dnsOut.map(match => ({ chain: 'forward', action: 'accept', 'out-interface': veth,
                'dst-address': container, 'src-address': upstream, protocol: match.protocol, 'src-port': '53',
                'connection-state': 'established,related' })),
            { chain: 'forward', action: 'drop', 'out-interface': veth, 'dst-address': container },
            { ...inContainer, chain: 'forward', action: 'drop' }
        ]],
        ['/ip/firewall/nat', [
            ...dnsOut.map(match => ({ chain: 'srcnat', action: 'masquerade', 'src-address': container,
                'dst-address': upstream, protocol: match.protocol, 'dst-port': '53', 'out-interface': '!' + veth })),
            { chain: 'srcnat', action: 'src-nat', 'out-interface': veth, 'connection-mark': clientMark,
                'to-addresses': gateway }
        ]]
    ];
    const [raw, mangle, filter, nat] = groups.map(([, rows]) => rows);
    for (const address of addresses) {
        for (const [protocol, port] of [['udp', '53'], ['tcp', '53'], ['tcp', '443']]) {
            const match = { protocol, 'dst-address': address, 'dst-port': port };
            // A missing or bypassed destination NAT must not fall through to the router's resolver.
            filter.push({ ...match, chain: 'input', action: 'drop' });
            raw.push({ ...match, chain: 'prerouting', action: 'drop', 'src-address-list': '!' + eligible });
            if (lan) raw.push({ ...match, chain: 'prerouting', action: 'drop', 'in-interface': '!' + lan });
            if (blocked) raw.push({ ...match, chain: 'prerouting', action: 'drop', 'src-address-list': blocked });
            mangle.push({ ...match, ...lanMatch, chain: 'prerouting', action: 'mark-connection',
                'src-address-list': eligible, 'new-connection-mark': clientMark, passthrough: 'yes' });
            nat.push({ ...match, ...lanMatch, chain: 'dstnat', action: 'dst-nat', 'src-address-list': eligible,
                'connection-mark': clientMark, 'to-addresses': container });
        }
        raw.push({ chain: 'prerouting', action: 'drop', protocol: 'udp',
            'dst-address': address, 'dst-port': '443' });
    }
    mangle.push({ chain: 'prerouting', action: 'accept', 'connection-mark': clientMark });
    return groups.flatMap(([path, rows]) => rows.map((rule, index) => ({
        path, rule: { ...rule, comment: 'Exitflow smart DNS ' + owner + ' ' + path + ' ' + index }
    })));
}
