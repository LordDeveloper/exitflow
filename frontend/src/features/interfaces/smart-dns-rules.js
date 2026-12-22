import { isIpv4 } from '../../shared/router/utilities.js';

/**
 * Build the owned rules for a CHR Smart DNS container. Paths are returned in
 * RouterOS evaluation order. The caller must install the guards before NAT.
 */
export function smartDnsRules({ peer, veth, container, gateway, addresses, eligible }) {
    if (![peer, veth, eligible].every(value => typeof value === 'string' && /^[a-z\d_.-]+$/i.test(value))) {
        throw new Error('Invalid Smart DNS interface or address-list name.');
    }
    const ips = [container, gateway, ...addresses];
    if (addresses.length < 1 || addresses.length > 2 || !ips.every(isIpv4) || new Set(ips).size !== ips.length) {
        throw new Error('Smart DNS requires distinct IPv4 addresses.');
    }

    const clientMark = 'ef-sdns-' + veth;
    const upstreamMark = 'ef-sni-' + veth;
    if (clientMark.length > 32) throw new Error('Smart DNS veth name is too long.');
    const inContainer = { 'in-interface': veth, 'src-address': container };
    const proxyTraffic = { ...inContainer, protocol: 'tcp', 'dst-port': '443' };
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
            { chain: 'forward', action: 'accept', 'connection-mark': clientMark,
                'out-interface': veth, 'dst-address': container, 'src-address-list': eligible },
            { chain: 'forward', action: 'accept', 'connection-mark': clientMark,
                'in-interface': veth, 'src-address': container, 'dst-address-list': eligible,
                'connection-state': 'established,related' },
            { chain: 'forward', action: 'drop', 'out-interface': veth, 'dst-address': container,
                'connection-state': 'new' }
        ]],
        ['/ip/firewall/nat', [
            { chain: 'srcnat', action: 'src-nat', 'out-interface': veth, 'connection-mark': clientMark,
                'to-addresses': gateway }
        ]]
    ];
    const [raw, mangle, , nat] = groups.map(([, rows]) => rows);
    for (const address of addresses) {
        for (const [protocol, port] of [['udp', '53'], ['tcp', '53'], ['tcp', '443']]) {
            const match = { protocol, 'dst-address': address, 'dst-port': port };
            raw.push({ ...match, chain: 'prerouting', action: 'drop', 'src-address-list': '!' + eligible });
            mangle.push({ ...match, chain: 'prerouting', action: 'mark-connection',
                'src-address-list': eligible, 'new-connection-mark': clientMark, passthrough: 'yes' });
            nat.push({ ...match, chain: 'dstnat', action: 'dst-nat', 'src-address-list': eligible,
                'connection-mark': clientMark, 'to-addresses': container });
        }
        raw.push({ chain: 'prerouting', action: 'drop', protocol: 'udp',
            'dst-address': address, 'dst-port': '443' });
    }
    mangle.push({ chain: 'prerouting', action: 'accept', 'connection-mark': clientMark });
    return groups.flatMap(([path, rows]) => rows.map((rule, index) => ({
        path, rule: { ...rule, comment: 'Exitflow smart DNS ' + veth + ' ' + path + ' ' + index }
    })));
}
