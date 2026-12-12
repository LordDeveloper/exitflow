import { isTrue, isIpv4, ipOnly } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.readIfaceModems = async function readIfaceModems(session = runtime.interfaceToolSession(null)) {
    const { apiList } = runtime.interfaceRequests(session);
    const [addresses, interfaces, arp, routes] = await Promise.all([
        apiList('/ip/address?.proplist=.id,address,interface,dynamic,disabled,invalid,comment'),
        apiList('/interface?.proplist=name,type,disabled,running,slave'),
        apiList('/ip/arp?.proplist=address,interface'),
        apiList('/ip/route?.proplist=.id,dst-address,routing-table,active,disabled,gateway,immediate-gw,comment,distance,pref-src')
    ]);
    const eligible = new Set(interfaces.filter(row => ['ether', 'bridge', 'vlan'].includes(row.type)
        && !isTrue(row.disabled) && !isTrue(row.slave)).map(row => row.name));
    const running = new Map(interfaces.map(row => [row.name, row.running === undefined ? null : isTrue(row.running)]));
    const staticAddresses = addresses.filter(row => !isTrue(row.dynamic) && !isTrue(row.disabled)
        && !isTrue(row.invalid) && eligible.has(row.interface) && isIpv4(ipOnly(row.address)) && row.address.includes('/'));
    const state = await runtime.probeModemGateways({
        addresses: staticAddresses,
        routes,
        arp,
        eligible,
        running
    }, session);
    return runtime.discoverModems(state);
};

runtime.readIfaceModemPolicy = async function readIfaceModemPolicy(session = runtime.interfaceToolSession(null)) {
    return runtime.interfaceModemPolicyService.read(session);
};

runtime.writeIfaceModemEntry = async function writeIfaceModemEntry(kind, name, key, session = runtime.interfaceToolSession(null), policy = null) {
    return runtime.interfaceModemPolicyService.write(kind, name, key, session, policy);
};

runtime.isUdpProtocol = function isUdpProtocol(value) {
    return String(value || '').toLowerCase() === 'udp' || String(value) === '17';
};
}
