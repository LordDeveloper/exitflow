import { isTrue, isIpv4, asList } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.readInterfaceAddresses = async function readInterfaceAddresses(name, needsIpv6 = false, session = runtime.interfaceToolSession(null)) {
    const { apiList } = runtime.interfaceRequests(session);
    const paths = ['/ip/address', '/ipv6/address'];
    return (await Promise.all(paths.map(async path => {
        try {
            const rows = await apiList(path + '?.proplist=.id,interface,address,dynamic,disabled');
            return rows.filter(row => row.interface === name && !isTrue(row.dynamic)).map(row => ({ ...row, path }));
        } catch (error) {
            if (path === '/ipv6/address' && !needsIpv6 && /404|unknown/i.test(error.message)) return [];
            throw error;
        }
    }))).flat();
};

runtime.ensureUplinkNameIsUnusedByClients = async function ensureUplinkNameIsUnusedByClients(name, session = runtime.interfaceToolSession(null)) {
    const { apiList } = runtime.interfaceRequests(session);
    const [lists, tables] = await Promise.all([
        apiList('/ip/firewall/address-list?.proplist=list'),
        apiList('/routing/table?.proplist=name')
    ]);
    if (lists.some(row => row.list === name) || tables.some(row => row.name === name)) {
        throw new Error('اینترفیس در سیاست مسیریابی کلاینت‌ها استفاده می‌شود. ابتدا وابستگی کلاینت‌ها را بردارید.');
    }
};

runtime.resolveExitEndpoint = async function resolveExitEndpoint(hostname, session = runtime.interfaceToolSession(null)) {
    const { apiFetch } = runtime.interfaceRequests(session);
    try {
        const response = await apiFetch('/resolve', 'POST', { 'domain-name': hostname });
        const address = asList(response)[0]?.ret;
        if (address && (isIpv4(address) || address.includes(':'))) return { address, useIp: false };
    } catch (error) {
        if (!/dns|could not resolve|cannot resolve|no such host|HTTP 404/i.test(error.message)) throw error;
    }
    try {
        const { address } = await runtime.localDashboard('resolve-endpoint', { hostname });
        runtime.assertInterfaceSession(session);
        return { address, useIp: true };
    } catch (error) {
        throw new Error('حل نام سرور WireGuard ناموفق بود (' + hostname + '). ' + error.message
            + ' می‌توانید Endpoint را با IP سرور و همان پورت وارد کنید.');
    }
};
}
