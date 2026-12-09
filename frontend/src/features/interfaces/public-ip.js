import { isTrue, isIpv4, ipOnly, assertId, asList, asId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.testUplinkPublicIp = async function testUplinkPublicIp(name, quiet = false) {
    if (!runtime.monitoring) return;
    const heading = 'IP خروجی · ' + name;
    const target = '1.1.1.1';
    const destination = target + '/32';
    const session = { base: runtime.getBaseUrl(), headers: runtime.getAuthHeaders(false) };
    if (runtime.uplinkIpTests.has(session.base)) {
        if (!quiet) runtime.showRelayToast(heading, 'صبر کنید تا بررسی IP اینترفیس دیگر تمام شود.', true);
        return;
    }
    runtime.uplinkIpTests.add(session.base);
    const router = (path, method, body, timeout) => runtime.apiFetch(path, method, body, timeout, session);
    const table = 'ef-ip-' + Array.from(crypto.getRandomValues(new Uint32Array(2)), n => n.toString(16)).join('');
    const resources = [];
    async function add(path, fields, key) {
        const resource = { path, key, value: fields[key], id: null };
        resources.unshift(resource);
        resource.id = asId(await router(path, 'PUT', fields));
        return resource;
    }
    let message;
    let measuredIp;
    let fetchStarted = false;
    let offline = false;
    let failed = false;
    try {
        const addresses = asList(await router('/ip/address?.proplist=address,interface,disabled,invalid'));
        const local = addresses.filter(row => row.interface === name && !isTrue(row.disabled) && !isTrue(row.invalid))
            .map(row => ipOnly(row.address)).find(ip => isIpv4(ip) && ip !== '0.0.0.0');
        if (!local) throw new Error('اینترفیس آدرس IPv4 فعال ندارد.');
        await add('/routing/table', { name: table, fib: 'yes' }, 'name');
        const route = { 'dst-address': destination, gateway: name, 'routing-table': table, comment: table };
        for (let attempt = 0; ; attempt++) {
            try {
                await add('/ip/route', route, 'comment');
                break;
            } catch (error) {
                if (attempt === 4 || !/unknown routing table|does not match any value of routing-table/i.test(error.message)) throw error;
                resources.shift(); // The router explicitly rejected this route.
                await new Promise(resolve => setTimeout(resolve, 300));
            }
        }
        const scope = { 'src-address': local + '/32', 'dst-address': destination };
        const rule = await add('/routing/rule', {
            ...scope, action: 'lookup-only-in-table', table, comment: table
        }, 'comment');
        await runtime.placeFirstRouterRule(router, rule);
        const mark = await add('/ip/firewall/mangle', {
            ...scope, chain: 'output', protocol: 'tcp', 'dst-port': '443', action: 'mark-routing',
            'new-routing-mark': table, passthrough: 'no', comment: table
        }, 'comment');
        await runtime.placeFirstRouterRule(router, mark, row => row.chain === 'output');
        fetchStarted = true;
        const result = await router('/tool/fetch', 'POST', {
            url: 'https://' + target + '/cdn-cgi/trace', 'src-address': local, output: 'user',
            'check-certificate': 'yes-without-crl', 'http-max-redirect-count': '0', duration: '8s'
        }, 14000);
        const data = asList(result).find(row => typeof row?.data === 'string')?.data || '';
        const ip = /^ip=([^\r\n]+)/m.exec(data)?.[1]?.trim();
        if (!isIpv4(ip)) throw new Error('سرویس بررسی، IPv4 معتبری برنگرداند.');
        measuredIp = message = ip;
    } catch (error) {
        failed = true;
        offline = fetchStarted && /^HTTP 400:/i.test(error.message) &&
            /timed?\s*out|timeout|no route|network (?:is )?unreachable|connection refused/i.test(error.message);
        message = 'بررسی IP خروجی ناموفق بود. ' + error.message;
    } finally {
        let cleanupFailed = false;
        for (const { path, key, value, id } of resources) {
            try {
                const owned = id || asList(await router(path)).find(row => row[key] === value)?.['.id'];
                if (owned) await router(path + '/' + assertId(owned), 'DELETE');
            } catch (error) {
                if (!/404|no such|not found/i.test(error.message)) cleanupFailed = true;
            }
        }
        runtime.uplinkIpTests.delete(session.base);
        if (cleanupFailed) {
            offline = false;
            message += ' · پاک‌سازی تنظیمات موقت روی CHR تأیید نشد.';
            failed = true;
        }
        if (!quiet && runtime.monitoring && runtime.getBaseUrl() === session.base) {
            if (measuredIp && runtime.interfacePublicIps.get(name) !== measuredIp) {
                runtime.interfacePublicIps.set(name, measuredIp);
                runtime.saveInterfacePublicIps();
                runtime.updateInterfaceCardStats();
            }
            runtime.showRelayToast(heading, message, failed);
        }
    }
    return measuredIp ? true : offline ? false : null;
};

runtime.testUplinkInternetPing = function testUplinkInternetPing(name, quiet = false) {
    return runtime.testPeerPath(name, null, runtime.interfacePingTarget, null, { quiet });
};

runtime.applyInterfaceDns = async function applyInterfaceDns(session = runtime.interfaceToolSession(null)) {
    runtime.assertInterfaceSession(session);
    await runtime.runInterfaceAction(async () => {
        const [interfaces] = await runtime.readUplinks(session);
        runtime.assertInterfaceSession(session);
        runtime.consoleDnsSignature = '';
        const done = await runtime.provisionConsoleDns(interfaces, session.base, session);
        if (!done) throw new Error(runtime.uplinkStatus.textContent);
    });
};
}
