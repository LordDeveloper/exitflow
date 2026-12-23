import { isTrue, isIpv4, ipOnly, assertId, asList, asId } from '../../shared/router/utilities.js';
import { createRouterPreparation } from './router-prerequisites.js';

export function register(runtime) {
runtime.prepareRouterChecks = createRouterPreparation(runtime);
runtime.testUplinkPublicIp = async function testUplinkPublicIp(name, quiet = false) {
    if (!runtime.monitoring) return;
    const heading = 'IP خروجی · ' + name;
    const session = { base: runtime.getBaseUrl(), headers: runtime.getAuthHeaders(false), generation: runtime.clientConnectionGeneration };
    const isCurrent = () => runtime.monitoring && runtime.getBaseUrl() === session.base
        && runtime.clientConnectionGeneration === session.generation;
    if (runtime.uplinkIpTests.has(session.base)) {
        if (!quiet) runtime.showRelayToast(heading, 'صبر کنید تا بررسی IP اینترفیس دیگر تمام شود.', true);
        return;
    }
    runtime.uplinkIpTests.add(session.base);
    const router = (path, method, body, timeout) => runtime.apiFetch(path, method, body, timeout, session);
    async function probe(target, local, clampMss = false) {
        const destination = target + '/32';
        const table = 'ef-ip-' + Array.from(crypto.getRandomValues(new Uint32Array(2)), n => n.toString(16)).join('');
        const resources = [];
        async function add(path, fields, key) {
            const resource = { path, key, value: fields[key], id: null };
            resources.unshift(resource);
            resource.id = asId(await router(path, 'PUT', fields));
            return resource;
        }
        let fetchStarted = false;
        let error;
        let ip;
        let cleanupFailed = false;
        try {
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
            if (clampMss) {
                const clamp = await add('/ip/firewall/mangle', {
                    ...scope, chain: 'output', protocol: 'tcp', 'dst-port': '443', 'tcp-flags': 'syn',
                    action: 'change-mss', 'tcp-mss': '1201-65535', 'new-mss': '1200', passthrough: 'yes', comment: table + '-mss'
                }, 'comment');
                await runtime.placeFirstRouterRule(router, clamp, row => row.chain === 'output');
            }
            fetchStarted = true;
            const result = await router('/tool/fetch', 'POST', {
                url: 'https://' + target + '/cdn-cgi/trace', 'src-address': local, output: 'user',
                'check-certificate': 'yes-without-crl', 'http-max-redirect-count': '0', duration: '8s'
            }, 14000);
            const data = asList(result).find(row => typeof row?.data === 'string')?.data || '';
            ip = /^ip=([^\r\n]+)/m.exec(data)?.[1]?.trim();
            if (!isIpv4(ip)) throw new Error('سرویس بررسی، IPv4 معتبری برنگرداند.');
        } catch (reason) {
            error = reason;
        } finally {
            for (const { path, key, value, id } of resources) {
                try {
                    const owned = id || asList(await router(path)).find(row => row[key] === value)?.['.id'];
                    if (owned) await router(path + '/' + assertId(owned), 'DELETE');
                } catch (reason) {
                    if (!/404|no such|not found/i.test(reason.message)) cleanupFailed = true;
                }
            }
        }
        const retryable = fetchStarted && /connection reset|timed?\s*out|timeout|connection refused|temporarily unavailable/i.test(error?.message || '');
        const offline = fetchStarted && /^HTTP 400:/i.test(error?.message || '')
            && /timed?\s*out|timeout|no route|network (?:is )?unreachable|connection refused/i.test(error.message);
        return { ip: error || cleanupFailed ? null : ip, error, retryable, offline, cleanupFailed };
    }

    let message;
    let measuredIp;
    let offline = false;
    try {
        await runtime.prepareRouterChecks();
        if (!isCurrent()) return null;
        const addresses = asList(await router('/ip/address?.proplist=address,interface,disabled,invalid'));
        const local = addresses.filter(row => row.interface === name && !isTrue(row.disabled) && !isTrue(row.invalid))
            .map(row => ipOnly(row.address)).find(ip => isIpv4(ip) && ip !== '0.0.0.0');
        if (!local) throw new Error('اینترفیس آدرس IPv4 فعال ندارد.');
        const primary = await probe('1.1.1.1', local);
        const missingCa = /no trusted CA certificate found/i.test(primary.error?.message || '');
        if (missingCa && !primary.cleanupFailed && isCurrent()) await runtime.prepareRouterChecks({ retry: true });
        const report = (missingCa || primary.retryable) && !primary.cleanupFailed && isCurrent()
            ? await probe('1.0.0.1', local, /handshake.*(?:timed?\s*out|timeout)/i.test(primary.error?.message || '')) : primary;
        measuredIp = report.ip;
        offline = !report.cleanupFailed && primary.offline && report.offline;
        if (report.cleanupFailed) throw new Error('پاک‌سازی تنظیمات موقت روی CHR تأیید نشد.');
        if (report.error) {
            if (/no trusted CA certificate found/i.test(report.error.message)) {
                throw new Error('CHR به گواهی HTTPS سرویس بررسی IP اعتماد ندارد. گواهی‌های ریشهٔ RouterOS را در بخش System → Certificates بررسی کنید.');
            }
            if (/handshake.*(?:timed?\s*out|timeout)/i.test(report.error.message)) {
                throw new Error('اتصال HTTPS از مسیر این Peer به مقصدهای بررسی IP کامل نشد. دسترسی TCP به پورت ۴۴۳ را بررسی کنید.');
            }
            throw report.error;
        }
        message = measuredIp;
    } catch (error) {
        message = 'بررسی IP خروجی ناموفق بود. ' + error.message;
    } finally {
        runtime.uplinkIpTests.delete(session.base);
        if (isCurrent()) {
            if (measuredIp && runtime.interfacePublicIps.get(name) !== measuredIp) {
                runtime.interfacePublicIps.set(name, measuredIp);
                runtime.saveInterfacePublicIps();
                runtime.updateInterfaceCardStats();
            }
            if (!quiet) runtime.showRelayToast(heading, message, !measuredIp);
        }
    }
    return measuredIp ? true : offline ? false : null;
};

runtime.testUplinkInternetPing = function testUplinkInternetPing(name, quiet = false, target = runtime.interfacePingTarget) {
    return runtime.testPeerPath(name, null, target, { quiet });
};

runtime.applySingleInterfaceDns = async function applySingleInterfaceDns(row, session) {
    runtime.assertInterfaceSession(session);
    runtime.consoleDnsSignature = '';
    const results = await runtime.ensureConsoleDns([row], session, row.name);
    runtime.assertInterfaceSession(session);
    const info = results.get(row.name);
    if (!info) throw new Error('پیکربندی DNS روی این اینترفیس در دسترس نیست.');
    runtime.interfaceDnsByName.set(row.name, info);
    runtime.publishInterfaces();
    if (info.state === 'error') throw new Error(info.detail);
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
