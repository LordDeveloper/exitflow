import { SSTP_PATH, SSTP_OWN, SSTP_MANGLE, SSTP_ROUTE, SSTP_RULE, SSTP_NAT, SSTP_LIST, SSTP_FILTER, SSTP_V6 } from './constants.js';

export function createSstpProbes(context) {
    const { live } = context;
    const sstpSessionCurrent = (...args) => context.sstpSessionCurrent(...args);
    const sstpApi = (...args) => context.sstpApi(...args);
    const sstpList = (...args) => context.sstpList(...args);
    const readSstp = (...args) => context.readSstp(...args);
    const sstpPrefix = (...args) => context.sstpPrefix(...args);
    const sstpCapabilities = (...args) => context.sstpCapabilities(...args);
    const sstpTables = (...args) => context.sstpTables(...args);
    const sstpMembership = (...args) => context.sstpMembership(...args);
    const asList = (...args) => context.asList(...args);
    const assertId = (...args) => context.assertId(...args);
    const isIpv4 = (...args) => context.isIpv4(...args);
    const isTrue = (...args) => context.isTrue(...args);
    const parseRouteGateway = (...args) => context.parseRouteGateway(...args);
    const sameIp = (...args) => context.sameIp(...args);
    const isClientAddressList = (...args) => context.isClientAddressList(...args);
    const peerFromGameList = (...args) => context.peerFromGameList(...args);
    const ipOnly = (...args) => context.ipOnly(...args);
    const summarizePing = (...args) => context.summarizePing(...args);
    const pingMilliseconds = (...args) => context.pingMilliseconds(...args);

    function sstpMetric(value, unit, decimals = 1) {
        return value == null ? '—' : Number(value.toFixed(decimals)) + ' ' + unit;
    }

    function sstpPingSummary(result) {
        const { sent, received, avg } = summarizePing(result);
        const samples = asList(result).filter(row => !/timeout|unreachable/i.test(row.status || ''))
            .map(row => pingMilliseconds(row.time)).filter(value => value != null);
        const ordered = [...samples].sort((a, b) => a - b);
        const percentile = p => ordered.length ? ordered[Math.ceil(ordered.length * p) - 1] : null;
        const middle = Math.floor(ordered.length / 2);
        const median = ordered.length % 2 ? ordered[middle] : (ordered[middle - 1] + ordered[middle]) / 2;
        return {
            current: samples.at(-1), min: ordered[0], average: pingMilliseconds(avg),
            median: ordered.length ? median : null, max: ordered.at(-1), p95: percentile(.95), sent, received,
            jitter: samples.length > 1 ? samples.slice(1).reduce((sum, value, i) => sum + Math.abs(value - samples[i]), 0)
                / (samples.length - 1) : null,
            loss: sent ? 100 * (sent - received) / sent : null
        };
    }

    function sstpPingText(stats) {
        if (!stats) return '—';
        const ms = value => sstpMetric(value, 'ms', 2);
        return 'RTT ' + ms(stats.current) + ' · Min ' + ms(stats.min) + ' · Avg ' + ms(stats.average)
            + ' · Median ' + ms(stats.median) + ' · Max ' + ms(stats.max) + ' · P95 ' + ms(stats.p95)
            + ' · Jitter ' + ms(stats.jitter) + ' · Loss ' + sstpMetric(stats.loss, '%');
    }

    function recentSstpFailure(logs, iface) {
        const prefix = iface + ':';
        for (const row of [...logs].reverse()) {
            if (!String(row.topics).includes('sstp') || !String(row.message).startsWith(prefix)) continue;
            const message = row.message.slice(prefix.length).trim();
            if (/^(initializing|connecting|authenticated|connected)\b/i.test(message)) break;
            if (/certificat|tls|ssl/i.test(message) && /fail|error|terminat/i.test(message)) return { reason: 'گواهی TLS', row };
            if (/fail(?:ed|ure)? to authenticate|authentication (?:failed|failure)|invalid password/i.test(message)) {
                return { reason: 'احراز هویت', row };
            }
            if (/timeout|timed out/i.test(message)) return { reason: 'مهلت اتصال', row };
        }
        return null;
    }

    async function requireSstpIpv4(session, config) {
        if (isTrue(config.row.disabled)) throw new Error('Peer SSTP غیرفعال است.');
        const addresses = await sstpList(session, '/ip/address?.proplist=address,interface,network,dynamic,disabled,invalid');
        const ppp = addresses.find(row => row.interface === config.row.name && isTrue(row.dynamic)
            && !isTrue(row.disabled) && !isTrue(row.invalid) && isIpv4(ipOnly(row.address)));
        if (ppp) return ppp;
        const logs = await sstpList(session, '/log?.proplist=topics,message').catch(() => []);
        const failure = recentSstpFailure(logs, config.row.name);
        const reason = failure?.reason || 'PPP هنوز برقرار نشده است و CHR آدرس IPv4 نگرفته است';
        throw new Error(`SSTP · ${reason} · ${config.endpoint}:${config.port}`);
    }

    async function sstpProbe(session, config, kind, destination, wg, size, ppp, count = '1') {
        const tables = sstpTables(config.id);
        let table;
        let iface;
        if (kind === 'peer' || kind === 'tunnel') {
            iface = config.row.name;
            table = tables.probe;
            ppp ??= await requireSstpIpv4(session, config);
            if (kind === 'peer') destination = ppp?.network;
        } else if (kind === 'wireguard') {
            if (!live.wgCatalog.some(row => row.name === wg && !row.disabled)) throw new Error('اینترفیس WireGuard را انتخاب کنید.');
            iface = wg;
            table = wg;
        } else if (kind === 'endpoint' || kind === 'direct') {
            if (kind === 'endpoint') destination = config.endpoint;
            table = tables.uplink;
            iface = config.uplink;
        } else {
            throw new Error('مسیر پینگ نامعتبر است.');
        }
        if (!isIpv4(destination)) throw new Error('نشانی IPv4 مقصد یا همتای PPP در دسترس نیست.');
        const routes = await sstpList(session, '/ip/route?.proplist=dst-address,gateway,immediate-gw,routing-table,active,disabled,comment');
        const route = routes.find(row => row['routing-table'] === table && row['dst-address'] === '0.0.0.0/0'
            && !isTrue(row.disabled) && isTrue(row.active) && (row.gateway === iface || parseRouteGateway(row)?.iface === iface));
        if (!route) throw new Error('مسیر اختصاصی پینگ روی اینترفیس انتخاب شده فعال نیست: ' + iface);
        let source = ppp;
        if (!source) {
            const addresses = await sstpList(session, '/ip/address?.proplist=address,interface,disabled');
            const locals = addresses.filter(row => row.interface === iface && !isTrue(row.disabled) && isIpv4(ipOnly(row.address)));
            source = kind === 'direct' || kind === 'endpoint'
                ? locals.find(row => sstpPrefix(row.address).contains(config.gateway)) : locals[0];
        }
        if (!source) throw new Error('نشانی مبدأ برای مسیر پینگ در دسترس نیست.');
        const raw = await sstpApi(session, '/ping', 'POST', {
            address: destination, interface: iface, 'src-address': ipOnly(source.address),
            'routing-table': table, count, interval: '250ms',
            ...(size ? { size, 'do-not-fragment': 'yes' } : {})
        }, 14000);
        const stats = sstpPingSummary(raw);
        if (!stats.sent) throw new Error('RouterOS نمونهٔ معتبری برای پینگ برنگرداند.');
        if (kind !== 'wireguard' && kind !== 'direct') {
            if (!live.sstpProbes.has(config.id)) live.sstpProbes.set(config.id, new Map());
            const probes = live.sstpProbes.get(config.id);
            probes.set(kind, { stats, destination, at: Date.now(),
                lastSuccess: stats.received ? Date.now() : probes.get(kind)?.lastSuccess });
        }
        return destination + ' · ' + stats.received + '/' + stats.sent + ' · ' + sstpPingText(stats);
    }

    async function sstpDiagnostics(session, config) {
        const id = config.id;
        const tables = sstpTables(id);
        const [routes, mangles, nats, filters, memberships, rules, ipv6, ppp, logs] = await Promise.all([
            ...[SSTP_ROUTE, SSTP_MANGLE, SSTP_NAT, SSTP_FILTER, SSTP_LIST, SSTP_RULE, SSTP_V6].map(path => sstpList(session, path)),
            sstpApi(session, SSTP_PATH + '/monitor', 'POST', { numbers: assertId(config.row['.id']), once: '' }).catch(() => []),
            sstpList(session, '/log?.proplist=topics,message,time').catch(() => [])
        ]);
        const owned = (rows, key) => rows.find(row => row.comment === SSTP_OWN + id + ' ' + key && !isTrue(row.disabled));
        const active = row => row && isTrue(row.active);
        const yes = value => value ? 'OK' : 'بررسی لازم است';
        const monitor = asList(ppp)[0] || {};
        const failure = recentSstpFailure(logs, config.row.name);
        const error = failure ? failure.reason + ' · ' + (failure.row.time || '') : '—';
        const devices = memberships.filter(row => row.list === id && !isTrue(row.disabled));
        const invalid = devices.filter(row => !sstpMembership(row) || !owned(ipv6, 'ipv6 ' + ipOnly(row.address))
            || memberships.some(other => other !== row && !isTrue(other.disabled) && sameIp(row.address, other.address)
                && (isClientAddressList(other.list) || peerFromGameList(other.list))));
        const fasttrack = filters.findIndex(row => row.chain === 'forward' && row.action === 'fasttrack-connection' && !isTrue(row.disabled));
        const bypass = filters.indexOf(owned(filters, 'fasttrack'));
        const endpointRoute = owned(routes, 'uplink');
        const endpointRule = owned(mangles, 'endpoint');
        const supports = await sstpCapabilities(session, config);
        const last = live.sstpProbes.get(id)?.get('tunnel')?.lastSuccess;
        const connected = isTrue(config.row.running);
        return [
            'RouterOS ' + supports.version + ' · ' + config.endpoint + ':' + config.port,
            'DNS: ' + (config.host ? config.host + ' → ' + config.endpoint + ' (IPv4 ثبت‌شده)' : 'IPv4 ثابت'),
            'PPP / TCP / TLS / Authentication: ' + (connected ? 'متصل' : 'اتصال برقرار نیست؛ گواهی، پورت و رمز را بررسی کنید.'),
            'TLS verification: ' + yes(isTrue(config.row['verify-server-certificate'])
                && isTrue(config.row['verify-server-address-from-certificate'])),
            'CA: ' + (config.ca ? config.ca + ' · ' + yes(supports.cas.some(row => row.name === config.ca)) : 'RouterOS trust store'),
            'PPP local: ' + (monitor['local-address'] || live.sstpLive.get(id)?.local || '—')
                + ' · peer: ' + (monitor['remote-address'] || live.sstpLive.get(id)?.remote || '—'),
            'Uptime: ' + (monitor.uptime || '—') + ' · MTU/MRU: ' + (monitor.mtu || config.row['max-mtu'] || '—')
                + '/' + (monitor.mru || config.row['max-mru'] || '—'),
            'Endpoint route: ' + (config.modem === '' ? 'مودم پیش‌فرض CHR' : yes(active(endpointRoute) && parseRouteGateway(endpointRoute)?.iface === config.uplink
                && endpointRule?.['new-routing-mark'] === tables.uplink
                && String(endpointRule?.['dst-port']) === config.port && sameIp(endpointRule?.['dst-address'], config.endpoint))),
            'Tunnel route: ' + yes(active(owned(routes, 'tunnel')) && owned(routes, 'tunnel')?.gateway === config.row.name),
            'Lookup / no main default: ' + yes(Object.values(tables).every(table =>
                owned(rules, 'lookup ' + table)?.action === 'lookup-only-in-table') && !isTrue(config.row['add-default-route'])),
            'NAT / DNS: ' + yes(owned(nats, 'masquerade tunnel')?.['out-interface'] === config.row.name
                && ['udp', 'tcp'].every(protocol => owned(nats, 'dns ' + protocol)?.['to-addresses'] === config.dns)),
            'FastTrack: ' + yes(bypass !== -1 && (fasttrack < 0 || bypass < fasttrack)),
            'Devices: ' + devices.length + ' · ' + (invalid.length ? 'تخصیص نیازمند بررسی: ' + invalid.length : 'OK'),
            'Last destination check: ' + (last ? new Date(last).toLocaleString('fa-IR') : '—'),
            'Last connection error: ' + error,
            'برای بررسی اینترنت از پینگ مقصد، و برای MTU از اندازهٔ بسته و DF استفاده کنید. UDP به مقصد آزمایشی جداگانه نیاز دارد.'
        ].join('\n');
    }

    async function runSstpTool(session, id, mode, data, progress) {
            const config = (await readSstp(session)).get(id);
            if (!config) throw new Error('اینترفیس پیدا نشد.');
            const probe = kind => sstpProbe(session, config, kind, String(data.get('destination')).trim(),
                String(data.get('wireguard')), String(data.get('size')), undefined, mode === 'benchmark' ? '20' : '1');
            if (mode === 'diagnose') {
                return await sstpDiagnostics(session, config);
            } else if (mode === 'benchmark') {
                const results = [];
                for (const [label, kind] of [['WireGuard', 'wireguard'], ['SSTP', 'tunnel'], ['Direct', 'direct']]) {
                    try { results.push(label + ' · ' + await probe(kind)); }
                    catch (error) { context.showRelayToast?.('آزمایش ' + label + ' انجام نشد', error.message, true); }
                    if (sstpSessionCurrent(session)) progress(results.join('\n'));
                }
                return results.join('\n');
            } else {
                return await probe(String(data.get('path')));
            }
    }

    return { sstpMetric, sstpPingSummary, sstpPingText, requireSstpIpv4, sstpProbe, sstpDiagnostics, runSstpTool };
}
