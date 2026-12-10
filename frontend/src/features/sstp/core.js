import { SSTP_PATH, SSTP_ID, SSTP_OWN, SSTP_PROPS, sstpUplinkTypes } from './constants.js';

export function createSstpCore(context) {
    const { live } = context;
    const getBaseUrl = (...args) => context.getBaseUrl(...args);
    const getAuthHeaders = (...args) => context.getAuthHeaders(...args);
    const interfaceToolConnected = (...args) => context.interfaceToolConnected(...args);
    const apiFetch = (...args) => context.apiFetch(...args);
    const asList = (...args) => context.asList(...args);
    const isInternalId = (...args) => context.isInternalId(...args);
    const assertId = (...args) => context.assertId(...args);
    const isIpv4 = (...args) => context.isIpv4(...args);
    const chrIpNumber = (...args) => context.chrIpNumber(...args);
    const chrFormatIp = (...args) => context.chrFormatIp(...args);
    const isClientRouteTarget = (...args) => context.isClientRouteTarget(...args);
    const isTrue = (...args) => context.isTrue(...args);
    const parseRouteGateway = (...args) => context.parseRouteGateway(...args);
    const ipOnly = (...args) => context.ipOnly(...args);

    function sstpConfig(row) {
        if (!row?.comment?.startsWith(SSTP_OWN)) return null;
        try {
            const config = JSON.parse(row.comment.slice(SSTP_OWN.length));
            if (!SSTP_ID.test(config.id)) return null;
            return { ...config, row };
        } catch { return null; }
    }

    function sstpOwns(id, row) {
        return typeof row.comment === 'string' && row.comment.startsWith(SSTP_OWN + id + ' ');
    }

    function sstpSession(connection = null) {
        if (connection) return connection;
        return { base: getBaseUrl(), headers: getAuthHeaders(false), generation: live.clientConnectionGeneration };
    }

    function sstpSessionCurrent(session) {
        return interfaceToolConnected(session) && session.generation === live.clientConnectionGeneration
            && session.headers.Authorization === getAuthHeaders(false).Authorization;
    }

    async function sstpApi(session, path, method = 'GET', body = null, timeout = 12000) {
        if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرد.');
        try {
            const result = await apiFetch(path, method, body, timeout, session);
            if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرد.');
            return result;
        } catch (error) {
            // RouterOS error bodies can include the submitted field values.
            const status = /^HTTP (\d+)/.exec(error.message)?.[1];
            throw new Error('RouterOS ' + method + ' ' + path.split('?')[0] + (status ? ' (HTTP ' + status + ')' : ' · درخواست ناموفق'));
        }
    }

    async function sstpList(session, path) {
        return asList(await sstpApi(session, path));
    }

    function sstpRowPath(path, row) {
        if (isInternalId(row?.['.id'])) return path + '/' + assertId(row['.id']);
        const name = row?.name;
        if (['/file', '/certificate', '/routing/table'].includes(path)
            && typeof name === 'string' && name.trim() && !['.', '..'].includes(name)
            && ![...name].some(char => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)) {
            try { return path + '/' + encodeURIComponent(name); } catch { /* Invalid Unicode name. */ }
        }
        throw new Error('Invalid RouterOS row selector: ' + path);
    }

    async function readSstp(session) {
        const rows = await sstpList(session, SSTP_PATH + '?.proplist=' + SSTP_PROPS);
        return new Map(rows.map(sstpConfig).filter(Boolean).map(config => [config.id, config]));
    }

    function sstpPrefix(value) {
        const [host, rawPrefix, extra] = String(value).split('/');
        const prefix = Number(rawPrefix);
        if (!isIpv4(host) || !/^\d{1,2}$/.test(rawPrefix) || prefix < 1 || prefix > 32 || extra != null) {
            throw new Error('شبکهٔ IPv4 نامعتبر: ' + value);
        }
        const size = 2 ** (32 - prefix);
        const network = Math.floor(chrIpNumber(host) / size) * size;
        return {
            subnet: chrFormatIp(network) + '/' + prefix,
            contains: ip => Math.floor(chrIpNumber(ip) / size) * size === network
        };
    }

    function sstpPublicIp(ip) {
        if (!isIpv4(ip) || ip.split('.').some(part => String(Number(part)) !== part)) return false;
        const excluded = [...live.GAME_LAN_PREFIXES, '0.0.0.0/8', '127.0.0.0/8', '100.64.0.0/10',
            '169.254.0.0/16', '224.0.0.0/3'];
        return !excluded.some(prefix => sstpPrefix(prefix).contains(ip));
    }

    function sstpHasSni(version, row) {
        const match = /^(\d+)\.(\d+)/.exec(version);
        return Boolean(row && Object.hasOwn(row, 'add-sni')) || Boolean(match
            && (+match[1] > 7 || (+match[1] === 7 && +match[2] >= 15)));
    }

    function verifyPrivateEndpoint(ip) {
        return isIpv4(ip) && ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']
            .some(prefix => sstpPrefix(prefix).contains(ip));
    }

    function parseSstpForm(data, previous, capabilities) {
        const get = name => String(data.get(name) || '').trim();
        const number = (name, min, max) => {
            const value = Number(get(name));
            if (!Number.isInteger(value) || value < min || value > max) throw new Error('مقدار نامعتبر: ' + name);
            return String(value);
        };
        const name = get('name');
        const user = get('user');
        const password = String(data.get('password') || '');
        const host = get('endpoint');
        const endpoint = capabilities.endpoint || host;
        const gateway = get('gateway');
        const uplink = get('uplink');
        const dns = get('dns');
        const auth = get('auth');
        const ca = get('ca');
        const lan = [...new Set(get('lan').split(/[\s,]+/).filter(Boolean).map(value => sstpPrefix(value).subnet))];
        if (!/^[\w.-]{1,30}$/.test(name) || isClientRouteTarget(name) || !user || (!previous && !password)) {
            throw new Error('نام اینترفیس، نام کاربری یا رمز عبور نامعتبر است.');
        }
        const privateEndpoint = capabilities.managedPeer && verifyPrivateEndpoint(endpoint);
        if ((!sstpPublicIp(endpoint) && !privateEndpoint) || !sstpPublicIp(dns) || !isIpv4(gateway)
            || ['0.0.0.0', '255.255.255.255', endpoint].includes(gateway)
            || !capabilities.uplinks.some(row => row.name === uplink) || !/^[^%@,\s]+$/.test(uplink)) {
            throw new Error('IPv4 سرور، DNS یا Gateway و اینترفیس مستقیم را بررسی کنید.');
        }
        if (endpoint === dns || lan.some(prefix => sstpPrefix(prefix).contains(endpoint) || sstpPrefix(prefix).contains(dns))) {
            throw new Error('سرور و DNS باید بیرون از شبکه‌های مدیریتی و متفاوت از هم باشند.');
        }
        if (!['mschap2', 'chap', 'pap', 'mschap1'].includes(auth) || (ca && !capabilities.cas.some(row => row.name === ca))) {
            throw new Error('روش احراز هویت یا CA در دسترس نیست.');
        }
        const verify = data.has('verify');
        if (privateEndpoint && !verify) throw new Error('Endpoint خصوصی SSTP به بررسی گواهی نیاز دارد.');
        if (ca && !verify) throw new Error('انتخاب CA به بررسی گواهی TLS نیاز دارد.');
        if (auth === 'pap' && !verify) throw new Error('PAP به بررسی گواهی TLS نیاز دارد.');
        const sni = data.has('sni');
        if (sni && !capabilities.sni) throw new Error('این نسخه RouterOS از SNI پشتیبانی نمی‌کند.');
        const id = previous?.id || 'ef-sstp-' + Array.from(crypto.getRandomValues(new Uint8Array(6)), n => n.toString(16).padStart(2, '0')).join('');
        const port = number('port', 1, 65535);
        const config = { id, endpoint, host: host === endpoint ? '' : host, port, gateway, uplink, dns, ca, lan,
            alias: get('alias'), notes: get('notes'), fallback: data.has('fallback') };
        if (previous?.serverExit) config.serverExit = previous.serverExit;
        if (previous?.caSha256) config.caSha256 = previous.caSha256;
        const fields = {
            name, user, authentication: auth, 'connect-to': port === '443' || capabilities.port ? endpoint : endpoint + ':' + port,
            'verify-server-certificate': verify ? 'yes' : 'no',
            'verify-server-address-from-certificate': verify ? 'yes' : 'no',
            'max-mtu': number('mtu', 1280, 1500), 'max-mru': number('mru', 1280, 1500),
            'keepalive-timeout': number('keepalive', 5, 3600),
            'add-default-route': 'no', 'dial-on-demand': 'no', 'use-peer-dns': 'no',
            comment: SSTP_OWN + JSON.stringify(config)
        };
        // SSTP does not expose a per-client CA selector. RouterOS uses its TLS trust store.
        if (capabilities.port) fields.port = port;
        if (capabilities.sni) fields['add-sni'] = sni ? 'yes' : 'no';
        // Some RouterOS releases do not expose use-peer-dns on SSTP.
        if (!capabilities.peerDns) delete fields['use-peer-dns'];
        return { config, fields, password };
    }

    async function sstpCapabilities(session, config) {
        const [resource, interfaces, certificates] = await Promise.all([
            sstpApi(session, '/system/resource?.proplist=version'),
            sstpList(session, '/interface?.proplist=name,type,disabled'),
            sstpList(session, '/certificate?.proplist=name,trusted,authority,key-usage,expires-after')
        ]);
        const version = (Array.isArray(resource) ? resource[0] : resource)?.version || '';
        if (!/^\d+\./.test(version) || parseInt(version, 10) < 7) throw new Error('SSTP به RouterOS 7 نیاز دارد.');
        const sample = config?.row || (await sstpList(session, SSTP_PATH + '?.proplist=port,add-sni,use-peer-dns'))[0];
        return { version, sni: sstpHasSni(version, sample), port: Boolean(sample && Object.hasOwn(sample, 'port')),
            peerDns: Boolean(sample && Object.hasOwn(sample, 'use-peer-dns')),
            uplinks: interfaces.filter(row => sstpUplinkTypes.has(row.type) && !isTrue(row.disabled)),
            cas: certificates.filter(row => isTrue(row.trusted) && (isTrue(row.authority)
                || String(row['key-usage'] || '').split(',').some(usage => usage.trim() === 'key-cert-sign'))) };
    }

    function sstpTables(id) {
        return { tunnel: id, uplink: id + '-wan', probe: id + '-probe' };
    }

    function sstpMembership(row) {
        return SSTP_ID.test(row.list) && row.comment === SSTP_OWN + row.list + ' device ' + ipOnly(row.address);
    }

    function sstpPathChoices(routes, addresses, uplinks) {
        const choices = [];
        for (const route of routes) {
            if (route['dst-address'] !== '0.0.0.0/0' || !isTrue(route.active) || isTrue(route.disabled)
                || (route['routing-table'] && route['routing-table'] !== 'main')) continue;
            if (String(route['immediate-gw'] || route.gateway || '').includes(',')) continue;
            const { gateway, iface } = parseRouteGateway(route) || {};
            if (!isIpv4(gateway) || ['0.0.0.0', '255.255.255.255'].includes(gateway)) continue;
            const connected = uplinks.filter(row => (!iface || row.name === iface) && addresses.some(address => {
                if (address.interface !== row.name || isTrue(address.disabled)) return false;
                try { return sstpPrefix(address.address).contains(gateway); } catch { return false; }
            }));
            if (connected.length !== 1) continue;
            const distance = Number(route.distance ?? 1);
            if (!Number.isFinite(distance)) continue;
            choices.push({ uplink: connected[0].name, gateway, distance });
        }
        return choices;
    }

    function sstpPreferredPath(choices, uplink = '') {
        const matching = choices.filter(row => !uplink || row.uplink === uplink);
        const distance = Math.min(...matching.map(row => row.distance));
        const best = matching.filter(row => row.distance === distance);
        const unique = new Map(best.map(row => [row.uplink + '%' + row.gateway, row]));
        return unique.size === 1 ? [...unique.values()][0] : null;
    }

    async function sstpPeerModem(session, mode) {
        if (mode === 'smart') {
            const modem = await context.selectSmartModem(session);
            if (modem) return { gateway: modem.gateway, uplink: modem.iface };
        } else if (mode) {
            const modem = context.parseModemKey(mode);
            if (!modem) throw new Error('مودم خروجی نامعتبر است.');
            return { gateway: modem.gateway, uplink: modem.iface };
        }
        const [routes, addresses, interfaces] = await Promise.all([
            sstpList(session, '/ip/route?.proplist=dst-address,gateway,immediate-gw,routing-table,active,disabled,distance'),
            sstpList(session, '/ip/address?.proplist=address,interface,disabled'),
            sstpList(session, '/interface?.proplist=name,type,disabled')
        ]);
        const choice = sstpPreferredPath(sstpPathChoices(routes, addresses,
            interfaces.filter(row => sstpUplinkTypes.has(row.type) && !isTrue(row.disabled))));
        if (!choice) throw new Error('مسیر فعال مودم پیش‌فرض CHR پیدا نشد.');
        return choice;
    }

    return { sstpConfig, sstpOwns, sstpSession, sstpSessionCurrent, sstpApi, sstpList, sstpRowPath, readSstp, sstpPrefix, sstpPublicIp, sstpHasSni, parseSstpForm, sstpCapabilities, sstpTables, sstpMembership, sstpPathChoices, sstpPreferredPath, sstpPeerModem };
}
