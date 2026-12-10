import { SSTP_PATH, SSTP_ID, SSTP_OWN, SSTP_MANGLE, SSTP_ROUTE, SSTP_RULE, SSTP_NAT, SSTP_LIST, SSTP_FILTER, SSTP_V6, SSTP_TABLE, sstpUplinkTypes } from './constants.js';

export function createSstpPolicy(context) {
    const { live } = context;
    const sstpConfig = (...args) => context.sstpConfig(...args);
    const sstpOwns = (...args) => context.sstpOwns(...args);
    const sstpSession = (...args) => context.sstpSession(...args);
    const sstpApi = (...args) => context.sstpApi(...args);
    const sstpList = (...args) => context.sstpList(...args);
    const sstpRowPath = (...args) => context.sstpRowPath(...args);
    const readSstp = (...args) => context.readSstp(...args);
    const sstpPrefix = (...args) => context.sstpPrefix(...args);
    const parseSstpForm = (...args) => context.parseSstpForm(...args);
    const sstpCapabilities = (...args) => context.sstpCapabilities(...args);
    const sstpTables = (...args) => context.sstpTables(...args);
    const sstpMembership = (...args) => context.sstpMembership(...args);
    const sstpStatus = (...args) => context.sstpStatus(...args);
    const refreshSstp = (...args) => context.refreshSstp(...args);
    const isInternalId = (...args) => context.isInternalId(...args);
    const assertId = (...args) => context.assertId(...args);
    const asId = (...args) => context.asId(...args);
    const isIpv4 = (...args) => context.isIpv4(...args);
    const isTrue = (...args) => context.isTrue(...args);
    const parseRouteGateway = (...args) => context.parseRouteGateway(...args);
    const sameIp = (...args) => context.sameIp(...args);
    const isClientAddressList = (...args) => context.isClientAddressList(...args);
    const peerFromGameList = (...args) => context.peerFromGameList(...args);
    const flushClientConnections = (...args) => context.flushClientConnections(...args);
    const makeLeaseStatic = (...args) => context.makeLeaseStatic(...args);
    const safeComment = (...args) => context.safeComment(...args);
    const localDashboard = (...args) => context.localDashboard(...args);
    const serverExitsForRemoval = (...args) => context.serverExitsForRemoval(...args);
    const removeServerExits = (...args) => context.removeServerExits(...args);

    async function sstpTransaction(action) {
        const undo = [];
        try {
            return await action(undo);
        } catch (error) {
            let failed = false;
            for (const revert of undo.reverse()) {
                try { await revert(); } catch { failed = true; }
            }
            throw new Error(error.message + (failed ? ' · بازگردانی کامل نشد. پیکربندی روتر را بررسی کنید.' : ''));
        }
    }

    async function sstpAddRow(session, path, fields, find, undo) {
        let result;
        try {
            result = await sstpApi(session, path, 'PUT', fields);
        } catch (error) {
            if (undo) {
                const created = (await sstpList(session, path).catch(() => [])).find(find);
                if (created) {
                    const rowPath = sstpRowPath(path, created);
                    undo.push(() => sstpApi(session, rowPath, 'DELETE'));
                }
            }
            throw error;
        }
        const row = isInternalId(asId(result)) ? { '.id': asId(result) }
            : (await sstpList(session, path)).find(find);
        if (!row) throw new Error('ایجاد تنظیمات تأیید نشد: ' + path);
        const rowPath = sstpRowPath(path, row);
        if (undo) undo.push(() => sstpApi(session, rowPath, 'DELETE'));
        return row;
    }

    async function sstpEnsure(session, path, id, key, fields, undo, before, snapshot) {
        const comment = SSTP_OWN + id + ' ' + key;
        const body = { ...fields, comment };
        const matches = row => row.comment === comment;
        const rows = snapshot || await sstpList(session, path);
        const owned = rows.filter(matches);
        if (owned.length > 1) throw new Error('تنظیمات تکراری روی روتر: ' + key);
        let row = owned[0];
        if (!row) {
            row = { ...body, ...await sstpAddRow(session, path, body, matches, undo) };
            rows.push(row);
        }
        else {
            const same = (name, value) => ['yes', 'no'].includes(value) ? isTrue(row[name]) === isTrue(value)
                : ['src-address', 'dst-address', 'address'].includes(name)
                    ? String(row[name]).replace(/\/32$/, '') === String(value).replace(/\/32$/, '')
                    : String(row[name] ?? '') === String(value);
            const patch = Object.fromEntries(Object.entries(fields).filter(([name, value]) => !same(name, value)));
            if (Object.keys(patch).length) {
                const previous = Object.fromEntries(Object.keys(patch).map(name => [name, row[name] ?? '']));
                undo.push(() => sstpApi(session, sstpRowPath(path, row), 'PATCH', previous));
                await sstpApi(session, sstpRowPath(path, row), 'PATCH', patch);
                Object.assign(row, patch);
            }
        }
        if (!before) return;
        const index = rows.findIndex(matches);
        if (index < 0) throw new Error('قانون پیدا نشد: ' + key);
        const anchor = rows.findIndex((item, position) => position !== index && before(item));
        if (anchor < 0 || index < anchor) return;
        const formerNext = rows[index + 1];
        if (owned.length) undo.push(() => sstpApi(session, path + '/move', 'POST', {
            numbers: assertId(row['.id']), ...(formerNext ? { destination: assertId(formerNext['.id']) } : {})
        }));
        await sstpApi(session, path + '/move', 'POST', {
            numbers: assertId(row['.id']), destination: assertId(rows[anchor]['.id'])
        });
        rows.splice(index, 1);
        rows.splice(anchor, 0, row);
    }

    async function sstpEnsurePath(session, config, undo, creating = false, ifaceName = config.row.name) {
        const { id, endpoint, port, gateway, uplink, dns, fallback, lan } = config;
        const tables = sstpTables(id);
        const resources = [SSTP_TABLE, SSTP_ROUTE, SSTP_RULE, SSTP_MANGLE, SSTP_NAT, SSTP_FILTER, SSTP_LIST];
        const [other, ...snapshots] = await Promise.all([readSstp(session),
            ...resources.map(resource => sstpList(session, resource)),
            sstpList(session, '/ip/address?.proplist=address,interface,disabled,dynamic'),
            sstpList(session, '/interface?.proplist=name,type')
        ]);
        const rows = new Map(resources.map((resource, index) => [resource, snapshots[index]]));
        const [addresses, interfaces] = snapshots.slice(resources.length);
        if ([...other.values()].some(item => item.id !== id && item.endpoint === endpoint && item.port === port
            && (item.gateway !== gateway || item.uplink !== uplink))) {
            throw new Error('برای یک سرور و پورت باید از خروجی مستقیم یکسان استفاده شود.');
        }
        const references = [...rows.get(SSTP_ROUTE), ...rows.get(SSTP_RULE), ...rows.get(SSTP_MANGLE)];
        for (const name of Object.values(tables)) {
            const row = rows.get(SSTP_TABLE).find(item => item.name === name);
            if (!row) {
                await sstpAddRow(session, SSTP_TABLE, { name, fib: 'yes' }, item => item.name === name, undo);
                continue;
            }
            if (creating) throw new Error('جدول مسیریابی در تداخل است: ' + name);
            if (isTrue(row.fib)) continue;
            const linked = references.filter(item => ['routing-table', 'routing-mark', 'new-routing-mark', 'table']
                .some(field => item[field] === name));
            if (!other.has(id) || !linked.length || linked.some(item => !sstpOwns(id, item))) {
                throw new Error('مالکیت جدول مسیریابی تأیید نشد: ' + name);
            }
            const path = sstpRowPath(SSTP_TABLE, row);
            undo.push(() => sstpApi(session, path, 'PATCH', { fib: row.fib ?? 'no' }));
            await sstpApi(session, path, 'PATCH', { fib: 'yes' });
        }
        const ensure = (path, key, fields, before) =>
            sstpEnsure(session, path, id, key, { ...fields, disabled: fields.disabled || 'no' }, undo, before, rows.get(path));
        const route = (key, table, next, distance, disabled = 'no') => ensure(SSTP_ROUTE, key, {
            'dst-address': '0.0.0.0/0', gateway: next, 'routing-table': table, distance, disabled
        });
        const physical = gateway + '%' + uplink;
        await route('uplink', tables.uplink, physical, '1');
        const physicalRoute = (await sstpList(session, SSTP_ROUTE + '?.proplist=comment,active,immediate-gw,gateway'))
            .find(row => row.comment === SSTP_OWN + id + ' uplink');
        if (!isTrue(physicalRoute?.active) || parseRouteGateway(physicalRoute)?.iface !== uplink
            || parseRouteGateway(physicalRoute)?.gateway !== gateway) {
            throw new Error('Gateway مستقیم روی اینترفیس انتخاب شده در دسترس نیست.');
        }
        await route('probe', tables.probe, ifaceName, '1');
        await route('tunnel', tables.tunnel, ifaceName, '1');
        await route('fallback', tables.tunnel, physical, '2', fallback ? 'no' : 'yes');
        for (const table of Object.values(tables)) {
            await ensure(SSTP_ROUTE, 'blackhole ' + table, {
                'dst-address': '0.0.0.0/0', 'routing-table': table, blackhole: 'yes', distance: '254'
            });
            await ensure(SSTP_RULE, 'lookup ' + table, {
                'routing-mark': table, action: 'lookup-only-in-table', table
            }, rule => !rule['routing-mark'] || rule['routing-mark'] === table);
        }
        const early = chain => rule => rule.chain === chain && !String(rule.comment || '').startsWith(SSTP_OWN);
        await ensure(SSTP_MANGLE, 'endpoint', {
            chain: 'output', action: 'mark-routing', protocol: 'tcp', 'dst-port': port,
            'dst-address': endpoint + '/32', 'new-routing-mark': tables.uplink, passthrough: 'no',
            disabled: config.modem === '' ? 'yes' : 'no'
        }, early('output'));
        await ensure(SSTP_NAT, 'endpoint nat', {
            chain: 'srcnat', action: 'masquerade', protocol: 'tcp', 'dst-port': port,
            'dst-address': endpoint + '/32', 'out-interface': uplink, disabled: config.modem === '' ? 'yes' : 'no'
        }, early('srcnat'));

        const lanInterfaces = new Set(interfaces.filter(row => sstpUplinkTypes.has(row.type)).map(row => row.name));
        const local = [...new Set([
            ...live.GAME_LAN_PREFIXES, '169.254.0.0/16', '224.0.0.0/4', '100.64.0.0/10',
            endpoint + '/32', ...lan,
            ...addresses.filter(row => !isTrue(row.disabled) && lanInterfaces.has(row.interface)
                && /\/([1-9]|[12][0-9]|3[0-2])$/.test(row.address))
                .map(row => sstpPrefix(row.address).subnet)
        ])];
        if (local.some(prefix => sstpPrefix(prefix).contains(dns))) {
            throw new Error('نشانی DNS نباید در شبکهٔ محلی یا مدیریتی قرار گیرد.');
        }
        const localList = id + '-local';
        for (const prefix of local) {
            await ensure(SSTP_LIST, 'local ' + prefix, { list: localList, address: prefix });
        }
        for (const row of rows.get(SSTP_LIST)) {
            if (row.list !== localList || !sstpOwns(id, row) || local.includes(row.comment.split(' ').at(-1))) continue;
            const fields = { list: row.list, address: row.address, comment: row.comment };
            undo.push(() => sstpAddRow(session, SSTP_LIST, fields, item => item.comment === row.comment));
            await sstpApi(session, sstpRowPath(SSTP_LIST, row), 'DELETE');
        }

        const mark = { chain: 'prerouting', action: 'mark-routing', 'src-address-list': id,
            'new-routing-mark': tables.tunnel, passthrough: 'no' };
        const dnsBefore = rule => early('prerouting')(rule) || rule.comment === SSTP_OWN + id + ' policy';
        for (const protocol of ['udp', 'tcp']) {
            await ensure(SSTP_MANGLE, 'dns mark ' + protocol, { ...mark, protocol, 'dst-port': '53' }, dnsBefore);
            await ensure(SSTP_NAT, 'dns ' + protocol, {
                chain: 'dstnat', action: 'dst-nat', protocol, 'src-address-list': id,
                'dst-port': '53', 'to-addresses': dns, 'to-ports': '53'
            }, early('dstnat'));
        }
        await ensure(SSTP_MANGLE, 'policy', {
            ...mark, 'dst-address-type': '!local', 'dst-address-list': '!' + localList
        }, early('prerouting'));

        for (const [key, output] of [['tunnel', ifaceName], ['fallback', uplink]]) {
            const enabled = key === 'tunnel' || fallback ? 'no' : 'yes';
            await ensure(SSTP_MANGLE, 'connection ' + key, {
                chain: 'forward', action: 'mark-connection', 'connection-state': 'new',
                'src-address-list': id, 'out-interface': output, 'routing-mark': tables.tunnel,
                'new-connection-mark': id, passthrough: 'yes', disabled: enabled
            }, early('forward'));
            await ensure(SSTP_NAT, 'masquerade ' + key, {
                chain: 'srcnat', action: 'masquerade', 'src-address-list': id,
                'connection-mark': id, 'out-interface': output, disabled: enabled
            }, early('srcnat'));
        }
        await ensure(SSTP_FILTER, 'fasttrack', {
            chain: 'forward', action: 'accept', 'connection-state': 'established,related', 'connection-mark': id
        }, rule => rule.chain === 'forward' && rule.action === 'fasttrack-connection');
    }

    async function sstpChangeAssignment(ip, target, host, connection = null) {
        const session = sstpSession(connection);
        const all = await sstpList(session, SSTP_LIST + '?.proplist=.id,list,address,comment,disabled,dynamic');
        const prior = all.filter(row => sameIp(row.address, ip)
            && (isClientAddressList(row.list) || peerFromGameList(row.list)));
        if (prior.some(row => SSTP_ID.test(row.list) && !sstpMembership(row))) {
            throw new Error('عضویت SSTP متعلق به ExitFlow نیست.');
        }
        if (!SSTP_ID.test(target) && !prior.some(sstpMembership)) return false;
        if (prior.some(row => isTrue(row.dynamic))) throw new Error('عضویت دینامیک دستگاه را در RouterOS بررسی کنید.');
        const current = SSTP_ID.test(target) ? (await readSstp(session)).get(target) : null;
        const device = live.latestClientRows.find(row => row.ip === ip);
        if (SSTP_ID.test(target) && (!current || isTrue(current.row.disabled))) {
            throw new Error('اینترفیس SSTP در دسترس نیست یا غیرفعال است.');
        }
        if (current && !/^(?:[\da-f]{2}:){5}[\da-f]{2}$/i.test(device?.mac || '')) {
            throw new Error('برای جلوگیری از نشت IPv6، ابتدا MAC دستگاه باید در DHCP یا ARP دیده شود.');
        }
        if (current && device.dynamic && !device.leaseId) throw new Error('DHCP lease دستگاه پیدا نشد.');
        const ipv6 = await sstpList(session, SSTP_V6);
        if (current && ipv6.some(row => row.action === 'fasttrack-connection' && !isTrue(row.disabled))) {
            throw new Error('برای تخصیص SSTP، IPv6 FastTrack نباید فعال باشد. سیاست IPv6 روتر را بررسی کنید.');
        }
        const guardTag = id => SSTP_OWN + id + ' ipv6 ' + ip;
        const priorGuards = ipv6.filter(row => prior.some(item => sstpMembership(item) && row.comment === guardTag(item.list)));
        return sstpTransaction(async undo => {
            if (current) {
                await sstpEnsure(session, SSTP_V6, target, 'ipv6 ' + ip, {
                    chain: 'forward', action: 'drop', 'src-mac-address': device.mac.toUpperCase(), disabled: 'no'
                }, undo, row => row.chain === 'forward' && row.action !== 'drop');
            }

            // Clear prior FastTrack entries before assigning SSTP.
            const removed = await flushClientConnections(ip, { preserveGateways: true }, session);
            // Add the new membership before removing the old one; fail-closed SSTP
            // rules remain in force for the whole transition.
            const keep = prior.find(row => row.list === target && !isTrue(row.disabled))
                || prior.find(row => row.list === target);
            if (keep && isTrue(keep.disabled)) {
                const path = sstpRowPath(SSTP_LIST, keep);
                undo.push(() => sstpApi(session, path, 'PATCH', { disabled: 'yes' }));
                await sstpApi(session, path, 'PATCH', { disabled: 'no' });
            }
            if (target && !keep) {
                const fields = { list: target, address: ip,
                    comment: current ? SSTP_OWN + target + ' device ' + ip : safeComment(host) };
                await sstpAddRow(session, SSTP_LIST, fields,
                    row => row.list === target && sameIp(row.address, ip) && !isTrue(row.disabled), undo);
            }
            for (const row of prior) {
                if (row === keep) continue;
                const fields = { list: row.list, address: row.address, comment: row.comment || '',
                    disabled: isTrue(row.disabled) ? 'yes' : 'no' };
                await sstpApi(session, sstpRowPath(SSTP_LIST, row), 'DELETE');
                undo.push(() => sstpAddRow(session, SSTP_LIST, fields,
                    item => item.list === row.list && sameIp(item.address, ip)));
            }
            for (const row of priorGuards) {
                if (row.comment === guardTag(target)) continue;
                const fields = { chain: row.chain, action: row.action, comment: row.comment,
                    'src-mac-address': row['src-mac-address'], disabled: isTrue(row.disabled) ? 'yes' : 'no' };
                await sstpApi(session, sstpRowPath(SSTP_V6, row), 'DELETE');
                undo.push(() => sstpAddRow(session, SSTP_V6, fields, item => item.comment === row.comment));
            }
            if (current && device.dynamic) await makeLeaseStatic(device.leaseId, true, session);
            return { removed };
        });
    }

    async function createSstpRouter(session, config, fields, password, undo) {
        const existing = (await readSstp(session)).get(config.id)?.row;
        const row = existing || await sstpAddRow(session, SSTP_PATH, { ...fields, password, disabled: 'yes' },
            item => sstpConfig(item)?.id === config.id, undo);
        const rowPath = sstpRowPath(SSTP_PATH, row);
        await sstpEnsurePath(session, config, undo, !existing, fields.name);
        await sstpApi(session, rowPath, 'PATCH', { disabled: 'no' });
    }

    async function saveSstp(session, id, data) {
        const interfaces = await readSstp(session);
        const previous = interfaces.get(id);
        if (id && !previous) throw new Error('اینترفیس دیگر در روتر وجود ندارد.');
        const capabilities = await sstpCapabilities(session, previous);
        const host = String(data.get('endpoint') || '').trim();
        if (host && !isIpv4(host)) {
            const resolved = await localDashboard('resolve-endpoint', { hostname: host });
            capabilities.endpoint = resolved.address;
        }
        const { config, fields, password } = parseSstpForm(data, previous, capabilities);
        if (previous && fields.name !== previous.row.name) throw new Error('نام اینترفیس را در یک پیکربندی جدید انتخاب کنید.');
        if (fields['verify-server-certificate'] === 'no' && !window.confirm('هویت سرور SSTP بررسی نخواهد شد. ادامه می‌دهید؟')) return false;
        if (config.fallback && !previous?.fallback
            && !window.confirm('با قطع SSTP، ترافیک و DNS دستگاه از اینترنت مستقیم خارج می‌شود. ادامه می‌دهید؟')) return false;
        await sstpTransaction(async undo => {
            if (previous) {
                const path = sstpRowPath(SSTP_PATH, previous.row);
                const disabled = isTrue(previous.row.disabled) ? 'yes' : 'no';
                // Keep the SSTP client down until both endpoint and policy routes are ready.
                undo.push(() => sstpApi(session, path, 'PATCH', { disabled }));
                await sstpApi(session, path, 'PATCH', { disabled: 'yes' });
                await sstpEnsurePath(session, config, undo, false, fields.name);
                await sstpApi(session, path, 'PATCH', { ...fields, disabled, ...(password ? { password } : {}) });
            } else {
                await createSstpRouter(session, config, fields, password, undo);
            }
        });
        await refreshSstp(true);
        sstpStatus('تنظیمات SSTP ذخیره شد.');
        return true;
    }

    async function deleteSstp(session, config) {
        const id = config.id;
        const [memberships, routes] = await Promise.all([
            sstpList(session, SSTP_LIST + '?.proplist=.id,list,address,comment,disabled'),
            sstpList(session, SSTP_ROUTE)
        ]);
        if (memberships.some(row => row.list === id)) {
            throw new Error('ابتدا مسیر همهٔ دستگاه‌های این اینترفیس را در تب کلاینت‌ها تغییر دهید.');
        }
        if (routes.some(row => row.gateway === config.row.name && !isTrue(row.disabled)
            && row['routing-table'] === 'mv2tr')) {
            throw new Error('ابتدا مسیر Mullvad را به اینترفیس دیگری منتقل کنید.');
        }
        if (!await window.exitflowFeedback?.confirm('اینترفیس SSTP، مسیرها و خروجی وابستهٔ آن روی سرور حذف شوند؟', {
            title: 'حذف Peer', acceptLabel: 'حذف', destructive: true,
        })) return;
        const serverExits = await serverExitsForRemoval({ protocol: 'sstp', name: config.row.name,
            serverExit: config.serverExit, endpoint: config.endpoint, port: config.port });
        const path = sstpRowPath(SSTP_PATH, config.row);
        await sstpApi(session, path, 'PATCH', { disabled: 'yes' });
        try {
            await removeServerExits(serverExits);
            const resources = [SSTP_MANGLE, SSTP_NAT, SSTP_FILTER, SSTP_V6, SSTP_LIST, SSTP_RULE, SSTP_ROUTE];
            const snapshots = await Promise.all(resources.map(resource => sstpList(session, resource)));
            for (const [index, resource] of resources.entries()) {
                for (const row of snapshots[index].filter(item => sstpOwns(id, item))) {
                    await sstpApi(session, sstpRowPath(resource, row), 'DELETE');
                }
            }
            // RouterOS routing tables have no comment field. The generated names
            // are reserved at creation and are recorded in the owner interface.
            const tables = Object.values(sstpTables(id));
            const references = (await Promise.all([SSTP_ROUTE, SSTP_RULE, SSTP_MANGLE].map(resource => sstpList(session, resource)))).flat();
            for (const row of await sstpList(session, SSTP_TABLE)) {
                if (!tables.includes(row.name)) continue;
                if (references.some(item => ['routing-table', 'routing-mark', 'new-routing-mark', 'table']
                    .some(key => item[key] === row.name))) continue;
                await sstpApi(session, sstpRowPath(SSTP_TABLE, row), 'DELETE');
            }
            await sstpApi(session, path, 'DELETE');
        } catch (error) {
            throw new Error(error.message + ' · اینترفیس غیرفعال است. حذف را دوباره اجرا کنید یا همگام‌سازی تنظیمات را انجام دهید.');
        }
    }

    async function sstpAction(id, action, session = sstpSession()) {
        const config = (await readSstp(session)).get(id);
        if (!config) throw new Error('اینترفیس SSTP پیدا نشد.');
        const actualEndpoint = String(config.row['connect-to'] || '');
        if (['connect', 'restart', 'repair'].includes(action) && (isTrue(config.row['add-default-route'])
            || ![config.endpoint, config.endpoint + ':' + config.port].includes(actualEndpoint)
            || (config.row.port != null && actualEndpoint === config.endpoint && String(config.row.port) !== config.port))) {
            throw new Error('تنظیمات مقصد یا مسیر پیش‌فرض روی روتر تغییر کرده است. ابتدا اینترفیس را در ExitFlow ذخیره کنید.');
        }
        const path = sstpRowPath(SSTP_PATH, config.row);
        if (action === 'delete') await deleteSstp(session, config);
        if (action === 'repair' || action === 'connect' || action === 'restart') {
            await sstpTransaction(async undo => {
                await sstpEnsurePath(session, config, undo);
                if (action === 'repair') return;
                const disabled = isTrue(config.row.disabled) ? 'yes' : 'no';
                undo.push(() => sstpApi(session, path, 'PATCH', { disabled }));
                if (action === 'restart') await sstpApi(session, path, 'PATCH', { disabled: 'yes' });
                await sstpApi(session, path, 'PATCH', { disabled: 'no', 'add-default-route': 'no', 'dial-on-demand': 'no' });
            });
        }
        if (action === 'disconnect') await sstpApi(session, path, 'PATCH', { disabled: 'yes' });
        await refreshSstp(true);
    }

    return { sstpTransaction, sstpAddRow, sstpEnsure, sstpEnsurePath, sstpChangeAssignment, createSstpRouter, saveSstp, deleteSstp, sstpAction };
}
