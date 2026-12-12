export function createSstpRuntime(context) {
    const { live } = context;
    const sstpSession = (...args) => context.sstpSession(...args);
    const sstpSessionCurrent = (...args) => context.sstpSessionCurrent(...args);
    const sstpList = (...args) => context.sstpList(...args);
    const readSstp = (...args) => context.readSstp(...args);
    const sstpCapabilities = (...args) => context.sstpCapabilities(...args);
    const sstpPathChoices = (...args) => context.sstpPathChoices(...args);
    const sstpPreferredPath = (...args) => context.sstpPreferredPath(...args);
    const saveSstp = (...args) => context.saveSstp(...args);
    const sstpAction = (...args) => context.sstpAction(...args);
    const sstpPingText = (...args) => context.sstpPingText(...args);
    const runSstpTool = (...args) => context.runSstpTool(...args);
    const openTunnelCreate = (...args) => context.openTunnelCreate(...args);
    const isTrue = (...args) => context.isTrue(...args);
    const clientsForPeer = (...args) => context.clientsForPeer(...args);
    const formatBytes = (...args) => context.formatBytes(...args);
    const formatAge = (...args) => context.formatAge(...args);
    const showTab = (...args) => context.showTab(...args);
    const openAddClientModal = (...args) => context.openAddClientModal(...args);
    const setBusy = (...args) => context.setBusy(...args);

    function sstpStatus(message, editor = false) {
        window.dispatchEvent(new CustomEvent('exitflow:sstp-status', { detail: { message, editor } }));
    }

    async function refreshSstp(force = false) {
        if (!live.monitoring) return false;
        if (live.sstpReading) return live.sstpReading;
        const now = Date.now();
        if (!force && now - live.sstpLastRead < (live.navigationSnapshot.tab === 'nodes' ? 6000 : 30000)) {
            return true;
        }
        const session = sstpSession();
        live.sstpLastRead = now;
        const pending = (async () => {
            try {
                const interfaces = await readSstp(session);
                const visible = live.navigationSnapshot.tab === 'nodes';
                const [counters, addresses] = visible && interfaces.size ? await Promise.all([
                    sstpList(session, '/interface?.proplist=name,rx-byte,tx-byte,running'),
                    sstpList(session, '/ip/address?.proplist=address,network,interface,dynamic,disabled')
                ]) : [[], []];
                if (!sstpSessionCurrent(session) || live.sstpReading !== pending) return false;
                for (const [id, config] of interfaces) {
                    const counter = counters.find(row => row.name === config.row.name);
                    const address = addresses.find(row => row.interface === config.row.name
                        && isTrue(row.dynamic) && !isTrue(row.disabled));
                    const running = !isTrue(config.row.disabled)
                        && (isTrue(config.row.running) || isTrue(counter?.running) || Boolean(address));
                    const previous = live.sstpLive.get(id);
                    const elapsed = (now - (previous?.sampled || 0)) / 1000;
                    const count = key => counter?.[key] != null && Number.isFinite(Number(counter[key])) ? Number(counter[key]) : null;
                    const rx = count('rx-byte'), tx = count('tx-byte');
                    const rate = (total, old) => total == null || old == null || elapsed <= 0 || elapsed > 25
                        || total < old ? null : (total - old) / elapsed;
                    live.sstpLive.set(id, {
                        running, sampled: now, rx, tx, rxSpeed: rate(rx, previous?.rx), txSpeed: rate(tx, previous?.tx),
                        local: address?.address, remote: address?.network,
                        since: running ? (previous?.since || now) : null,
                        reconnected: (previous?.reconnected || 0) + (running && previous?.seenUp && !previous.running ? 1 : 0),
                        seenUp: running || previous?.seenUp
                    });
                }
                for (const id of live.sstpLive.keys()) {
                    if (!interfaces.has(id)) { live.sstpLive.delete(id); live.sstpProbes.delete(id); }
                }
                live.sstpReadError = '';
                live.sstpInterfaces = interfaces;
                paintSstp();
                return true;
            } catch (error) {
                if (sstpSessionCurrent(session) && live.sstpReading === pending
                    && (force || live.sstpReadError !== error.message)) {
                    context.showRelayToast?.('دریافت وضعیت SSTP', error.message, true);
                }
                if (sstpSessionCurrent(session)) live.sstpReadError = error.message;
                return false;
            }
        })();
        live.sstpReading = pending;
        try { return await pending; }
        finally { if (live.sstpReading === pending) live.sstpReading = null; }
    }

    async function readSstpEditor(session, id = '') {
        const config = live.sstpInterfaces.get(id);
        const [capabilities, interfaces, network] = await Promise.all([
            sstpCapabilities(session, config),
            sstpList(session, '/interface?.proplist=name'),
            Promise.all([
                sstpList(session, '/ip/route?.proplist=dst-address,gateway,immediate-gw,routing-table,active,disabled,distance'),
                sstpList(session, '/ip/address?.proplist=address,interface,disabled')
            ]).catch(() => null)
        ]);
        if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرد.');
        const choices = network ? sstpPathChoices(network[0], network[1], capabilities.uplinks) : [];
        let values;
        if (config) {
            const row = config.row;
            values = {
                name: row.name, alias: config.alias, endpoint: config.host || config.endpoint, port: config.port, user: row.user,
                auth: row.authentication, ca: config.ca, mtu: row['max-mtu'], mru: row['max-mru'],
                keepalive: row['keepalive-timeout'], gateway: config.gateway, uplink: config.uplink,
                dns: config.dns, lan: config.lan.join(', '), notes: config.notes,
                verify: isTrue(row['verify-server-certificate']) && isTrue(row['verify-server-address-from-certificate']),
                sni: isTrue(row['add-sni']), fallback: Boolean(config.fallback)
            };
        } else {
            const names = new Set(interfaces.map(row => row.name));
            let suffix = 1;
            while (names.has('sstp-' + suffix)) suffix++;
            const path = sstpPreferredPath(choices);
            values = { name: 'sstp-' + suffix, uplink: path?.uplink || '', gateway: path?.gateway || '',
                port: '443', auth: 'mschap2', mtu: '1460', mru: '1460', keepalive: '60', dns: '1.1.1.1', verify: true };
        }
        return { id, values, choices, version: capabilities.version, sni: capabilities.sni,
            uplinks: capabilities.uplinks.map(row => row.name), cas: capabilities.cas.map(row => row.name) };
    }

    function paintSstp() {
        window.dispatchEvent(new Event('exitflow:sstp-update'));
    }

    function sstpSnapshot() {
        return { monitoring: live.monitoring, busy: live.busy, cards: [...live.sstpInterfaces].map(([id, config]) => {
            const stats = live.sstpLive.get(id) || {};
            const disabled = isTrue(config.row.disabled);
            const probe = live.sstpProbes.get(id)?.get('tunnel');
            const metric = (key, rate) => stats[key] == null ? '—' : formatBytes(stats[key]) + (rate ? '/s' : '');
            const assigned = clientsForPeer(id).length;
            return {
                id, disabled, local: stats.local, modem: config.modem ?? (config.gateway + '%' + config.uplink),
                publicIp: context.publicIp?.(config.row.name), serverExit: config.serverExit, name: config.alias ? config.alias + ' · ' + config.row.name : config.row.name,
                state: disabled ? 'غیرفعال' : stats.running ? 'متصل' : 'در انتظار اتصال',
                connection: (config.host ? config.host + ' · ' : '') + config.endpoint + ':' + config.port
                    + ' · Local ' + (stats.local || '—') + ' · Peer ' + (stats.remote || '—'),
                traffic: 'RX ' + metric('rxSpeed', true) + ' / ' + metric('rx') + ' · TX ' + metric('txSpeed', true) + ' / ' + metric('tx'),
                probe: probe ? probe.destination + ' · ' + sstpPingText(probe.stats) : 'RTT —',
                detail: assigned + ' دستگاه · ' + (stats.since ? 'اتصال مشاهده‌شده: ' + formatAge((Date.now() - stats.since) / 1000) : 'مدت اتصال: —')
                    + ' · اتصال مجدد: ' + (stats.reconnected ?? '—') + (config.notes ? ' · ' + config.notes : '')
            };
        }) };
    }

    const bridge = {
        getSnapshot: sstpSnapshot,
        refresh: () => refreshSstp(true),
        create: () => openTunnelCreate('sstp'),
        async managePeer(...args) {
            if (!live.monitoring || live.busy) throw new Error('ابتدا به CHR وصل شوید یا منتظر پایان عملیات جاری بمانید.');
            const session = sstpSession();
            setBusy(true);
            try { return await context.manageSstpPeer(...args); }
            finally {
                if (sstpSessionCurrent(session)) {
                    await refreshSstp(true);
                    if (sstpSessionCurrent(session)) setBusy(false);
                }
                paintSstp();
            }
        },
        async testPeer(id, action) {
            if (!live.monitoring || live.busy) throw new Error('ابتدا به CHR وصل شوید یا منتظر پایان عملیات جاری بمانید.');
            const session = sstpSession();
            setBusy(true);
            try {
                const config = (await readSstp(session)).get(id);
                if (!config) throw new Error('Peer نود SSTP پیدا نشد.');
                const ppp = await context.requireSstpIpv4(session, config);
                if (action === 'publicIp') {
                    const measured = await context.testPublicIp(config.row.name);
                    const address = measured && context.publicIp(config.row.name);
                    if (!address) throw new Error('IP خروجی قابل دریافت نبود.');
                    return address;
                }
                if (action === 'traffic') {
                    const before = await context.readTraffic(config.row.name);
                    const result = await context.sstpProbe(session, config, 'tunnel', '1.1.1.1', '', '1200', ppp, '20');
                    const after = await context.readTraffic(config.row.name);
                    return result + ' · RX ' + formatBytes(Math.max(0, after.rx - before.rx))
                        + ' · TX ' + formatBytes(Math.max(0, after.tx - before.tx));
                }
                return await context.sstpProbe(session, config, 'tunnel', '1.1.1.1', '', undefined, ppp);
            } finally { if (sstpSessionCurrent(session)) setBusy(false); paintSstp(); }
        },
        async mullvad(id) {
            if (!live.monitoring || live.busy) throw new Error('ابتدا به CHR وصل شوید یا منتظر پایان عملیات جاری بمانید.');
            const session = sstpSession();
            setBusy(true);
            try {
                const config = (await readSstp(session)).get(id);
                if (!config?.serverExit?.parent_id) throw new Error('Peer نود SSTP پیدا نشد.');
                await context.saveMullvadUpstream(config.row.name, session);
                await context.loadInterfacePanel({}, session);
            } finally { if (sstpSessionCurrent(session)) setBusy(false); paintSstp(); }
        },
        clients: () => showTab('clients'),
        addClient: id => openAddClientModal(id),
        wireguards: () => live.wgCatalog.filter(row => !row.disabled).map(row => row.name),
        startSession() {
            if (!live.monitoring) throw new Error('ابتدا به روتر متصل شوید.');
            const session = sstpSession();
            return {
                isCurrent: () => sstpSessionCurrent(session),
                async acquire() {
                    if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرد.');
                    if (live.busy) return false;
                    setBusy(true);
                    if (live.sstpReading) await live.sstpReading;
                    if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرد.');
                    return true;
                },
                release() { if (sstpSessionCurrent(session)) setBusy(false); paintSstp(); },
                editor: id => readSstpEditor(session, id),
                save: (id, data) => saveSstp(session, id, data),
                action: (id, action) => sstpAction(id, action, session),
                tool: (id, mode, data, progress) => runSstpTool(session, id, mode, data, progress)
            };
        }
    };

    return { sstpStatus, refreshSstp, readSstpEditor, paintSstp, sstpSnapshot, bridge };
}
