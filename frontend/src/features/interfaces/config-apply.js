import { isTrue, isIpv4, assertId, asId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.applyExitConfig = async function applyExitConfig(config, name, target = null, importOnly = false, interfaceTag = runtime.upstreamInterfaceTag, session = runtime.interfaceToolSession(null), knownInterfaces = null) {
    const { apiFetch, apiList, deleteById } = runtime.interfaceRequests(session);
    const checkPrivateKey = config.settings['private-key'];
    const interfaces = knownInterfaces ?? await apiList(runtime.wireguardPath + '?.proplist=.id,name,comment,listen-port,disabled' + (checkPrivateKey ? ',private-key' : ''));
    if (checkPrivateKey) {
        if (interfaces.some(row => !/^[A-Za-z0-9+/]{43}=$/.test(row['private-key'] || ''))) {
            throw new Error('CHR اجازهٔ خواندن PrivateKey اینترفیس‌های موجود را نداد. برای بررسی تکراری بودن، مجوز sensitive لازم است.');
        }
        if (interfaces.some(row => row['.id'] !== target?.['.id'] && btoa(atob(row['private-key'])) === btoa(atob(config.settings['private-key'])))) {
            throw new Error('PrivateKey تکراری است.');
        }
    }
    const iface = target ? interfaces.find(row => row['.id'] === target['.id'])
        : interfaces.find(row => row.name === name);
    if (target && (!iface || iface.name !== target.name)) throw new Error('اینترفیس تغییر کرده است. دوباره آن را برای ویرایش باز کنید.');
    if (iface && importOnly) throw new Error('اینترفیس با همین نام وجود دارد.');
    if (iface && !target && !await runtime.confirmPanel('کانفیگ اینترفیس ' + name + ' جایگزین شود؟')) return false;
    const ifaceName = iface?.name || name;
    if (interfaces.some(row => row['.id'] !== iface?.['.id'] && row.name.toLowerCase() === name.toLowerCase())) {
        throw new Error('این نام روی روتر وجود دارد. برای تغییر کانفیگ از ویرایش کارت استفاده کنید.');
    }
    const [peers, routes, currentAddresses] = await Promise.all([
        apiList(runtime.wireguardPeersPath + '?.proplist=.id,interface,comment,public-key,endpoint-address,disabled'),
        apiList(runtime.uplinkRoutePath + runtime.uplinkRoutesQuery),
        iface ? runtime.readInterfaceAddresses(ifaceName, config.addresses.some(row => row.path === '/ipv6/address'), session) : []
    ]);
    const currentPeers = peers.filter(row => row.interface === ifaceName);
    const managed = currentPeers.some(peer => String(peer.comment || '').startsWith('ExitFlow peer '))
        || /"serverExit"\s*:/.test(iface?.comment || '');
    if (iface && managed && checkPrivateKey && checkPrivateKey !== iface['private-key']) {
        throw new Error('Private key این اینترفیس مدیریت‌شده را نمی‌توان تغییر داد.');
    }
    if (ifaceName !== name) await runtime.ensureUplinkNameIsUnusedByClients(ifaceName, session);
    const newPort = config.settings['listen-port'];
    if (newPort && interfaces.some(row => row['.id'] !== iface?.['.id'] && Number(row['listen-port']) === Number(newPort))) {
        throw new Error('این پورت WireGuard روی اینترفیس دیگری استفاده می‌شود.');
    }
    const currentUplink = runtime.getMullvadUpstream(interfaces, routes);
    const editingDefault = iface && currentUplink === ifaceName;
    const updates = config.peers ?? [{ fields: config.peer, id: currentPeers[0]?.['.id'] }];
    if (!config.peers && currentPeers.length > 1) throw new Error('اینترفیس چند Peer دارد. برای ویرایش جداگانه از حالت دستی استفاده کنید.');
    if (iface && config.peers && (updates.length !== currentPeers.length
        || updates.some(update => !currentPeers.some(peer => peer['.id'] === update.id)))) {
        throw new Error('فهرست Peerها تغییر کرده است. دوباره فرم ویرایش را باز کنید.');
    }
    if (editingDefault && (isTrue(config.settings.disabled) || (updates.length && updates.every(update => isTrue(update.fields.disabled))))
        && routes.some(route => route.gateway === ifaceName && (runtime.isMullvadDefaultRoute(route) || runtime.isDirectMullvadEndpointRoute(route)))) {
        throw new Error('ابتدا مسیر پیش‌فرض مولواد را به اینترفیس دیگری منتقل کنید.');
    }
    for (const { fields, id } of updates) {
        const current = currentPeers.find(peer => peer['.id'] === id);
        if (current && String(current.comment || '').startsWith('ExitFlow peer ')
            && fields['public-key'] !== current['public-key']) {
            throw new Error('Public key این peer مدیریت‌شده را نمی‌توان تغییر داد؛ آن را حذف و دوباره بسازید.');
        }
        let endpointIp = fields['endpoint-address'];
        const oldEndpoint = currentPeers.find(peer => peer['.id'] === id)?.['endpoint-address'];
        if (!endpointIp || (config.peers && endpointIp === oldEndpoint)) continue;
        if (!isIpv4(endpointIp) && !endpointIp.includes(':')) {
            const resolved = await runtime.resolveExitEndpoint(endpointIp, session);
            endpointIp = resolved.address;
            if (resolved.useIp) fields['endpoint-address'] = endpointIp;
        }
        if (routes.some(route => route['dst-address'] === endpointIp + '/32'
            && route.gateway === ifaceName && !isTrue(route.disabled))) {
            throw new Error('IP خود Endpoint از مسیر تونل خروجی روت شده و باعث حلقه می‌شود.');
        }
    }

    let comment = config.interfaceComment || iface?.comment || interfaceTag;
    if (config.dns?.length) {
        const tag = comment.startsWith(runtime.newWireguardInterfaceTag) ? runtime.newWireguardInterfaceTag
            : comment.startsWith(runtime.upstreamInterfaceTag) ? runtime.upstreamInterfaceTag : interfaceTag;
        let metadata = {};
        try { metadata = JSON.parse(comment.slice(tag.length + 1)); } catch { /* Preserve plain legacy tags. */ }
        comment = tag + ' ' + JSON.stringify({ ...metadata, dns: config.dns });
    }
    let stage = 'ساخت اینترفیس خروجی';
    let id = iface?.['.id'];
    try {
        if (!iface) {
            id = asId(await apiFetch(runtime.wireguardPath, 'PUT', {
                'listen-port': config.settings['listen-port'] ?? runtime.availableWireGuardPort(interfaces),
                ...config.settings, name: ifaceName, comment
            }));
        }
        stage = 'آدرس‌های تونل';
        for (const row of config.addresses) {
            const current = currentAddresses.find(item => item.address === row.address);
            if (!current) {
                const fields = { address: row.address, interface: ifaceName };
                if (row.path === '/ipv6/address') fields.advertise = 'no';
                await apiFetch(row.path, 'PUT', fields);
            }
            else if (!config.peers && isTrue(current.disabled)) {
                await apiFetch(row.path + '/' + assertId(current['.id']), 'PATCH', { disabled: 'no' });
            }
        }
        if (iface) {
            stage = 'تنظیمات اینترفیس';
            await apiFetch(runtime.wireguardPath + '/' + assertId(iface['.id']), 'PATCH', { ...config.settings,
                ...(comment !== iface.comment ? { comment } : {}) });
        }
        stage = 'تنظیمات Peer';
        for (const { id, fields } of updates) {
            if (id) await apiFetch(runtime.wireguardPeersPath + '/' + assertId(id), 'PATCH', fields);
            else await apiFetch(runtime.wireguardPeersPath, 'PUT', { ...fields, interface: ifaceName });
        }
        stage = 'حذف آدرس‌های قبلی';
        for (const row of currentAddresses) {
            if (!config.addresses.some(item => item.address === row.address)) await deleteById(row.path, row['.id']);
        }
        if (ifaceName !== name) {
            stage = 'تغییر نام اینترفیس';
            await apiFetch(runtime.wireguardPath + '/' + assertId(iface['.id']), 'PATCH', { name });
            stage = 'انتقال DNS کنسول';
            await runtime.retargetConsoleDns(ifaceName, name, session);
            stage = 'انتقال مودم اینترفیس';
            const policy = await runtime.readIfaceModemPolicy(session);
            const modem = policy.byIface.get(ifaceName);
            if (modem) {
                await runtime.writeIfaceModemEntry('iface', name, modem, session);
                await runtime.writeIfaceModemEntry('iface', ifaceName, '', session);
            }
        }
        return id;
    } catch {
        throw new Error('اعمال کانفیگ در مرحلهٔ «' + stage + '» متوقف شد. ممکن است مراحل قبلی اعمال شده باشند.');
    }
};
}
