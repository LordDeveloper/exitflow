import { isTrue, isIpv4, ipOnly, normPrefix, assertId, asId } from '../../shared/router/utilities.js';
import { isNodeOnlyPeer, isServerNodeInterface } from '../server-agents/routing.js';
import { endpointTag as relayEndpointRouteTag, readExitPolicy } from '../relays/state.js';

export function register(runtime) {
runtime.saveMullvadUpstream = async function saveMullvadUpstream(name, session = runtime.interfaceToolSession(null), modem = null) {
    const { apiFetch, apiList } = runtime.interfaceRequests(session);
    const [[interfaces, routes], peers, nats, mvips] = await Promise.all([
        runtime.readUplinks(session),
        apiList('/interface/wireguard/peers?.proplist=interface,endpoint-address,current-endpoint-address,disabled'),
        apiList('/ip/firewall/nat?.proplist=chain,action,out-interface,disabled,src-address,dst-address,src-address-list,dst-address-list'),
        apiList('/ip/firewall/address-list?list=MVIPs&.proplist=address,disabled')
    ]);
    const gateway = modem ? runtime.modemKey(modem) : name;
    const natInterface = modem?.iface || name;
    const defaultTag = modem ? 'Exitflow mv2tr via modem' : runtime.upstreamRouteTag;
    const knownWireGuard = interfaces.some(iface => iface.name === name);
    const sstpConfigs = runtime.readSstp ? await runtime.readSstp(session).catch(error => {
        if (!modem && !knownWireGuard) throw error;
        runtime.assertInterfaceSession?.(session);
        return new Map();
    }) : new Map();
    const sstpInterfaces = [...sstpConfigs.values()].filter(config => config.serverExit?.parent_id);
    const sstp = sstpInterfaces.find(config => config.row.name === name && !isTrue(config.row.disabled));
    const selected = interfaces.find(iface => iface.name === name);
    if (isNodeOnlyPeer(selected) || isServerNodeInterface(selected)) {
        throw new Error('برای مسیر Mullvad، از Peer با حالت کل اینترنت IPv4 استفاده کنید.');
    }
    if (!modem && (/^mv-wg-/i.test(name) || (!sstp && !interfaces.some(iface => iface.name === name && !isTrue(iface.disabled))))) {
        throw new Error('یک اینترفیس WireGuard یا SSTP فعال انتخاب کنید.');
    }
    const uplinks = new Set(interfaces.filter(iface => !/^mv-wg-/i.test(iface.name)
        && !isNodeOnlyPeer(iface) && !isServerNodeInterface(iface)).map(iface => iface.name));
    for (const config of sstpInterfaces) uplinks.add(config.row.name);
    const selectedPeers = modem ? [] : sstp ? [{ 'endpoint-address': sstp.endpoint }] :
        peers.filter(peer => peer.interface === name && !isTrue(peer.disabled));
    if (!modem && !selectedPeers.length) throw new Error('اینترفیس انتخاب‌شده باید حداقل یک Peer فعال داشته باشد.');
    const endpointsOf = peer => [peer['endpoint-address'], peer['current-endpoint-address']].map(ipOnly).filter(isIpv4);
    const relayOwners = new Map(peers.filter(peer => /^mv-wg-/.test(peer.interface) && !isTrue(peer.disabled))
        .flatMap(peer => endpointsOf(peer).map(ip => [ip + '/32', peer.interface])));
    const relayPrefixes = new Set(relayOwners.keys());
    const enabled = routes.filter(route => !isTrue(route.disabled));
    const defaults = enabled.filter(runtime.isMullvadDefaultRoute);
    const endpointRoutes = enabled.filter(route => !isTrue(route.dynamic)
        && (runtime.isDirectMullvadEndpointRoute(route)
            || (route['routing-table'] === 'main' && relayPrefixes.has(normPrefix(route['dst-address']))
                && route.comment === 'Exitflow endpoint via modem ' + ipOnly(route['dst-address']))
            || (uplinks.has(route.gateway) && normPrefix(route['dst-address']).endsWith('/32')
                && ((route['routing-table'] === 'mv2tr' && (/^MVIP via /i.test(route.comment || '')
                        || relayPrefixes.has(normPrefix(route['dst-address']))))
                    || (route['routing-table'] === 'main' && relayPrefixes.has(normPrefix(route['dst-address'])))))));
    const targetPrefixes = new Set([...relayPrefixes, ...endpointRoutes.map(route => normPrefix(route['dst-address']))]);
    const ownPrefixes = selectedPeers.flatMap(endpointsOf).map(ip => ip + '/32');
    if (ownPrefixes.some(prefix => targetPrefixes.has(prefix)
        || mvips.some(row => !isTrue(row.disabled) && normPrefix(row.address) === prefix)
        || enabled.some(route => route.gateway === name && normPrefix(route['dst-address']) === prefix))) {
        throw new Error('مسیر Endpoint اینترفیس انتخاب‌شده با مسیر مولواد تداخل دارد.');
    }
    const moved = new Set(endpointRoutes);
    const endpointKeys = new Set(endpointRoutes.map(route => route['routing-table'] + ':' + normPrefix(route['dst-address'])));
    for (const prefix of relayPrefixes) endpointKeys.add('main:' + prefix);
    const conflict = enabled.find(route => !moved.has(route) && route.gateway !== gateway
        && endpointKeys.has(route['routing-table'] + ':' + normPrefix(route['dst-address'])));
    if (conflict) throw new Error(`مسیر ${conflict['dst-address']} از ${conflict.gateway} با خروجی انتخاب‌شده تداخل دارد.`);
    if (defaults.some(route => !uplinks.has(route.gateway) && route.comment !== runtime.upstreamRouteTag
        && route.comment !== 'Exitflow mv2tr via modem'
        && !/^(default|Mullvad Route) via (exit|totr)$/i.test(route.comment || ''))) {
        throw new Error('جدول mv2tr مسیر پیش‌فرض دیگری دارد. تداخل مسیر را روی روتر بررسی کنید.');
    }

    const updated = [];
    const createdPaths = [];
    try {
        if (!nats.some(row => row.chain === 'srcnat' && row.action === 'masquerade'
            && row['out-interface'] === natInterface && !isTrue(row.disabled)
            && !['src-address', 'dst-address', 'src-address-list', 'dst-address-list'].some(key => row[key]))) {
            const created = await apiFetch('/ip/firewall/nat', 'PUT', {
                chain: 'srcnat', action: 'masquerade', 'out-interface': natInterface, comment: 'Exitflow Mullvad uplink'
            });
            const id = asId(created);
            if (id) createdPaths.push('/ip/firewall/nat/' + assertId(id));
        }
        await runtime.ensureFibTable('mv2tr', session);
        const primary = defaults.find(route => route.comment === runtime.upstreamRouteTag)
            || defaults.find(route => route.gateway === gateway) || defaults[0];
        async function changeRoute(route, patch) {
            const path = runtime.uplinkRoutePath + '/' + assertId(route['.id']);
            const original = { gateway: route.gateway, comment: route.comment || '', disabled: isTrue(route.disabled) ? 'yes' : 'no', 'pref-src': route['pref-src'] || '' };
            updated.push({ path, ...Object.fromEntries(Object.keys(patch).map(key => [key, original[key]])) });
            await apiFetch(path, 'PATCH', patch);
        }
        for (const route of endpointRoutes) {
            const patch = { gateway };
            const prefix = normPrefix(route['dst-address']);
            if (modem && route['routing-table'] === 'main' && relayPrefixes.has(prefix)) {
                patch.comment = 'Exitflow endpoint via modem ' + ipOnly(prefix);
            } else if (!modem && String(route.comment || '').startsWith('Exitflow endpoint via modem ')) {
                patch.comment = relayEndpointRouteTag + relayOwners.get(normPrefix(route['dst-address']));
            }
            if (route.gateway !== gateway && route['pref-src']) patch['pref-src'] = '';
            if (route.gateway !== gateway || (patch.comment && route.comment !== patch.comment)) await changeRoute(route, patch);
        }
        for (const [prefix, owner] of relayOwners) {
            if (enabled.some(row => row['routing-table'] === 'main' && normPrefix(row['dst-address']) === prefix)) continue;
            const created = await apiFetch(runtime.uplinkRoutePath, 'PUT', {
                'dst-address': prefix, 'routing-table': 'main', gateway,
                comment: modem ? 'Exitflow endpoint via modem ' + ipOnly(prefix) : relayEndpointRouteTag + owner
            });
            const id = asId(created);
            if (id) createdPaths.push(runtime.uplinkRoutePath + '/' + assertId(id));
        }
        if (primary) {
            if (primary.gateway !== gateway || primary.comment !== defaultTag) {
                const patch = { gateway, comment: defaultTag };
                if (primary['pref-src'] && (modem || primary.comment === 'Exitflow mv2tr via modem')) patch['pref-src'] = '';
                await changeRoute(primary, patch);
            }
            for (const route of defaults.filter(route => route !== primary)) {
                await changeRoute(route, { disabled: 'yes' });
            }
        } else {
            const created = await apiFetch(runtime.uplinkRoutePath, 'PUT', {
                'dst-address': '0.0.0.0/0', 'routing-table': 'mv2tr', gateway, comment: defaultTag
            });
            const id = asId(created);
            if (id) createdPaths.push(runtime.uplinkRoutePath + '/' + assertId(id));
        }
        await runtime.disableLegacyRelayFailover(session);
        if (runtime.relayServices) {
            const relays = runtime.relayServices;
            relays.state.policy = readExitPolicy(await apiList('/ip/firewall/address-list?list=ef-mv-exits'));
            relays.state.uplinks = [...uplinks];
            await relays.reconcile(interfaces, { upstream: modem ? '' : name }, session);
        }
    } catch (error) {
        let restoreFailed = false;
        for (const path of createdPaths.reverse()) {
            try { await apiFetch(path, 'DELETE'); } catch { restoreFailed = true; }
        }
        for (const { path, ...patch } of updated.reverse()) {
            try {
                await apiFetch(path, 'PATCH', patch);
            } catch {
                restoreFailed = true;
            }
        }
        if (restoreFailed) throw new Error('تغییر مسیر کامل نشد و بازگردانی بعضی مسیرها ناموفق بود. مسیرها را روی روتر بررسی کنید.');
        throw error;
    }
};
}
