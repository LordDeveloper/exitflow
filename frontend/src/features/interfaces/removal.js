import { wireguardMssComments } from '../devices/peerPath.js';
import { syncEndpointRoutes } from './endpoint-routes.js';
import { isTrue, isIpv4, ipOnly, normPrefix } from '../../shared/router/utilities.js';
import { isNodeOnlyPeer, isServerNodeInterface } from '../server-agents/routing.js';

export function register(runtime) {
runtime.confirmPanel = function confirmPanel(message, options = {}) {
    return window.exitflowFeedback?.confirm(message, options) || Promise.resolve(false);
};

runtime.finishNodePeerRemoval = session => syncEndpointRoutes(runtime, session, [], null, true);
runtime.removeUplink = async function removeUplink(target, session = runtime.interfaceToolSession(target), { confirm = true, refresh = true, serverRemoved = false, deferEndpointSync = false } = {}) {
    const { apiList, deleteById } = runtime.interfaceRequests(session);
    const assignmentsPath = '/ip/firewall/address-list';
    const readAssignments = () => apiList(assignmentsPath + '?.proplist=.id,list,address,disabled');
    const [[interfaces, routes], peers, addresses, nats, assignments] = await Promise.all([
        runtime.readUplinks(session),
        apiList(runtime.wireguardPeersPath + '?.proplist=.id,interface,comment,endpoint-address,endpoint-port,disabled'),
        runtime.readInterfaceAddresses(target.name, false, session),
        apiList('/ip/firewall/nat?.proplist=.id,out-interface,comment'),
        readAssignments()
    ]);
    const iface = interfaces.find(row => row['.id'] === target['.id'] && row.name === target.name);
    if (!iface) throw new Error('اینترفیس تغییر کرده است. فهرست را دوباره باز کنید.');
    const routesViaTarget = rows => rows.filter(route => !isTrue(route.dynamic) && route.gateway === iface.name);
    const needsHandoff = rows => routesViaTarget(rows).some(route => !isTrue(route.disabled)
        && (runtime.isMullvadDefaultRoute(route) || runtime.isDirectMullvadEndpointRoute(route)));
    const dependentRoutes = routesViaTarget(routes);
    const targetAssignments = rows => rows.filter(row => row.list === iface.name);
    const attached = targetAssignments(assignments);
    const affected = attached.filter(row => !isTrue(row.disabled));
    const routeDetails = dependentRoutes.slice(0, 8).map(route => route['dst-address'] + ' · ' + route['routing-table']);
    if (dependentRoutes.length > routeDetails.length) routeDetails.push('…');
    const message = 'اینترفیس ' + iface.name + ' و خروجی‌های وابستهٔ آن روی سرور حذف شوند؟'
        + (affected.length ? ' با تأیید شما، کلاینت‌های متصل به این اینترفیس ابتدا به اینترنت عادی منتقل می‌شوند.' : '');
    if (confirm && !await runtime.confirmPanel(message, {
        title: 'حذف اینترفیس', acceptLabel: 'حذف اینترفیس', destructive: true,
        items: routeDetails, detailLabel: 'مسیرهای وابسته پس از بررسی منتقل یا حذف می‌شوند.'
    })) return false;
    runtime.assertInterfaceSession(session);
    if (!runtime.monitoring) return false;

    if (runtime.busy) throw new Error('پس از پایان تغییر مسیر کلاینت‌ها، دوباره تلاش کنید.');
    runtime.setBusy(true);
    try {
        let serverExit = null;
        if (runtime.isNewWireguardInterface(iface) && iface.comment !== runtime.newWireguardInterfaceTag) {
            try { serverExit = JSON.parse(iface.comment.slice(runtime.newWireguardInterfaceTag.length + 1)).serverExit || null; }
            catch { throw new Error('اطلاعات سرور اینترفیس نامعتبر است؛ اینترفیس حفظ شد.'); }
        }
        const ownedPeers = peers.filter(row => row.interface === iface.name
            && (runtime.isNewWireguardInterface(iface) || String(row.comment || '').startsWith('ExitFlow peer ')));
        const serverExits = serverRemoved ? [] : await runtime.serverExitsForRemoval({
            protocol: 'wireguard', name: iface.name, serverExit, peers: ownedPeers
        });
        const current = await readAssignments();
        const signature = rows => rows.map(row => JSON.stringify([row['.id'], row.address, isTrue(row.disabled)])).sort().join('|');
        if (signature(targetAssignments(current)) !== signature(attached)) {
            throw new Error('تخصیص کلاینت‌ها تغییر کرده است. برای بررسی و تأیید دوباره روی حذف بزنید.');
        }
        const [liveInterfaces, liveRoutes] = await runtime.readUplinks(session);
        if (!liveInterfaces.some(row => row['.id'] === iface['.id'] && row.name === iface.name)) {
            throw new Error('اینترفیس تغییر کرده است. فهرست را دوباره باز کنید.');
        }
        let remainingRoutes = liveRoutes;
        if (needsHandoff(liveRoutes)) {
            const candidates = liveInterfaces.filter(row => row.name !== iface.name
                && !/^mv-wg-/i.test(row.name) && !isTrue(row.disabled) && !isNodeOnlyPeer(row)
                && !isServerNodeInterface(row) && peers.some(peer => peer.interface === row.name && !isTrue(peer.disabled)));
            const currentUpstream = runtime.getMullvadUpstream(liveInterfaces, liveRoutes);
            const alternative = candidates.find(row => row.name === currentUpstream) || candidates[0];
            if (alternative) {
                await runtime.saveMullvadUpstream(alternative.name, session);
            } else {
                const [modems, policy, mainRoutes, ports] = await Promise.all([
                    runtime.readIfaceModems(session),
                    runtime.readIfaceModemPolicy(session),
                    apiList('/ip/route?.proplist=dst-address,routing-table,gateway,immediate-gw,active,disabled,distance'),
                    apiList('/interface?.proplist=name,type,disabled,running')
                ]);
                const activeDefault = mainRoutes.filter(route => (route['routing-table'] || 'main') === 'main'
                    && normPrefix(route['dst-address']) === '0.0.0.0/0' && isTrue(route.active) && !isTrue(route.disabled))
                    .sort((a, b) => Number(a.distance || 1) - Number(b.distance || 1))
                    .map(runtime.parseRouteGateway).find(route => route?.iface && ports.some(port =>
                        port.name === route.iface && ['ether', 'bridge', 'vlan'].includes(port.type)
                        && !isTrue(port.disabled) && isTrue(port.running)));
                const modem = runtime.modemByKey(modems, policy.fallback)
                    || activeDefault || modems.find(row => row.seen);
                if (!modem) throw new Error('مودم قابل‌استفاده‌ای برای انتقال مسیر پیش‌فرض Mullvad پیدا نشد.');
                await runtime.saveMullvadUpstream('', session, modem);
            }
            [, remainingRoutes] = await runtime.readUplinks(session);
            if (needsHandoff(remainingRoutes)) {
                throw new Error('انتقال مسیر پیش‌فرض Mullvad تأیید نشد. حذف انجام نشد.');
            }
        }
        if (attached.length) {
            runtime.uplinkStatus.textContent = 'در حال انتقال کلاینت‌ها به اینترنت عادی…';
            const singleIp = row => {
                const address = String(row.address || '');
                return address.includes('/') && !address.endsWith('/32') ? '' : ipOnly(address);
            };
            const clientIps = new Set(affected.map(singleIp).filter(isIpv4));
            const rowsToRemove = current.filter(row => row.list === iface.name
                || (runtime.isClientAddressList(row.list) && clientIps.has(singleIp(row))));
            for (const row of rowsToRemove) await deleteById(assignmentsPath, row['.id']);
            if (targetAssignments(await readAssignments()).length) {
                throw new Error('انتقال همهٔ کلاینت‌ها تأیید نشد. اینترفیس حفظ شد.');
            }
            await runtime.flushClientConnections(clientIps);
        }
        runtime.uplinkStatus.textContent = 'در حال حذف اینترفیس ' + iface.name + '…';
        const [mangles, lookups, filters] = await Promise.all([
            apiList('/ip/firewall/mangle?.proplist=.id,chain,action,comment,src-address-list,new-routing-mark,in-interface,out-interface'),
            apiList('/routing/rule?.proplist=.id,action,comment,table,routing-mark'),
            apiList('/ip/firewall/filter?.proplist=.id,chain,action,comment,src-address-list')
        ]);
        if (serverExits.length) await runtime.removeServerExits(serverExits);
        runtime.assertInterfaceSession(session);
        await runtime.deleteIfaceModemRule(iface.name, mangles, session);
        await runtime.writeIfaceModemEntry('iface', iface.name, '', session);
        for (const route of routesViaTarget(remainingRoutes)) await deleteById(runtime.uplinkRoutePath, route['.id']);
        runtime.forgetPeerPing(iface.name);
        runtime.forgetInterfacePing(iface.name);
        if (runtime.interfacePublicIps.delete(iface.name)) runtime.saveInterfacePublicIps();
        runtime.peerTrafficTests.delete(iface.name);
        for (const peer of peers.filter(row => row.interface === iface.name)) await deleteById(runtime.wireguardPeersPath, peer['.id']);
        for (const address of addresses) await deleteById(address.path, address['.id']);
        for (const nat of nats.filter(row => row['out-interface'] === iface.name && (
            row.comment === 'Exitflow Mullvad uplink' || row.comment === 'nat ' + iface.name
            || /^ExitFlow peer ef[0-9a-f]{8} SNAT /.test(row.comment || '')
        ))) {
            await deleteById('/ip/firewall/nat', nat['.id']);
        }
        if (runtime.consoleDnsConfiguration?.(iface)?.mode === 'smart') await runtime.removeSmartDns(iface, session);
        await runtime.removeConsoleDns(iface.name, session);
        for (const row of mangles.filter(row => row.comment === 'client via ' + iface.name
            && row.chain === 'prerouting' && row.action === 'mark-routing' && row['src-address-list'] === iface.name
            && row['new-routing-mark'] === iface.name)) await deleteById('/ip/firewall/mangle', row['.id']);
        const mssComments = wireguardMssComments(iface.name);
        for (const row of mangles.filter(item => item.chain === 'forward' && item.action === 'change-mss'
            && mssComments.includes(item.comment) && (item['in-interface'] === iface.name || item['out-interface'] === iface.name))) {
            await deleteById('/ip/firewall/mangle', row['.id']);
        }
        for (const row of lookups.filter(row => row.comment === 'lookup ' + iface.name
            && row.action === 'lookup-only-in-table' && row.table === iface.name
            && row['routing-mark'] === iface.name)) await deleteById('/routing/rule', row['.id']);
        for (const row of filters.filter(row => row.comment === 'Bypass FastTrack ' + iface.name
            && row.chain === 'forward' && row.action === 'accept' && row['src-address-list'] === iface.name)) {
            await deleteById('/ip/firewall/filter', row['.id']);
        }
        await deleteById(runtime.wireguardPath, iface['.id']);
        if (!deferEndpointSync) await syncEndpointRoutes(runtime, session, [], null, true);
        if (refresh) void runtime.refreshAll().catch(error => runtime.setPollStatus(error.message));
        return true;
    } finally {
        runtime.setBusy(false);
    }
};
}
