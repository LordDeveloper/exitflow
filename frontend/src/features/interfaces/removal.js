import { isTrue, isIpv4, ipOnly } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.confirmPanel = function confirmPanel(message, options = {}) {
    return window.exitflowFeedback?.confirm(message, options) || Promise.resolve(false);
};

runtime.removeUplink = async function removeUplink(target, session = runtime.interfaceToolSession(target)) {
    const { apiList, deleteById } = runtime.interfaceRequests(session);
    const assignmentsPath = '/ip/firewall/address-list';
    const readAssignments = () => apiList(assignmentsPath + '?.proplist=.id,list,address,disabled');
    const [[interfaces, routes], peers, addresses, nats, assignments] = await Promise.all([
        runtime.readUplinks(),
        apiList(runtime.wireguardPeersPath + '?.proplist=.id,interface,comment,endpoint-address,endpoint-port'),
        runtime.readInterfaceAddresses(target.name, false, session),
        apiList('/ip/firewall/nat?.proplist=.id,out-interface,comment'),
        readAssignments()
    ]);
    const iface = interfaces.find(row => row['.id'] === target['.id'] && row.name === target.name);
    if (!iface) throw new Error('اینترفیس تغییر کرده است. فهرست را دوباره باز کنید.');
    const dependentRoutes = routes.filter(route => !isTrue(route.dynamic) && route.gateway === iface.name);
    const activeMullvadRoute = dependentRoutes.some(route => !isTrue(route.disabled)
        && (runtime.isMullvadDefaultRoute(route) || runtime.isDirectMullvadEndpointRoute(route)));
    if (activeMullvadRoute
        || (runtime.getMullvadUpstream(interfaces, routes) === iface.name && peers.some(peer => /^mv-wg-/.test(peer.interface)))) {
        throw new Error('ابتدا مسیر پیش‌فرض مولواد را از روی کارت اینترفیس دیگری انتخاب کنید.');
    }
    const targetAssignments = rows => rows.filter(row => row.list === iface.name);
    const attached = targetAssignments(assignments);
    const affected = attached.filter(row => !isTrue(row.disabled));
    const routeDetails = dependentRoutes.slice(0, 8).map(route => route['dst-address'] + ' · ' + route['routing-table']);
    if (dependentRoutes.length > routeDetails.length) routeDetails.push('…');
    const message = 'اینترفیس ' + iface.name + ' و خروجی‌های وابستهٔ آن روی سرور حذف شوند؟'
        + (affected.length ? ' با تأیید شما، کلاینت‌های متصل به این اینترفیس ابتدا به اینترنت عادی منتقل می‌شوند.' : '');
    if (!await runtime.confirmPanel(message, {
        title: 'حذف اینترفیس', acceptLabel: 'حذف اینترفیس', destructive: true,
        items: routeDetails, detailLabel: 'این مسیرهای وابسته هم حذف می‌شوند.'
    }) || !runtime.monitoring) return false;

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
        const serverExits = await runtime.serverExitsForRemoval({
            protocol: 'wireguard', name: iface.name, serverExit, peers: ownedPeers
        });
        const current = await readAssignments();
        const signature = rows => rows.map(row => JSON.stringify([row['.id'], row.address, isTrue(row.disabled)])).sort().join('|');
        if (signature(targetAssignments(current)) !== signature(attached)) {
            throw new Error('تخصیص کلاینت‌ها تغییر کرده است. برای بررسی و تأیید دوباره روی حذف بزنید.');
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
        await runtime.removeServerExits(serverExits);
        runtime.assertInterfaceSession(session);
        await runtime.deleteIfaceModemRule(iface.name, undefined, session);
        await runtime.writeIfaceModemEntry('iface', iface.name, '', session);
        for (const route of dependentRoutes) await deleteById(runtime.uplinkRoutePath, route['.id']);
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
        await runtime.removeConsoleDns(iface.name, session);
        await deleteById(runtime.wireguardPath, iface['.id']);
        void runtime.refreshAll().catch(error => runtime.setPollStatus(error.message));
        return true;
    } finally {
        runtime.setBusy(false);
    }
};
}
