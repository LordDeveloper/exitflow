import { SSTP_ID } from '../sstp/constants.js';
import { formatBytes, formatSpeed } from './monitoring/traffic.js';

export function clientPeerUplinkModem(runtime, target) {
    if (!target || runtime.clientModemKey(target) || !runtime.isClientRouteTarget(target)) return null;
    const mullvad = /^mv-wg-/i.test(target);
    const uplink = mullvad ? runtime.resolvedMullvadExit?.(target) : target;
    const activeModems = (runtime.ifaceModems || []).filter(item => !item.disabled);
    const observed = runtime.wgCatalog?.find(item => item.name === uplink);
    if (observed?.modemTable) return activeModems.find(item => runtime.modemTableName(item.gateway) === observed.modemTable) || null;
    if (observed || !uplink) return activeModems.find(item => item.mainDefault) || null;
    return runtime.resolvedIfaceModem?.(uplink)?.modem || null;
}

export function clientPeerModem(runtime, target) {
    const modem = clientPeerUplinkModem(runtime, target);
    return modem ? runtime.modemDisplayName(modem) : '';
}

export function register(runtime) {
runtime.openAddClientModal = function openAddClientModal(target) {
    if (!runtime.monitoring) {
        runtime.setStatus('اول به روتر متصل شو.', true);
        return;
    }
    const route = target || '';
    runtime.addClientSession = {
        id: ++runtime.addClientSessionNumber,
        generation: runtime.clientConnectionGeneration,
        connection: runtime.sstpSession(),
        target: route
    };
    window.dispatchEvent(new CustomEvent('exitflow:add-client-open', {
        detail: { session: runtime.addClientSession.id, target: route, label: runtime.clientRouteLabel(route) }
    }));
};

runtime.addClientConnectionCurrent = function addClientConnectionCurrent(session) {
    try {
        return runtime.monitoring && session.generation === runtime.clientConnectionGeneration
            && runtime.getBaseUrl() === session.connection.base
            && runtime.getAuthHeaders(false).Authorization === session.connection.headers.Authorization;
    } catch {
        return false;
    }
};

runtime.applyAddClient = async function applyAddClient(ip, sessionId) {
    return runtime.deviceActions.applyAddClient(ip, sessionId);
};

runtime.setClientFeedback = function setClientFeedback(ip, status) {
    window.dispatchEvent(new CustomEvent('exitflow:client-status', { detail: { ip, status } }));
};

runtime.clientIdentity = function clientIdentity(client) {
    const mac = String(client.mac || '').replace(/[:-]/g, '').toLowerCase();
    return /^[0-9a-f]{12}$/.test(mac) && mac !== '000000000000' ? 'mac:' + mac : 'ip:' + client.ip;
};

runtime.clientDisplayName = function clientDisplayName(client) {
    return runtime.clientNames.get(runtime.clientIdentity(client)) || client.host;
};

runtime.modemForClient = function modemForClient(ip, serverName) {
    const server = String(serverName || '');
    if (server) {
        const named = runtime.ifaceModems.find(modem => runtime.modemServerName(modem.gateway) === server);
        if (named) return named;
    }
    const matches = runtime.ifaceModems.filter(modem => modem.cidr?.contains(ip) && modem.chrAddress !== ip);
    matches.sort((a, b) => a.cidr.size - b.cidr.size);
    return matches[0] || null;
};

runtime.renderClientCards = function renderClientCards() {
    runtime.clientView.clear();
    const options = runtime.pickerPeerOptions();
    const peerByName = new Map(options.map(peer => [peer.name, peer]));
    const rows = runtime.latestClientRows.map((row) => {
        const lists = runtime.listsForIp(row.ip);
        const gamePeer = runtime.gameSplitRoutes.get(row.ip) || '';
        const speed = runtime.latestClientSpeeds.get(row.ip) || { dl: 0, ul: 0, count: 0, dlSpeed: 0, ulSpeed: 0 };
        const assigned = gamePeer || lists[0] || '';
        const dnsExit = runtime.dnsClientExits.get(row.ip) || '';
        const gameLabeled = runtime.isGameLabeled(row);
        const modemRoute = lists.some(runtime.clientModemKey);
        const badgeLists = gamePeer ? [gamePeer] : lists;
        let badge;
        if (!badgeLists.length) {
            badge = dnsExit
                ? { kind: 'dns', label: 'متصل به DNS', address: dnsExit }
                : { kind: 'direct', label: 'اینترنت عادی' };
        } else if (badgeLists.length === 1 && runtime.clientModemKey(badgeLists[0])) {
            badge = { kind: 'direct', label: 'مودم · ' + runtime.clientRouteLabel(badgeLists[0]) };
        } else {
            const labels = badgeLists.map((name) => runtime.isExitIfaceName(name) ? ('تونل خروجی · ' + runtime.clientRouteLabel(name)) : name);
            badge = { kind: labels.length === 1 ? 'vpn' : 'warning', label: labels.join(' + ') };
        }
        const name = runtime.clientDisplayName(row);
        const routeKey = runtime.clientRouteKey(row);
        const assignedPeer = peerByName.get(assigned);
        const peerModem = clientPeerModem(runtime, assigned);
        const iranRule = runtime.iranBypassRules?.get(row.ip);
        const iranBypass = Boolean(iranRule);
        const iranBypassActive = iranBypass && !['true', 'yes'].includes(String(iranRule.disabled));
        const item = {
            ip: row.ip,
            host: row.host,
            name,
            mac: row.mac,
            leaseId: row.leaseId,
            dynamic: row.dynamic,
            here: row.here,
            offline: Boolean(row.offline),
            kind: row.kind,
            modem: row.modem || '',
            peerModem,
            iranBypass,
            iranBypassActive,
            iranBypassAvailable: Boolean(peerModem) || iranBypass,
            assigned,
            assignedLabel: assignedPeer ? runtime.peerLabel(assignedPeer) : assigned ? runtime.clientRouteLabel(assigned) : 'اینترنت عادی',
            assignedMeta: assignedPeer ? runtime.peerMeta(assignedPeer) : assigned ? 'اطلاعات Peer در فهرست فعلی موجود نیست' : 'بدون مولواد',
            assignedDisabled: Boolean(assignedPeer?.disabled),
            routeKey,
            routeLabel: runtime.clientRouteLabel(routeKey),
            routePrefix: runtime.clientRoutePrefix(routeKey),
            routeType: modemRoute ? 'modem' : (lists.length || gamePeer) ? 'vpn' : 'direct',
            wired: row.linkType === 'wired',
            searchText: [name, row.host, row.ip, row.mac, row.kind, row.iface, row.modem, gamePeer ? 'بازی' : '', dnsExit ? 'متصل به DNS ' + dnsExit : '', ...lists].join(' '),
            gameSplit: Boolean(gamePeer),
            gameSplitEnabled: !SSTP_ID.test(assigned) && Boolean(gameLabeled || gamePeer),
            badge,
            downloadSpeed: formatSpeed(speed.dlSpeed),
            uploadSpeed: formatSpeed(speed.ulSpeed),
            download: formatBytes(speed.dl),
            upload: formatBytes(speed.ul),
            connections: speed.count
        };
        runtime.clientView.set(row.ip, item);
        return item;
    });
    const peers = options.map((peer) => {
        const country = /^mv-wg-([a-z]{2})-/.exec(peer.name)?.[1];
        const flagCode = country === 'uk' ? 'gb' : country;
        return {
            name: peer.name,
            label: runtime.peerLabel(peer),
            meta: runtime.peerMeta(peer),
            searchText: [peer.name, runtime.peerLabel(peer), runtime.peerMeta(peer)].join(' '),
            disabled: Boolean(peer.disabled),
            unavailable: Boolean(peer.sstp && peer.disabled),
            flag: flagCode && /^[a-z]{2}$/.test(flagCode) ? '/flags/' + flagCode + '.png' : ''
        };
    });
    runtime.clientPanelSnapshot = { monitoring: runtime.monitoring, busy: runtime.busy, rows, peers };
    window.dispatchEvent(new CustomEvent('exitflow:clients-update', { detail: runtime.clientPanelSnapshot }));
    runtime.paintModemSpeeds();
    runtime.publishNavigation({ clients: runtime.monitoring ? runtime.latestClientRows.filter((row) => !row.offline).length : 0 });
};
}
