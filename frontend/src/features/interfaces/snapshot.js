import { isTrue } from '../../shared/router/utilities.js';
import { formatBytes, formatSpeed } from '../devices/monitoring/traffic.js';
import { isNodeOnlyPeer, isServerNodeInterface } from '../server-agents/routing.js';

export function register(runtime) {
runtime.renderInterfaceCards = function renderInterfaceCards(interfaces) {
    runtime.interfaceRows = interfaces.map(row => ({ ...row }));
    runtime.updateInterfaceCardStats();
    if (runtime.renderClientCards) runtime.renderClientCards();
    else runtime.paintModemSpeeds?.();
};

runtime.interfacePingRecord = function interfacePingRecord(name) {
    const live = runtime.peerTests.get(name);
    const saved = runtime.interfacePings.get(name);
    if (live?.state === 'running') {
        const previous = saved?.state && saved.state !== 'running' ? saved : null;
        return previous ? { ...live, previous } : live;
    }
    if (live && saved && Number(saved.checkedAt) > Number(live.checkedAt)) return saved;
    return live || saved || null;
};

runtime.interfacePingText = function interfacePingText(test) {
    const shown = test?.state === 'running' ? test.previous : test;
    if (!shown) return test?.state === 'running' ? 'در حال پینگ…' : '—';
    if (shown.state === 'fail') return 'بی‌پاسخ';
    if (shown.state === 'error') return 'خطای تست';
    if (shown.state === 'ok') return shown.avg || 'پاسخ دریافت شد';
    return test?.state === 'running' ? 'در حال پینگ…' : '—';
};

runtime.updateInterfaceCardStats = function updateInterfaceCardStats() {
    runtime.publishInterfaces();
};

runtime.interfacesSnapshot = function interfacesSnapshot() {
    const models = new Map(runtime.wgCatalog.map(model => [model.name, model]));
    const mullvadCounts = new Map();
    for (const model of models.values()) {
        if (model.disabled || !/^mv-wg-/i.test(model.name)) continue;
        const uplink = runtime.resolvedMullvadExit?.(model.name);
        if (uplink) mullvadCounts.set(uplink, (mullvadCounts.get(uplink) || 0) + 1);
    }
    return { session: runtime.clientConnectionGeneration, connected: runtime.monitoring, busy: runtime.interfaceBusy || runtime.relayBusy || runtime.chrDhcpBusy,
        pingAllBusy: runtime.interfacePingAllBusy, status: runtime.interfaceStatus,
        modems: runtime.ifaceModems.map(modem => ({ value: runtime.modemKey(modem), label: runtime.modemDisplayName(modem) })),
        cards: (runtime.monitoring ? runtime.interfaceRows : []).map(iface => {
        const name = iface.name;
        const model = models.get(name);
        const ping = runtime.interfacePingRecord(name);
        const traffic = runtime.peerTrafficTests?.get(name);
        const disabled = isTrue(iface.disabled) || Boolean(model?.disabled);
        const offline = disabled || (model && !model.health.ok);
        const stats = model?.stats;
        const shown = ping?.state === 'running' ? ping.previous || ping : ping;
        const saved = runtime.ifaceModemPolicy?.byIface.get(name) || '';
        const modem = runtime.resolvedIfaceModem?.(name).modem || runtime.ifaceModems.find(item => item.mainDefault);
        let metadata = {};
        const comment = String(iface.comment || '');
        const tag = [runtime.newWireguardInterfaceTag, runtime.upstreamInterfaceTag]
            .find(value => comment.startsWith(value + ' '));
        if (tag) {
            try { metadata = JSON.parse(comment.slice(tag.length + 1)); } catch { /* Preserve old managed cards. */ }
        }
        return {
            id: iface['.id'], name, isNew: runtime.isNewWireguardInterface(iface), disabled, offline: Boolean(offline),
            online: Boolean(model?.health.ok && !disabled),
            clientCount: new Set((model?.clients || []).map(client => client.ip).filter(Boolean)).size,
            mullvadCount: mullvadCounts.get(name) || 0,
            selected: name === runtime.mullvadUpstream, mtu: iface.mtu || '—', port: iface['listen-port'] || '—',
            state: disabled ? 'غیرفعال' : offline ? model?.health.text || 'آفلاین' : model || isTrue(iface.running) ? 'فعال' : 'متوقف',
            modem: runtime.SMART_MODEM_PREFIX && saved.startsWith(runtime.SMART_MODEM_PREFIX) ? runtime.SMART_MODEM_OPTION : saved, modemNote: runtime.ifaceModemNote?.(name) || '',
            modemName: modem ? runtime.modemDisplayName(modem) : '',
            dnsConfigurable: runtime.isManagedWireguardInterface?.(iface) || false,
            dns: runtime.interfaceDnsByName?.get(name) || {},
            dnsActiveIps: disabled ? [] : (runtime.interfaceDnsByName?.get(name)?.ips || [])
                .filter(ip => runtime.consoleDnsRecentlyUsed?.(ip)),
            pingRunning: ping?.state === 'running', trafficRunning: Boolean(traffic?.running),
            pingTitle: [shown?.state === 'running' ? '' : shown?.text, shown?.checkedAt && shown.state !== 'running' ? new Date(shown.checkedAt).toLocaleString('fa-IR') : '', ping?.state === 'running' ? 'پینگ تازه در حال اجراست' : ''].filter(Boolean).join(' · '),
            ping: runtime.interfacePingText(ping),
            publicIp: runtime.interfacePublicIps?.get(name) || '—',
            handshake: model ? model.health.ageText || 'بدون هندشیک' : '—',
            endpoint: model?.health.endpoint || '—',
            configuredEndpoint: model?.health.configuredEndpoint,
            rxSpeed: stats ? formatSpeed(stats.rxSpeed) : '—',
            txSpeed: stats ? formatSpeed(stats.txSpeed) : '—',
            rx: stats ? formatBytes(stats.rx) : '',
            tx: stats ? formatBytes(stats.tx) : '',
            test: traffic?.running ? 'در حال تست ترافیک…' : traffic?.text || '',
            serverId: String(metadata.serverExit?.serverId || ''),
            serverHost: metadata.serverExit?.host || '', serverPort: Number(metadata.serverExit?.port) || undefined,
            serverExitId: metadata.serverExit?.id || '', serverPeerId: metadata.serverPeerId || (metadata.serverExit?.parent_id ? metadata.serverExit.id : ''),
            serverParentExitId: metadata.serverParentExitId || metadata.serverExit?.parent_id || '',
            serverNode: isServerNodeInterface(iface), nodeOnlyPeer: isNodeOnlyPeer(iface)
        };
    }) };
};

runtime.publishInterfaces = function publishInterfaces() {
    window.dispatchEvent(new CustomEvent('exitflow:interfaces', { detail: runtime.interfacesSnapshot() }));
};

runtime.pingAllInterfaces = async function pingAllInterfaces() {
    if (!runtime.monitoring || runtime.interfacePingAllBusy || runtime.interfaceBusy || runtime.relayBusy) return;
    const cards = runtime.interfaceRows.filter(iface => !isTrue(iface.disabled) && !/^mv-wg-/i.test(iface.name || '')
        && !isNodeOnlyPeer(iface) && !isServerNodeInterface(iface));
    if (!cards.length) return;
    const router = runtime.getBaseUrl();
    runtime.interfacePingAllBusy = true;
    runtime.updateInterfaceCardStats();
    let done = 0;
    try {
        for (const [index, card] of cards.entries()) {
            if (!runtime.monitoring || runtime.getBaseUrl() !== router) return;
            const name = card.name;
            runtime.uplinkStatus.textContent = `پینگ همگانی · ${index + 1} از ${cards.length} · ${name}`;
            const previous = runtime.peerTests.get(name);
            await runtime.testUplinkInternetPing(name, true);
            if (runtime.peerTests.get(name) !== previous) done += 1;
        }
        if (runtime.monitoring && runtime.getBaseUrl() === router) {
            runtime.uplinkStatus.textContent = `پینگ همگانی پایان یافت · ${done} از ${cards.length} اینترفیس بررسی شد.`;
        }
    } finally {
        runtime.interfacePingAllBusy = false;
        runtime.updateInterfaceCardStats();
    }
};
}
