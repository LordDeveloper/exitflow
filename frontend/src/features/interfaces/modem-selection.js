import { syncEndpointRoutes } from './endpoint-routes.js';
import { isIpv4, isTrue } from '../../shared/router/utilities.js';

export function defaultIfaceModem(modems, saved) {
    if (saved && !saved.disabled) return saved;
    const active = modems.filter(modem => !modem.disabled && modem.mainDefault)
        .sort((a, b) => (a.mainDefaultDistance ?? 1) - (b.mainDefaultDistance ?? 1));
    if (active.length > 1 && (active[0].mainDefaultDistance ?? 1) === (active[1].mainDefaultDistance ?? 1)) return null;
    return active[0] || null;
}

export function register(runtime) {
runtime.ifacePolicyAddress = function ifacePolicyAddress(name) {
    if (!name) return '192.0.2.1';
    let hash = 0;
    for (const char of name) hash = (Math.imul(hash, 33) + char.charCodeAt(0)) >>> 0;
    return '192.0.2.' + (2 + (hash % 253));
};

runtime.modemKey = function modemKey(modem) {
    return modem.gateway + '%' + modem.iface;
};

runtime.parseModemKey = function parseModemKey(value) {
    const match = String(value || '').match(/^(\d{1,3}(?:\.\d{1,3}){3})%([A-Za-z0-9_.:-]+)$/);
    if (!match || !isIpv4(match[1])) return null;
    return { gateway: match[1].split('.').map(Number).join('.'), iface: match[2] };
};

runtime.modemByKey = function modemByKey(modems, key) {
    const parsed = runtime.parseModemKey(key);
    if (!parsed) return null;
    return modems.find(modem => modem.gateway === parsed.gateway && modem.iface === parsed.iface) || null;
};

runtime.selectedModemKey = function selectedModemKey(key) {
    return key.startsWith(runtime.SMART_MODEM_PREFIX) ? key.slice(runtime.SMART_MODEM_PREFIX.length) : key;
};

runtime.chooseSmartIfaceModem = async function chooseSmartIfaceModem(router, excluded, session = runtime.interfaceToolSession(null)) {
    let best;
    for (const modem of [...runtime.ifaceModems]) {
        if (modem.disabled || excluded.has(runtime.modemKey(modem))) continue;
        runtime.assertInterfaceSession(session);
        if (!runtime.monitoring || runtime.getBaseUrl() !== router) return null;
        const result = await runtime.pingModemInternet(modem, true, session);
        runtime.assertInterfaceSession(session);
        if (!result?.received) continue;
        const latency = runtime.pingMilliseconds(result.avg) ?? Infinity;
        if (!best || result.received > best.received || (result.received === best.received && latency < best.latency)) {
            best = { modem, received: result.received, latency };
        }
    }
    return best?.modem || null;
};

runtime.saveIfaceModemChoice = async function saveIfaceModemChoice(name, key, previous, router, changeRoute = true, session = runtime.interfaceToolSession(null)) {
    runtime.assertInterfaceSession(session);
    const [interfaces, policy] = await Promise.all([
        runtime.interfaceRequests(session).apiList(runtime.wireguardPath + '?.proplist=.id,name,disabled,listen-port'),
        runtime.readIfaceModemPolicy(session)
    ]);
    if (!runtime.monitoring || runtime.getBaseUrl() !== router) throw new Error('اتصال به روتر تغییر کرد.');
    const iface = interfaces.find(item => item.name === name);
    if (!iface) throw new Error('اینترفیس در روتر پیدا نشد.');
    const port = iface['listen-port'];
    const portBefore = interfaces.some(item => item !== iface && item['listen-port'] === port) ? '' : port || '';
    runtime.assertInterfaceSession(session);
    if ((policy.byIface.get(name) || '') !== previous) throw new Error('انتخاب مودم قبلاً تغییر کرده است.');
    if (!runtime.monitoring || runtime.getBaseUrl() !== router) throw new Error('اتصال به روتر تغییر کرد.');
    const modems = runtime.ifaceModems.slice();
    const nextPolicy = { ...policy, byIface: new Map(policy.byIface) };
    if (key) nextPolicy.byIface.set(name, key);
    else nextPolicy.byIface.delete(name);
    const selection = runtime.resolvedIfaceModem(name, modems, nextPolicy);
    if (key && selection.missing) throw new Error('مودم انتخاب‌شده برای این Peer در دسترس نیست.');
    const oldModem = runtime.resolvedIfaceModem(name, modems, policy).modem;
    let routingChanged = false;
    await runtime.writeIfaceModemEntry('iface', name, key, session, policy);
    try {
        runtime.assertInterfaceSession(session);
        runtime.ifaceModemPolicy = nextPolicy;
        if (changeRoute) routingChanged = await runtime.reconcileIfaceModems(interfaces, { updateDefault: false, targetName: name, modems, policy: nextPolicy }, session);
    } catch (error) {
        runtime.assertInterfaceSession(session);
        if (!runtime.monitoring || runtime.getBaseUrl() !== router) throw error;
        try {
            await runtime.writeIfaceModemEntry('iface', name, previous, session);
            const restoredPolicy = await runtime.readIfaceModemPolicy(session);
            runtime.assertInterfaceSession(session);
            runtime.ifaceModemPolicy = restoredPolicy;
            if (changeRoute) await runtime.reconcileIfaceModems(interfaces, { updateDefault: false, targetName: name }, session);
        } catch (rollback) {
            throw new Error(error.message + ' · بازگردانی مسیر قبلی ناموفق بود: ' + rollback.message);
        }
        throw error;
    }
    const newModem = selection.modem;
    if (changeRoute && (key === previous || routingChanged || (oldModem ? runtime.modemKey(oldModem) : '') !== (newModem ? runtime.modemKey(newModem) : ''))) {
        try {
            await runtime.restartAfterModemChange(iface, session, portBefore);
        } catch (error) {
            throw new Error('مسیر مودم ذخیره شد، اما ری‌استارت اینترفیس کامل نشد. ' + error.message);
        }
    }
};

runtime.randomSmartIfaceModem = function randomSmartIfaceModem(excluded = new Set()) {
    const choices = runtime.ifaceModems.filter(modem => !modem.disabled && !excluded.has(runtime.modemKey(modem)));
    return choices[Math.floor(Math.random() * choices.length)];
};

runtime.monitorSmartIfaceModems = async function monitorSmartIfaceModems(now = Date.now(), session = runtime.interfaceToolSession(null)) {
    if (!runtime.monitoring || !runtime.isLive || runtime.smartModemMonitorBusy || runtime.interfaceBusy || runtime.relayBusy || runtime.chrDhcpBusy || runtime.interfacePingAllBusy) return;
    runtime.assertInterfaceSession(session);
    const router = runtime.getBaseUrl();
    if (runtime.ifaceModems?.length && runtime.wgCatalog?.length &&
        (runtime.endpointCheckRouter !== router || now >= (runtime.nextEndpointCheck || 0))) {
        runtime.endpointCheckRouter = router;
        runtime.nextEndpointCheck = now + 60000;
        await syncEndpointRoutes(runtime, session, runtime.ifaceModems, runtime.ifaceModemPolicy);
        runtime.assertInterfaceSession(session);
    }
    const interfaces = new Map([...runtime.interfaceRows, ...runtime.wgCatalog].map(iface => [iface.name, iface]));
    for (const { name, disabled } of interfaces.values()) {
        const previous = runtime.ifaceModemPolicy.byIface.get(name) || '';
        if (isTrue(disabled) || /^mv-wg-/i.test(name) || !previous.startsWith(runtime.SMART_MODEM_PREFIX)) continue;
        const chosen = runtime.modemByKey(runtime.ifaceModems, runtime.selectedModemKey(previous));
        const status = chosen ? runtime.networkService.call('modemTraffic', [chosen, runtime.ifaceModems]).trafficStatus : 'unreachable';
        const state = runtime.smartModemChecks.get(name) || { next: 0, tried: new Set() };
        if (status === 'online') {
            state.tried.clear();
            state.next = 0;
            continue;
        }
        // No traffic is not an outage. Switching here can prevent the next
        // WireGuard handshake and keep all modems idle on a shared CHR port.
        if (status === 'sampling' || status === 'idle' || now < state.next) continue;
        if (chosen) state.tried.add(runtime.modemKey(chosen));
        // A newly discovered modem starts without traffic evidence. Do not
        // move live peers to an unverified path just because a modem was added.
        const excluded = new Set(state.tried);
        for (const candidate of runtime.ifaceModems) {
            if (runtime.networkService.call('modemTraffic', [candidate, runtime.ifaceModems]).trafficStatus !== 'online') {
                excluded.add(runtime.modemKey(candidate));
            }
        }
        const alternative = runtime.randomSmartIfaceModem(excluded);
        if (!alternative) {
            state.tried.clear();
            state.next = now + 30000;
            runtime.smartModemChecks.set(name, state);
            continue;
        }
        state.next = now + 8000;
        runtime.smartModemChecks.set(name, state);
        runtime.smartModemMonitorBusy = true;
        try {
            await runtime.runInterfaceAction(async () => {
                if (!runtime.isLive || runtime.ifaceModemPolicy.byIface.get(name) !== previous) return false;
                await runtime.saveIfaceModemChoice(name, runtime.SMART_MODEM_PREFIX + runtime.modemKey(alternative), previous, router, true, session);
                runtime.publishInterfaces();
                runtime.showRelayToast('مودم خروجی · ' + name, 'مسیر به ' + runtime.modemDisplayName(alternative) + ' تغییر کرد.');
            });
        } finally {
            runtime.smartModemMonitorBusy = false;
        }
        return;
    }
};

runtime.resolvedIfaceModem = function resolvedIfaceModem(name, modems = runtime.ifaceModems, policy = runtime.ifaceModemPolicy) {
    const chosen = policy.byIface.get(name) || '';
    const explicit = runtime.modemByKey(modems.filter(modem => !modem.disabled), runtime.selectedModemKey(chosen));
    const enabled = modems.filter(modem => !modem.disabled);
    const fallback = defaultIfaceModem(enabled, runtime.modemByKey(enabled, policy.fallback))
        || (enabled.length === 1 ? enabled[0] : null);
    if (chosen && chosen !== runtime.SMART_MODEM_PREFIX + runtime.SMART_MODEM_DEFAULT && !explicit) return { modem: fallback, missing: true };
    return { modem: explicit || fallback, missing: false };
};

runtime.ifaceModemNote = function ifaceModemNote(name) {
    const chosen = runtime.ifaceModemPolicy.byIface.get(name) || '';
    const { modem, missing } = runtime.resolvedIfaceModem(name);
    if (missing) {
        return modem
            ? 'مودم ذخیره‌شده در دسترس نیست؛ ترافیک از مودم پیش‌فرض ' + modem.gateway + ' می‌رود'
            : 'مودم ذخیره‌شده در دسترس نیست و مودم پیش‌فرض هم انتخاب نشده';
    }
    if (!modem && chosen.startsWith(runtime.SMART_MODEM_PREFIX)) return 'انتخاب هوشمند: مسیر اصلی روتر تا زمان قطع اینترنت';
    if (!modem) return 'مودم پیش‌فرض انتخاب نشده؛ ترافیک از مسیر اصلی روتر می‌رود';
    if (chosen.startsWith(runtime.SMART_MODEM_PREFIX)) return 'انتخاب هوشمند: ' + runtime.modemDisplayName(modem);
    return chosen
        ? 'ترافیک این اینترفیس از مودم ' + modem.gateway + ' خارج می‌شود'
        : 'از مودم پیش‌فرض ' + modem.gateway + ' خارج می‌شود';
};
}
