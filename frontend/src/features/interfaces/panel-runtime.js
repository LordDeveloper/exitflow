import { isTrue } from '../../shared/router/utilities.js';
import { isNodeOnlyPeer, isServerNodeInterface } from '../server-agents/routing.js';

export function register(runtime) {
runtime.loadInterfacePanel = async function loadInterfacePanel({ provisionDns = false, modems: knownModems } = {}, session = runtime.interfaceToolSession(null)) {
    if (!runtime.monitoring) {
        runtime.interfaceRows = [];
        runtime.uplinkStatus.textContent = 'ابتدا به روتر متصل شوید.';
        return false;
    }
    const router = runtime.getBaseUrl();
    try {
        const [interfaces, routes] = await runtime.readUplinks(session);
        runtime.assertInterfaceSession(session);
        if (!runtime.monitoring || runtime.getBaseUrl() !== router) return false;
        try {
            const [modems, policy] = await Promise.all([
                knownModems ?? runtime.readIfaceModems(session),
                runtime.readIfaceModemPolicy(session),
                knownModems ? undefined : runtime.readModemNames(session).catch(() => undefined)
            ]);
            runtime.assertInterfaceSession(session);
            runtime.ifaceModems = modems;
            runtime.ifaceModemPolicy = policy;
        } catch (error) {
            runtime.assertInterfaceSession(session);
            runtime.ifaceModems = [];
            runtime.ifaceModemPolicy = { mine: [], fallback: '', byIface: new Map() };
            runtime.setNetworkStatus(error.message, true);
        }
        runtime.mullvadUpstream = runtime.getMullvadUpstream(interfaces, routes);
        runtime.upstreamInterfaces = new Set(interfaces.filter(iface => !isNodeOnlyPeer(iface) && !isServerNodeInterface(iface)
            && (runtime.isManagedWireguardInterface(iface) || iface.name === runtime.mullvadUpstream)).map(iface => iface.name));
        runtime.renderInterfaceCards(interfaces);
        const current = interfaces.find(iface => iface.name === runtime.mullvadUpstream && !isTrue(iface.disabled));
        runtime.uplinkStatus.textContent = current ? 'مسیر پیش‌فرض مولواد · ' + current.name : 'مسیر پیش‌فرض مولواد را از روی کارت اینترفیس انتخاب کنید.';
        await runtime.loadSavedConsoleDns(interfaces, router, session);
        runtime.assertInterfaceSession(session);
        if (!runtime.monitoring || runtime.getBaseUrl() !== router) return false;
        return provisionDns ? await runtime.provisionConsoleDns(interfaces, router, session) : true;
    } catch (error) {
        try { runtime.assertInterfaceSession(session); } catch { return false; }
        runtime.uplinkStatus.textContent = error.message;
        return false;
    }
};

runtime.runInterfaceAction = async function runInterfaceAction(action, successMessage, status = runtime.uplinkStatus) {
    if (!runtime.monitoring || runtime.interfaceBusy || runtime.relayBusy || runtime.interfacePingAllBusy) {
        status.textContent = runtime.monitoring ? 'پس از پایان عملیات جاری دوباره تلاش کنید.' : 'ابتدا به روتر متصل شوید.';
        return;
    }
    status.textContent = 'در حال بررسی اطلاعات اینترفیس…';
    runtime.interfaceBusy = true;
    runtime.relayBusy = true;
    runtime.publishInterfaces();
    try {
        const result = await action();
        if (successMessage && result !== false) {
            await runtime.loadInterfacePanel();
            status.textContent = successMessage;
            void runtime.loadWireguardSection().catch(error => runtime.setPollStatus(error.message));
        } else if (result === false) {
            status.textContent = 'عملیات لغو شد.';
        } else {
            status.textContent = '';
        }
    } catch (error) {
        status.textContent = error.message;
    } finally {
        runtime.interfaceBusy = false;
        runtime.relayBusy = false;
        runtime.publishInterfaces();
    }
};
}
