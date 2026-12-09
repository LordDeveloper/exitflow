import { dashboardPorts as routerDashboardPorts } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.dashboardPorts = function dashboardPorts() {
    try {
        const cleaned = runtime.sanitizeRouterInput(window.exitflowSession.getLogin().router);
        return routerDashboardPorts(cleaned.origin);
    } catch { return routerDashboardPorts(); }
};

runtime.isNewWireguardInterface = function isNewWireguardInterface(iface) {
    return iface.comment === runtime.newWireguardInterfaceTag || String(iface.comment || '').startsWith(runtime.newWireguardInterfaceTag + ' ');
};

runtime.isManagedWireguardInterface = function isManagedWireguardInterface(iface) {
    return runtime.isNewWireguardInterface(iface) || iface.comment === runtime.upstreamInterfaceTag
        || String(iface.comment || '').startsWith(runtime.upstreamInterfaceTag + ' ');
};

runtime.isExitIfaceName = function isExitIfaceName(name) {
    return runtime.upstreamInterfaces.has(name) || ['exit', 'toir', 'totr'].includes(String(name || '').toLowerCase());
};

runtime.isClientRouteTarget = function isClientRouteTarget(name) {
    const value = String(name || '');
    return /^mv-wg-[A-Za-z0-9._-]+$/.test(value) || runtime.isExitIfaceName(value);
};
}
