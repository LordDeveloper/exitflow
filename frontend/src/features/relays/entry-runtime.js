

export function register(runtime) {
runtime.loadInstalledRelays = async function loadInstalledRelays() {
    return runtime.relayServices.loadInstalled();
};

runtime.showRelayToast = function showRelayToast(heading, message, failed = false, stay = 5000) {
    window.exitflowFeedback?.toast(heading, message, failed, stay);
};

runtime.isListedWireGuardPeer = function isListedWireGuardPeer(item) {
    return Boolean(item.name && !runtime.isExitIfaceName(item.name));
};

runtime.syncInstalledRelays = function syncInstalledRelays(rows, peers) {
    return runtime.relayServices.sync(rows, peers);
};

runtime.renderRelayManagement = function renderRelayManagement() {
    runtime.relayServices.publish();
};

runtime.updateRelayCardStats = function updateRelayCardStats() {
    runtime.updateInterfaceCardStats();
    runtime.renderRelayManagement();
};

runtime.isDirectMullvadEndpointRoute = function isDirectMullvadEndpointRoute(route) {
    return runtime.relayServices.isDirectEndpointRoute(route);
};

runtime.runRelayAction = function runRelayAction(...args) { return runtime.relayServices.run(...args); };

runtime.loadRelayPanel = function loadRelayPanel(...args) { return runtime.relayServices.loadPanel(...args); };
}
