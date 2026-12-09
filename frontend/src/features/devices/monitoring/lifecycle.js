import { panelLoading } from '../../navigation/panel-loading.ts';

export function register(runtime) {
runtime.emptyClientCards = function emptyClientCards() {
    if (!runtime.monitoring) runtime.renderClientCards();
};

runtime.loadPanel = function loadPanel(id, action) {
    return panelLoading.load(id, action);
};

runtime.updateSummaryStatus = function updateSummaryStatus() {
    if (!runtime.monitoring) return;
    runtime.setStatus(`متصل شد · ${runtime.visibleClientCount} دستگاه شبکه · ${runtime.wgCatalog.length} اینترفیس WireGuard`);
};

runtime.loadWireguardSection = async function loadWireguardSection(now = Date.now()) {
    return runtime.monitoringService.loadWireguardSection(now);
};

runtime.loadClientsSection = async function loadClientsSection(now = Date.now(), routeData) {
    return runtime.monitoringService.loadClientsSection(now, routeData);
};

runtime.refreshAll = async function refreshAll() {
    return runtime.monitoringService.refreshAll();
};

runtime.connectAndStart = async function connectAndStart(credentials) {
    return runtime.sessionRuntime.connect(credentials);
};

runtime.loadConnectedPanels = function loadConnectedPanels(current) {
    const now = Date.now();
    void runtime.loadPanel('tabClients', async () => {
        if (!current()) return;
        const uplinks = runtime.loadPanel('tabInterfaces', runtime.loadInterfacePanel);
        const wireguard = Promise.all([uplinks.then(() => current() ? runtime.loadWireguardSection(now) : undefined), runtime.refreshSstp(true)])
            .then(([result]) => result);
        return runtime.loadClientsSection(now, wireguard);
    }).catch(error => { if (current()) runtime.setPollStatus('خطا در بارگذاری کلاینت‌ها: ' + error.message); })
        .finally(() => {
            if (current() && runtime.monitoring && runtime.isLive) runtime.startLiveTimer();
        });
    if (runtime.navigationSnapshot.tab === 'wireguard') {
        void runtime.runRelayAction(runtime.loadInstalledRelays);
    }
    runtime.publishNavigation({ updatedAt: now });
};

runtime.paintLiveButton = function paintLiveButton() {
    runtime.publishNavigation();
};

runtime.startLiveTimer = function startLiveTimer() {
    runtime.livePollingEnabled = true;
    window.dispatchEvent(new CustomEvent('exitflow:monitoring', { detail: { enabled: runtime.monitoring && runtime.isLive } }));
};

runtime.stopLiveTimer = function stopLiveTimer() {
    runtime.livePollingEnabled = false;
    window.dispatchEvent(new CustomEvent('exitflow:monitoring', { detail: { enabled: false } }));
};

runtime.resetSpeedWindow = function resetSpeedWindow() {
    return runtime.monitoringService.resetSpeedWindow();
};

runtime.syncSelectValue = function syncSelectValue(ip, value) {
    window.exitflowClients?.setSelection(ip, value || '');
};

runtime.toggleLive = function toggleLive() {
    runtime.isLive = !runtime.isLive;
    if (!runtime.isLive) runtime.resetSpeedWindow();
    runtime.paintLiveButton();
    window.dispatchEvent(new CustomEvent('exitflow:monitoring', { detail: { enabled: runtime.livePollingEnabled && runtime.monitoring && runtime.isLive } }));
    if (runtime.isLive) runtime.poll();
};

runtime.poll = async function poll() {
    return runtime.monitoringService.poll();
};

runtime.loadSavedLogin = function loadSavedLogin() {
    return runtime.sessionRuntime.loadSavedLogin();
};
}
