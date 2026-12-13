import { interfaceMetadata } from './routing.js';
import { createServerRegistry } from './registry.js';

export function initializeServerregistry(runtime) {
runtime.serverRegistry = createServerRegistry({ localDashboard: runtime.localDashboard, showTab: runtime.showTab });
runtime.uplinkDisplayName = name => {
    const row = runtime.interfaceRows?.find(iface => iface.name === name);
    const model = runtime.wgCatalog?.find(iface => iface.name === name);
    const metadata = model?.metadata || interfaceMetadata(row);
    const publicIp = runtime.interfacePublicIps?.get(name);
    return runtime.serverRegistry.peerName(metadata, publicIp) || name;
};
let labelsLoaded = false;
window.addEventListener('exitflow:session-state', () => {
    if (!runtime.monitoring) {
        labelsLoaded = false;
        return;
    }
    if (labelsLoaded) return;
    labelsLoaded = true;
    const registry = runtime.serverRegistry;
    void registry.read().then(() => Promise.allSettled(registry.getServers()
        .map(async server => {
            const cached = await registry.bridge.cachedInventory(server.id).catch(() => null);
            if (!cached && runtime.monitoring) await registry.inventory(server.id);
        }))).catch(() => { labelsLoaded = false; });
});
window.addEventListener('exitflow:peer-labels', () => {
    runtime.renderClientCards?.();
    runtime.renderRelayManagement?.();
});
runtime.agentCall = (...args) => runtime.serverRegistry.call(...args);
runtime.serverExitsForRemoval = (...args) => runtime.serverRegistry.removalPlan(...args);
runtime.removeServerExits = (...args) => runtime.serverRegistry.remove(...args);
runtime.bindServerAgents = () => runtime.serverRegistry.bind();
window.exitflowServers = runtime.serverRegistry.bridge;
}
