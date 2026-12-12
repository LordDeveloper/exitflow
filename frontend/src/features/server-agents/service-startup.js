import { interfaceMetadata } from './routing.js';
import { createServerRegistry } from './registry.js';

export function initializeServerregistry(runtime) {
runtime.serverRegistry = createServerRegistry({ localDashboard: runtime.localDashboard, showTab: runtime.showTab });
runtime.uplinkDisplayName = name => {
    const row = runtime.interfaceRows?.find(iface => iface.name === name);
    const metadata = interfaceMetadata(row);
    return runtime.serverRegistry.peerName(metadata) || metadata?.peerLabel || name;
};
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
