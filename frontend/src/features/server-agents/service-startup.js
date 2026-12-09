import { createServerRegistry } from './registry.js';

export function initializeServerregistry(runtime) {
runtime.serverRegistry = createServerRegistry({ localDashboard: runtime.localDashboard, showTab: runtime.showTab });
runtime.agentCall = (...args) => runtime.serverRegistry.call(...args);
runtime.serverExitsForRemoval = (...args) => runtime.serverRegistry.removalPlan(...args);
runtime.removeServerExits = (...args) => runtime.serverRegistry.remove(...args);
runtime.bindServerAgents = () => runtime.serverRegistry.bind();
window.exitflowServers = runtime.serverRegistry.bridge;
}
