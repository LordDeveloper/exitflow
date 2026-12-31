import { createSstpCore } from './core.js';
import { createSstpPolicy } from './policy.js';
import { createSstpProbes } from './probes.js';
import { createSstpRuntime } from './runtime.js';
import { createTunnelConnection } from '../server-agents/connection.js';
import { createTunnelProvisioning } from '../server-agents/tunnel.js';

export function createSstpService({ live: shared, hooks, registry }) {
    const state = Object.assign(Object.create(shared), {
        sstpInterfaces: new Map(), sstpLive: new Map(), sstpProbes: new Map(),
        sstpLastRead: 0, sstpReading: null, tunnelDraft: null,
        tunnelCreating: false, tunnelInventoryRequest: 0
    });
    Object.defineProperties(state, {
        agentServers: { get: () => registry.getServers() },
        selectedAgentId: { get: () => registry.bridge.getSelected() }
    });
    const context = { ...hooks, live: state,
        confirmCertificateRotation: message => window.exitflowFeedback?.confirm(
            message + '\nاثر انگشت جدید را از راهی مستقل با سرور تطبیق دهید و سپس تأیید کنید.',
            { title: 'تأیید تغییر گواهی SSTP', acceptLabel: 'تأیید اثر انگشت جدید' }
        ) ?? false,
        agentCall: (...args) => registry.call(...args),
        publicServers: () => registry.bridge.getServers(),
        rememberNode: (serverId, id) => registry.bridge.addNode(serverId, id),
        readAgentServers: () => registry.read(),
        agentPeerSlots: info => registry.slots(info)
    };
    for (const create of [createSstpCore, createSstpPolicy, createSstpProbes, createTunnelConnection, createTunnelProvisioning, createSstpRuntime]) {
        Object.assign(context, create(context));
    }
    return { ...context, state,
        reset() {
            state.sstpInterfaces.clear(); state.sstpLive.clear(); state.sstpProbes.clear();
            state.sstpReading = null; state.sstpLastRead = 0;
        }
    };
}
