import { isIpv4 } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.peerPingStorageKey = function peerPingStorageKey() {
    return 'mullvadDash.lastPing:' + runtime.getBaseUrl();
};

runtime.interfacePingStorageKey = function interfacePingStorageKey() {
    return 'mullvadDash.ifacePing:' + runtime.getBaseUrl();
};

runtime.interfacePublicIpStorageKey = function interfacePublicIpStorageKey() {
    return 'mullvadDash.ifacePublicIp:' + runtime.getBaseUrl();
};

runtime.restoreInterfacePublicIps = function restoreInterfacePublicIps() {
    runtime.interfacePublicIps.clear();
    for (const entry of runtime.readPingEntries(runtime.interfacePublicIpStorageKey())) {
        if (Array.isArray(entry) && typeof entry[0] === 'string' && isIpv4(entry[1])) {
            runtime.interfacePublicIps.set(entry[0], entry[1]);
        }
    }
};

runtime.saveInterfacePublicIps = function saveInterfacePublicIps() {
    try {
        localStorage.setItem(runtime.interfacePublicIpStorageKey(), JSON.stringify([...runtime.interfacePublicIps]));
    } catch { /* The in-memory result remains visible until reload. */ }
};

runtime.readPingEntries = function readPingEntries(key) {
    try {
        const entries = JSON.parse(localStorage.getItem(key) || '[]');
        return Array.isArray(entries) ? entries : [];
    } catch {
        return [];
    }
};

runtime.finishedPing = function finishedPing(result) {
    return result && ['ok', 'fail', 'error'].includes(result.state) && Number.isFinite(result.checkedAt)
        ? { state: result.state, endpoint: Boolean(result.endpoint), checkedAt: result.checkedAt, avg: result.avg || '', text: result.text || '' }
        : null;
};

runtime.restorePeerPings = function restorePeerPings() {
    runtime.peerTests.clear();
    try {
        for (const [name, result] of runtime.readPingEntries(runtime.peerPingStorageKey())) {
            const saved = runtime.finishedPing(result);
            if (typeof name === 'string' && saved && saved.state !== 'error') runtime.peerTests.set(name, saved);
        }
    } catch {
        // The dashboard can still report pings when browser storage is unavailable.
    }
};

runtime.restoreInterfacePings = function restoreInterfacePings() {
    runtime.interfacePings.clear();
    const keep = new Map();
    for (const [name, result] of runtime.readPingEntries(runtime.interfacePingStorageKey())) {
        const saved = runtime.finishedPing(result);
        if (typeof name === 'string' && saved && !saved.endpoint) keep.set(name, saved);
    }
    // Older builds stored interface pings in the shared relay list.
    for (const [name, result] of runtime.readPingEntries(runtime.peerPingStorageKey())) {
        const saved = runtime.finishedPing(result);
        if (typeof name === 'string' && saved && !saved.endpoint && !keep.has(name)) keep.set(name, saved);
    }
    for (const [name, saved] of keep) runtime.interfacePings.set(name, saved);
    runtime.rememberInterfacePings();
};

runtime.rememberPeerPing = function rememberPeerPing(name, result) {
    try {
        const key = runtime.peerPingStorageKey();
        const saved = new Map(runtime.readPingEntries(key));
        const finished = result ? runtime.finishedPing(result) : null;
        if (finished && finished.state !== 'error') saved.set(name, finished);
        else saved.delete(name);
        localStorage.setItem(key, JSON.stringify([...saved]));
    } catch {
        // The current session retains its in-memory ping result.
    }
};

runtime.rememberInterfacePings = function rememberInterfacePings() {
    try {
        const entries = [...runtime.interfacePings].filter(([, result]) => runtime.finishedPing(result) && !result.endpoint);
        localStorage.setItem(runtime.interfacePingStorageKey(), JSON.stringify(entries.map(([name, result]) => [name, runtime.finishedPing(result)])));
    } catch {
        // The current session retains its in-memory ping result.
    }
};

runtime.rememberInterfacePing = function rememberInterfacePing(name, result) {
    const finished = runtime.finishedPing(result);
    if (finished && !finished.endpoint) runtime.interfacePings.set(name, finished);
    else runtime.interfacePings.delete(name);
    runtime.rememberInterfacePings();
};

runtime.forgetInterfacePing = function forgetInterfacePing(name) {
    runtime.interfacePings.delete(name);
    runtime.rememberInterfacePings();
};

runtime.moveInterfacePing = function moveInterfacePing(from, to) {
    if (!from || !to || from === to) return;
    const saved = runtime.finishedPing(runtime.interfacePings.get(from) || runtime.peerTests.get(from));
    runtime.forgetInterfacePing(from);
    runtime.forgetPeerPing(from);
    if (!saved) return;
    const moved = { ...saved, endpoint: false };
    runtime.interfacePings.set(to, moved);
    runtime.peerTests.set(to, moved);
    runtime.rememberInterfacePings();
    runtime.rememberPeerPing(to, moved);
};

runtime.forgetPeerPing = function forgetPeerPing(name) {
    runtime.peerTests.delete(name);
    runtime.rememberPeerPing(name, null);
};
}
