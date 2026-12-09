

export function register(runtime) {
runtime.flushFreshDnsClients = function flushFreshDnsClients(ips, session = null) {
    const seen = new Set(ips);
    const fresh = [];
    for (const ip of seen) {
        if (runtime.dnsFlowFlushed.has(ip)) continue;
        runtime.dnsFlowFlushed.add(ip);
        fresh.push(ip);
    }
    for (const ip of runtime.dnsFlowFlushed) {
        if (!seen.has(ip)) runtime.dnsFlowFlushed.delete(ip);
    }
    if (fresh.length) void runtime.flushClientConnections(new Set(fresh), { preserveGateways: true }, session).catch(() => {});
};

runtime.publishNavigation = function publishNavigation(changes = {}) {
    runtime.navigationSnapshot = { ...runtime.navigationSnapshot, monitoring: runtime.monitoring, live: runtime.isLive, ...changes };
    window.dispatchEvent(new CustomEvent('exitflow:navigation', { detail: runtime.navigationSnapshot }));
};
}
