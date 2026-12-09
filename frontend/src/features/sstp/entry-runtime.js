

export function register(runtime) {
runtime.showWireguardGroup = function showWireguardGroup(group, focus = false) {
    window.dispatchEvent(new CustomEvent('exitflow:interfaces-group', { detail: { group, focus } }));
};

runtime.sstpSession = function sstpSession(...args) { return runtime.sstpService.sstpSession(...args); };

runtime.readSstp = function readSstp(...args) { return runtime.sstpService.readSstp(...args); };

runtime.sstpMembership = function sstpMembership(...args) { return runtime.sstpService.sstpMembership(...args); };

runtime.sstpTransaction = function sstpTransaction(...args) { return runtime.sstpService.sstpTransaction(...args); };

runtime.sstpEnsurePath = function sstpEnsurePath(...args) { return runtime.sstpService.sstpEnsurePath(...args); };

runtime.sstpChangeAssignment = function sstpChangeAssignment(...args) { return runtime.sstpService.sstpChangeAssignment(...args); };

runtime.sstpStatus = function sstpStatus(...args) { return runtime.sstpService.sstpStatus(...args); };

runtime.refreshSstp = function refreshSstp(...args) { return runtime.sstpService.refreshSstp(...args); };

runtime.paintSstp = function paintSstp(...args) { return runtime.sstpService.paintSstp(...args); };

runtime.peerDestinationRanges = function peerDestinationRanges(...args) { return runtime.sstpService.peerDestinationRanges(...args); };
}
