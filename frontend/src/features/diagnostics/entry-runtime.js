

export function register(runtime) {
runtime.openDiagnosticFeature = function openDiagnosticFeature(request) {
    if (!runtime.monitoring) { runtime.setStatus('اول به روتر متصل شو.', true); return; }
    window.exitflowDiagnostics.pending = request;
    window.dispatchEvent(new CustomEvent('exitflow:diagnostics-open', { detail: request }));
};

runtime.openDiagnoseModal = function openDiagnoseModal(preselectPeer = '') {
    runtime.openDiagnosticFeature({ kind: 'diagnostics', peer: preselectPeer });
};

runtime.openDiagModal = function openDiagModal(preselectPeer = '') { runtime.openDiagnoseModal(preselectPeer); };

runtime.openClientPingModal = function openClientPingModal(ip, host) {
    runtime.openDiagnosticFeature({ kind: 'client', ip, host: host || ip });
};
}
