

export function register(runtime) {
runtime.loadCredentialsPanel = function loadCredentialsPanel() {
    window.dispatchEvent(new CustomEvent('exitflow:credentials-refresh'));
};
}
