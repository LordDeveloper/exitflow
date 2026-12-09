

export function register(runtime) {
runtime.showTab = function showTab(name) {
    runtime.publishNavigation({ tab: name });
    window.dispatchEvent(new CustomEvent('exitflow:tabchange', { detail: { tab: name } }));
    const loaders = {
        interfaces: ['tabInterfaces', runtime.loadInterfacePanel],
        modems: ['tabModems', runtime.loadModemPanel],
        chr: ['tabChr', () => runtime.runChrDhcpAction()],
        wireguard: ['tabWireguard', runtime.loadRelayPanel],
        credentials: ['tabCredentials', runtime.loadCredentialsPanel],
        sstp: ['tabSstp', async () => { runtime.paintSstp(); await runtime.refreshSstp(true); return true; }]
    };
    const loader = loaders[name];
    if (loader) void runtime.loadPanel(...loader).catch(error => runtime.setStatus(error.message, true));
};

runtime.probeModemGateways = function probeModemGateways(...args) { return runtime.networkService.call('probeModemGateways', args); };

runtime.chrIpNumber = function chrIpNumber(...args) { return runtime.networkService.call('chrIpNumber', args); };

runtime.chrFormatIp = function chrFormatIp(...args) { return runtime.networkService.call('chrFormatIp', args); };

runtime.chrCidr = function chrCidr(...args) { return runtime.networkService.call('chrCidr', args); };

runtime.parseRouteGateway = function parseRouteGateway(...args) { return runtime.networkService.call('parseRouteGateway', args); };

runtime.discoverModems = function discoverModems(...args) { return runtime.networkService.call('discoverModems', args); };

runtime.modemServerName = function modemServerName(...args) { return runtime.networkService.call('modemServerName', args); };

runtime.modemDisplayName = function modemDisplayName(...args) { return runtime.networkService.call('modemDisplayName', args); };

runtime.readModemNames = function readModemNames(...args) { return runtime.networkService.call('readModemNames', args); };

runtime.modemTableName = function modemTableName(...args) { return runtime.networkService.call('modemTableName', args); };

runtime.egressModemFor = function egressModemFor(...args) { return runtime.networkService.call('egressModemFor', args); };

runtime.ensureModemPath = function ensureModemPath(...args) { return runtime.networkService.call('ensureModemPath', args); };

runtime.placeFirstRouterRule = function placeFirstRouterRule(...args) { return runtime.networkService.call('placeFirstRouterRule', args); };

runtime.pingModemInternet = function pingModemInternet(...args) { return runtime.networkService.call('pingModemInternet', args); };

runtime.runChrDhcpAction = function runChrDhcpAction(...args) { return runtime.networkService.call('runChrDhcpAction', args); };

runtime.sampleModemConnections = function sampleModemConnections(...args) { return runtime.networkService.call('sampleModemConnections', args); };

runtime.paintModemSpeeds = function paintModemSpeeds(...args) { return runtime.networkService.call('paintModemSpeeds', args); };

runtime.setNetworkStatus = function setNetworkStatus(...args) { return runtime.networkService.call('setNetworkStatus', args); };

runtime.loadModemPanel = function loadModemPanel(...args) { return runtime.networkService.call('loadModemPanel', args); };
}
