import { isIpv4, ipOnly, assertId, asList } from '../../shared/router/utilities.js';
import { panelLoading } from '../navigation/panel-loading.ts';

export function register(runtime) {
runtime.sanitizeRouterInput = function sanitizeRouterInput(input) {
    return runtime.sessionRuntime.sanitizeRouterInput(input);
};

runtime.setBusy = function setBusy(next) {
    runtime.busy = next;
    if (typeof runtime.clientPanelSnapshot !== 'undefined') {
        runtime.clientPanelSnapshot = { ...runtime.clientPanelSnapshot, busy: next };
        window.dispatchEvent(new CustomEvent('exitflow:client-busy', { detail: { busy: next } }));
    }
    document.body.classList.toggle('is-busy', next);
    runtime.publishSession({ busy: next });
};

runtime.publishSession = function publishSession(patch) {
    runtime.sessionRuntime.publish(patch);
};

runtime.setStatus = function setStatus(message, isError = false) {
    runtime.sessionRuntime.setStatus(message, isError);
};

runtime.forceLogout = function forceLogout(reasonMessage = '', isError = false) {
    runtime.clientConnectionGeneration += 1;
    runtime.sessionRuntime.clearSession(reasonMessage, isError);
    runtime.addClientSession = null;
    runtime.deviceActions.invalidate();
    window.dispatchEvent(new Event('exitflow:add-client-close'));
    runtime.stopLiveTimer();
    runtime.monitoring = false;
    runtime.interfaceDnsByName = new Map();
    runtime.consoleDnsUse = new Map();
    runtime.consoleDnsSignature = '';
    runtime.consoleDnsTicket += 1;
    runtime.interfaceRows = [];
    runtime.interfaceController.invalidate();
    runtime.publishInterfaces();
    window.exitflowFeedback?.clear();
    panelLoading.reset();
    runtime.mullvadUpstream = '';
    runtime.upstreamInterfaces.clear();
    runtime.ifaceModems = [];
    runtime.ifaceModemPolicy = { fallback: '', byIface: new Map() };
    runtime.relayServices.state.uplinks = [];
    runtime.relayServices.state.policy = { mine: [], byIface: new Map() };
    runtime.relayServices.state.signature = '';
    runtime.relayServices.state.failedAt = 0;
    runtime.modemNameRows = new Map();
    runtime.isLive = false;
    runtime.paintLiveButton();
    runtime.publishNavigation({ updatedAt: null });
    runtime.wgInterfaces = [];
    runtime.sstpService.reset();
    window.dispatchEvent(new Event('exitflow:sstp-reset'));
    runtime.paintSstp();
    runtime.sstpStatus('');
    runtime.addressLists = [];
    runtime.dnsClientExits = new Map();
    runtime.dnsFlowFlushed = new Set();
    runtime.gameSplitRoutes = new Map();
    runtime.iranBypassRules = new Map();
    runtime.gameTestHostReady = false;
    runtime.dhcpLeases = [];
    runtime.wgCatalog = [];
    runtime.latestClientRows = [];
    runtime.resetSpeedWindow();
    runtime.emptyClientCards();
    runtime.relayServices.state.installed = null;
    runtime.peerTrafficTests.clear();
    runtime.peerTests.clear();
    runtime.interfacePings.clear();
    runtime.interfacePublicIps.clear();
    runtime.smartModemChecks.clear();
    runtime.publishNavigation({ clients: 0, wireguard: 0 });
    runtime.renderRelayManagement();
};

runtime.setHeal = function setHeal(message, isWarn = false) {
    runtime.sessionRuntime.setHeal(message, isWarn);
};

runtime.setPollStatus = function setPollStatus(message) {
    runtime.sessionRuntime.setPollStatus(message);
};

runtime.getAuthHeaders = function getAuthHeaders(hasBody) {
    return runtime.sessionRuntime.getAuthHeaders(hasBody);
};

runtime.getBaseUrl = function getBaseUrl() {
    return runtime.sessionRuntime.getBaseUrl();
};

runtime.apiFetch = async function apiFetch(endpoint, method = 'GET', body = null, timeoutMs = 12000, session = null) {
    return runtime.sessionRuntime.apiFetch(endpoint, method, body, timeoutMs, session);
};

runtime.apiList = async function apiList(endpoint) {
    try {
        return asList(await runtime.apiFetch(endpoint));
    } catch (err) {
        if (String(endpoint).includes('?.proplist=') && /400|404|unknown/i.test(err.message)) {
            return asList(await runtime.apiFetch(String(endpoint).split('?')[0]));
        }
        throw err;
    }
};

runtime.moveItem = async function moveItem(resourcePath, id, session = null) {
    const safeId = assertId(id);
    const variants = [
        { numbers: safeId, destination: '0' },
        { numbers: safeId, destination: 0 },
        { '.id': safeId, destination: '0' }
    ];
    let lastError = null;
    for (const body of variants) {
        try {
            await runtime.apiFetch(`${resourcePath}/move`, 'POST', body, 12000, session);
            return;
        } catch (err) {
            if (/before itself/i.test(err.message)) return;
            lastError = err;
        }
    }
    throw new Error(`انتقال ${safeId} ناموفق بود: ${lastError ? lastError.message : ''}`);
};

runtime.ensureFibTable = async function ensureFibTable(name, session = null) {
    return runtime.deviceAssignment.ensureFibTable(name, session);
};

runtime.ensurePeerDataPath = async function ensurePeerDataPath(peerName, session = null) {
    return runtime.devicePeerPath.ensurePeerDataPath(peerName, session);
};

runtime.ensureAddressPrefixes = async function ensureAddressPrefixes(listName, prefixes, comment, session = null) {
    return runtime.deviceAssignment.ensureAddressPrefixes(listName, prefixes, comment, session);
};

runtime.gameListName = function gameListName(peerName) {
    return 'game-' + peerName;
};

runtime.peerFromGameList = function peerFromGameList(list) {
    const name = String(list || '');
    if (!name.startsWith('game-')) return '';
    const peer = name.slice(5);
    return runtime.isClientRouteTarget(peer) ? peer : '';
};

runtime.ensureGamePath = function ensureGamePath(...args) { return runtime.deviceGamePath.ensureGamePath(...args); };

runtime.makeLeaseStatic = async function makeLeaseStatic(leaseId, isDynamic, session = null) {
    return runtime.deviceAssignment.makeLeaseStatic(leaseId, isDynamic, session);
};

runtime.deleteById = async function deleteById(path, id) {
    try {
        await runtime.apiFetch(`${path}/${assertId(id)}`, 'DELETE');
    } catch (err) {
        if (!/404|no such|not found/i.test(err.message)) throw err;
    }
};

runtime.matchesGatewayFlow = function matchesGatewayFlow(rule, row) {
    const source = ipOnly(row['src-address']);
    if (!isIpv4(source) || ipOnly(row['dst-address']) !== ipOnly(rule['dst-address'])) return false;
    try { return runtime.chrCidr(rule['src-address']).contains(source); }
    catch { return false; }
};

runtime.flushClientConnections = async function flushClientConnections(ip, options = {}, session = null) {
    return runtime.deviceAssignment.flushClientConnections(ip, options, session);
};

runtime.ensureOwnedRouterRow = async function ensureOwnedRouterRow(path, comment, fields, before, session = null) {
    return runtime.clientModemPath.ensureOwnedRouterRow(path, comment, fields, before, session);
};

runtime.ensureClientModemPath = async function ensureClientModemPath(list, modem, session = null) {
    return runtime.clientModemPath.ensureClientModemPath(list, modem, session);
};
}
