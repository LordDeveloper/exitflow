import { asList } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.interfaceToolSession = function interfaceToolSession(iface) {
    return { iface, base: runtime.getBaseUrl(), headers: runtime.getAuthHeaders(false), generation: runtime.clientConnectionGeneration };
};

runtime.interfaceToolConnected = function interfaceToolConnected(session) {
    return runtime.interfaceRequestService.current(session);
};

runtime.readToolInterface = async function readToolInterface(session) {
    if (!runtime.interfaceToolConnected(session)) throw new Error('اتصال به روتر تغییر کرد.');
    const rows = asList(await runtime.apiFetch(runtime.wireguardPath + '?.proplist=.id,name,mtu,disabled,comment',
        'GET', null, 8000, session));
    const iface = rows.find(row => row['.id'] === session.iface['.id'] && row.name === session.iface.name);
    if (!iface) throw new Error('اینترفیس تغییر کرده است. فهرست را دوباره باز کنید.');
    return iface;
};

runtime.pingToolInterface = async function pingToolInterface(session, address, fields = {}) {
    if (!runtime.interfaceToolConnected(session)) throw new Error('اتصال به روتر تغییر کرد.');
    await runtime.prepareRouterChecks?.();
    if (!runtime.interfaceToolConnected(session)) throw new Error('اتصال به روتر تغییر کرد.');
    return runtime.apiFetch('/ping', 'POST', { address, interface: session.iface.name, count: '1', ...fields }, 6500, session);
};

runtime.readInterfaceDraft = async function readInterfaceDraft(target, session) {
    return runtime.interfaceEditorService.readInterfaceDraft(target, session);
};

runtime.saveInterfaceDraft = async function saveInterfaceDraft(input, target, session) {
    return runtime.interfaceEditorService.saveInterfaceDraft(input, target, session);
};

runtime.assertInterfaceSession = function assertInterfaceSession(session) {
    runtime.interfaceRequestService.assertCurrent(session);
};

runtime.importInterfaceFiles = async function importInterfaceFiles(files, singleName, keepalive, progress, session) {
    return runtime.interfaceEditorService.importInterfaceFiles(files, singleName, keepalive, progress, session);
};
}
