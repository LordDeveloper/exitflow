import { isTrue } from '../../shared/router/utilities.js';
import { isServerNodeInterface } from '../server-agents/routing.js';

export function modemTrafficStatus(rates, down) {
    if (down) return 'unreachable';
    if (!Number.isFinite(rates?.rxSpeed) || !Number.isFinite(rates?.txSpeed)) return 'sampling';
    if (rates.rxSpeed > 0) return 'online';
    return rates.txSpeed > 0 ? 'upload-only' : 'unreachable';
}

export function modemAttachments(runtime, modems, defaultModem, dhcpModem, lan) {
    const groups = new Map(modems.map(modem => [runtime.modemKey(modem), { clients: [], interfaces: [] }]));
    const fallback = defaultModem ? runtime.modemKey(defaultModem) : '';
    const wireguard = new Map((runtime.interfaceRows || []).filter(row => row.name && !isTrue(row.disabled)
        && !isServerNodeInterface(row)).map(row => [row.name, row]));
    const relays = runtime.relayServices?.state.policy.byIface;
    const modemByInterface = new Map();
    for (const name of wireguard.keys()) {
        const uplink = /^mv-wg-/i.test(name) ? relays?.get(name) || runtime.mullvadUpstream : '';
        const path = wireguard.has(uplink) ? uplink : name;
        const { modem } = runtime.resolvedIfaceModem(path, modems);
        modemByInterface.set(name, modem ? runtime.modemKey(modem) : fallback);
    }
    const sstp = runtime.sstpService?.state.sstpInterfaces || new Map();
    for (const [id, config] of sstp) {
        if (isTrue(config.row.disabled)) continue;
        const key = config.modem ?? (config.gateway && config.uplink ? config.gateway + '%' + config.uplink : '');
        modemByInterface.set(id, key || fallback);
    }
    for (const [id, key] of modemByInterface) {
        const name = sstp.get(id)?.row.name || id;
        groups.get(key)?.interfaces.push(name);
    }
    for (const client of runtime.latestClientRows || []) {
        if (client.offline) continue;
        const route = runtime.clientRouteKey(client);
        let key = runtime.clientModemKey(route) || modemByInterface.get(route);
        if (!route) {
            const modem = (lan?.contains(client.ip) && dhcpModem) || runtime.modemForClient(client.ip, client.dhcpServer);
            key = modem ? runtime.modemKey(modem) : fallback;
        }
        groups.get(key)?.clients.push({ ip: client.ip, name: runtime.clientDisplayName(client) || client.ip });
    }
    return groups;
}
