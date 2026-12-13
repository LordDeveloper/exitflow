import { isTrue } from '../../shared/router/utilities.js';
import { isServerNodeInterface } from '../server-agents/routing.js';

export function modemTrafficStatus(rates, down) {
    if (down) return 'unreachable';
    if (!Number.isFinite(rates?.rxSpeed) || !Number.isFinite(rates?.txSpeed)) return 'sampling';
    if (rates.rxSpeed > 0) return 'online';
    return rates.txSpeed > 0 ? 'upload-only' : 'idle';
}

export function stabilizeModemStatus(previous, candidate, now) {
    const status = previous?.status ?? 'sampling';
    if (candidate === 'sampling' || candidate === status) return { status };
    if (status === 'sampling') return { status: candidate };
    const since = previous?.candidate === candidate ? previous.since : now;
    if (now - since >= 15_000) return { status: candidate };
    return { status, candidate, since };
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
    for (const [name, key] of modemByInterface) {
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
