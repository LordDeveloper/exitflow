import { syncEndpointRoutes } from './endpoint-routes.js';
import { isTrue, markOf, assertId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.reconcileIfaceModems = async function reconcileIfaceModems(interfaces, {
    updateDefault = true, repairModem = null, targetName = null, egressPrepared = false, modems = runtime.ifaceModems, policy = runtime.ifaceModemPolicy
} = {}, session = runtime.interfaceToolSession(null)) {
    const { apiFetch, apiList, deleteById } = runtime.interfaceRequests(session);
    const fallback = runtime.modemByKey(modems, policy.fallback);
    if (!repairModem && updateDefault && fallback && !fallback.disabled) await runtime.ensureRouterDefaultViaModem(fallback, {}, session);
    await syncEndpointRoutes(runtime, session, modems, policy);
    const uplinks = interfaces.filter(iface => !/^mv-wg-/i.test(iface.name));
    const targeted = repairModem || targetName;
    const names = new Set(uplinks.map(iface => iface.name));
    for (const row of targeted ? [] : (policy.mine || [])) {
        const comment = String(row.comment || '');
        if (!comment.startsWith(runtime.IFACE_MODEM_PREFIX) || !row['.id']) continue;
        const ifaceName = comment.slice(runtime.IFACE_MODEM_PREFIX.length).trim().split(' ')[0];
        if (names.has(ifaceName)) continue;
        await deleteById('/ip/firewall/address-list', row['.id']);
        policy.byIface.delete(ifaceName);
    }
    const mangles = await apiList('/ip/firewall/mangle?.proplist=.id,chain,action,protocol,src-port,new-routing-mark,routing-mark,passthrough,comment,disabled,src-address,dst-address,src-address-list,dst-address-list,dst-port,out-interface,out-interface-list,connection-mark,connection-state');
    const ours = mangles.filter(rule => String(rule.comment || '').startsWith(runtime.IFACE_MODEM_RULE));
    const wanted = new Map();
    let portsChanged = false;
    for (const iface of uplinks) {
        if (targetName && iface.name !== targetName) continue;
        const { modem } = runtime.resolvedIfaceModem(iface.name, modems, policy);
        if (!modem || !iface['.id'] || (repairModem && runtime.modemKey(modem) !== runtime.modemKey(repairModem))) continue;
        let port = Number(iface['listen-port']);
        const conflict = !port || interfaces.some(other => other !== iface && Number(other['listen-port']) === port);
        if (conflict) {
            if (repairModem) throw new Error('پورت WireGuard تکراری یا نامعتبر است؛ مسیر اینترفیس قابل بازسازی نیست.');
            port = Number(runtime.availableWireGuardPort(interfaces));
            await apiFetch(runtime.wireguardPath + '/' + assertId(iface['.id']), 'PATCH', { 'listen-port': String(port) });
            iface['listen-port'] = String(port);
            portsChanged = true;
        }
        wanted.set(iface.name, { modem, port, table: runtime.modemTableName(modem.gateway) });
    }
    const natPath = '/ip/firewall/nat';
    const natPrefix = runtime.IFACE_MODEM_RULE + 'WireGuard SNAT ';
    const natRows = await apiList(natPath + '?.proplist=.id,comment');
    if (!wanted.size && !ours.length && !natRows.some(row => String(row.comment || '').startsWith(natPrefix))) return portsChanged;
    const cache = {};
    const prepared = new Set();
    for (const item of wanted.values()) {
        if (repairModem || egressPrepared || prepared.has(item.table)) continue;
        prepared.add(item.table);
        await runtime.ensureModemEgress(item.modem, cache, session);
    }
    for (const [name, item] of wanted) {
        if (item.modem.chrAddress) {
            // Different modem gateways can use the same physical port.
            // Bind the router-generated WireGuard UDP socket to the selected
            // modem address even when srcnat sees no routing mark.
            const changed = await runtime.ensureOwnedRouterRow(natPath, natPrefix + name, {
                chain: 'srcnat', action: 'src-nat', protocol: 'udp',
                'src-port': String(item.port), 'out-interface': item.modem.iface,
                'to-addresses': item.modem.chrAddress
            }, rule => rule.chain === 'srcnat' && !String(rule.comment || '').startsWith(natPrefix), session);
            if (changed) portsChanged = true;
        }
        const comment = runtime.IFACE_MODEM_RULE + name;
        const matches = ours.filter(rule => rule.comment === comment);
        const body = {
            chain: 'output',
            action: 'mark-routing',
            protocol: 'udp',
            'src-port': String(item.port),
            'new-routing-mark': item.table,
            passthrough: 'no',
            comment,
            disabled: 'no'
        };
        const current = matches.find(rule => rule.chain === 'output' && rule.action === 'mark-routing'
            && runtime.isUdpProtocol(rule.protocol) && String(rule['src-port']) === String(item.port)
            && markOf(rule) === item.table && !isTrue(rule.passthrough) && !isTrue(rule.disabled));
        const constrained = rule => ['src-address', 'dst-address', 'src-address-list', 'dst-address-list',
            'dst-port', 'out-interface', 'out-interface-list', 'connection-mark', 'connection-state'].some(key => rule[key]);
        const canonical = current && !constrained(current) ? current
            : matches.find(rule => rule['.id'] && !constrained(rule));
        if (canonical !== current || !canonical) {
            if (canonical) await apiFetch('/ip/firewall/mangle/' + assertId(canonical['.id']), 'PATCH', body);
            else await apiFetch('/ip/firewall/mangle', 'PUT', body);
            portsChanged = true;
        }
        for (const extra of matches) {
            if (extra !== canonical && extra['.id']) {
                await deleteById('/ip/firewall/mangle', extra['.id']);
                portsChanged = true;
            }
        }
    }
    for (const rule of repairModem ? [] : ours) {
        const name = String(rule.comment || '').slice(runtime.IFACE_MODEM_RULE.length);
        if ((!targetName || name === targetName || !names.has(name)) && !wanted.has(name) && rule['.id']) {
            await deleteById('/ip/firewall/mangle', rule['.id']);
            portsChanged = true;
        }
    }
    for (const row of repairModem ? [] : natRows) {
        const comment = String(row.comment || '');
        if (!comment.startsWith(natPrefix) || !row['.id']) continue;
        const name = comment.slice(natPrefix.length);
        if ((!targetName || targetName === name || !names.has(name)) && !wanted.get(name)?.modem.chrAddress) {
            await deleteById(natPath, row['.id']);
            portsChanged = true;
        }
    }
    const outputRules = async () => (await apiList('/ip/firewall/mangle?.proplist=.id,chain,action,comment,disabled'))
        .filter(rule => rule.chain === 'output' && !isTrue(rule.disabled));
    const managed = rule => String(rule.comment || '').startsWith(runtime.IFACE_MODEM_RULE);
    // A terminating output rule can prevent the modem mark from being applied.
    const blocksModemMark = rule => !managed(rule) &&
        (['mark-routing', 'accept', 'return', 'jump'].includes(rule.action) || rule.passthrough === 'no');
    const firstForeign = rules => rules.findIndex(blocksModemMark);
    if (!mangles.some(rule => rule.chain === 'output' && !isTrue(rule.disabled)
        && blocksModemMark(rule))) return portsChanged;
    const placed = await outputRules();
    const anchor = firstForeign(placed);
    if (anchor !== -1) {
        const affected = rule => managed(rule) && (!targeted || wanted.has(rule.comment.slice(runtime.IFACE_MODEM_RULE.length)));
        const later = placed.slice(anchor + 1).filter(affected);
        for (const rule of later) {
            await apiFetch('/ip/firewall/mangle/move', 'POST', {
                numbers: assertId(rule['.id']), destination: assertId(placed[anchor]['.id'])
            });
        }
        if (later.length) {
            portsChanged = true;
            const updated = await outputRules();
            const start = firstForeign(updated);
            if (start !== -1 && updated.slice(start).some(affected)) {
                throw new Error('اولویت قوانین مودم خروجی روی روتر تأیید نشد.');
            }
        }
    }
    return portsChanged;
};

runtime.applyProvisionedPeerModem = async function applyProvisionedPeerModem(name, session) {
    const policy = await runtime.readIfaceModemPolicy(session);
    const configured = policy.fallback || policy.byIface.get(name);
    let modems = runtime.ifaceModems;
    let selection = runtime.resolvedIfaceModem(name, modems, policy);
    if (!selection.modem || selection.missing) {
        modems = await runtime.readIfaceModems(session);
        selection = runtime.resolvedIfaceModem(name, modems, policy);
    }
    if (selection.missing || !selection.modem) {
        if (!configured) return;
        throw new Error('مودم خروجی Peer روی روتر پیدا نشد.');
    }
    const [interfaces] = await runtime.readUplinks(session, { includeRoutes: false });
    const iface = interfaces.find(row => row.name === name);
    if (!iface) throw new Error('اینترفیس Peer روی روتر پیدا نشد.');
    const port = iface['listen-port'];
    const portBefore = interfaces.some(row => row !== iface && Number(row['listen-port']) === Number(port)) ? '' : port;
    const changed = await runtime.reconcileIfaceModems(interfaces, { updateDefault: false, targetName: name, modems, policy }, session);
    if (changed) await runtime.restartAfterModemChange(iface, session, portBefore);
};
}
