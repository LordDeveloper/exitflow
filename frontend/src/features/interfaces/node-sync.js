import { assertId } from '../../shared/router/utilities.js';
import { interfaceMetadata } from '../server-agents/routing.js';
import { matchesAgentPeer } from '../server-agents/peer-link.js';
import { parseRosDuration } from '../../shared/router/formatting.js';

export function register(runtime) {
  runtime.syncNodeWireguard = async function syncNodeWireguard(server, parentId, session, peerId) {
    const { apiFetch, apiList } = runtime.interfaceRequests(session);
    const inventory = await runtime.serverRegistry.bridge.inventory(server.id);
    runtime.assertInterfaceSession(session);
    const parent = inventory.exits.find(row => row.kind === 'interface' && row.id === parentId);
    if (!parent || parent.protocol !== 'wireguard') throw new Error('نود WireGuard در سرور پیدا نشد.');
    const children = inventory.exits.filter(row => row.kind === 'peer' && row.protocol === 'wireguard'
      && row.parent_id === parentId && (!peerId || row.id === peerId));
    if (!children.length) return;
    const [[interfaces], peers] = await Promise.all([
      runtime.readUplinks(session, { includeRoutes: false }),
      apiList(runtime.wireguardPeersPath + '?.proplist=.id,interface,endpoint-address,endpoint-port,persistent-keepalive')
    ]);
    const failures = [];
    for (const iface of interfaces) {
      const child = children.find(row => matchesAgentPeer(interfaceMetadata(iface), server, parentId, row.id));
      if (!child) continue;
      try {
        const linked = peers.filter(row => row.interface === iface.name);
        if (linked.length !== 1) throw new Error('Peer متناظر روی CHR یکتا نیست.');
        const actual = linked[0];
        const overrides = Array.isArray(child.peer_overrides) ? child.peer_overrides : null;
        const effective = (key, fallback) => overrides && !overrides.includes(key) ? fallback : child[key] ?? fallback;
        const address = effective('endpoint', parent.endpoint);
        const port = Number(effective('endpoint_port', parent.endpoint_port || parent.port));
        const keepalive = Number(effective('keepalive', parent.keepalive ?? 25));
        if (typeof address !== 'string' || !address || !Number.isInteger(port) || port < 1 || port > 65535
            || !Number.isInteger(keepalive) || keepalive < 0 || keepalive > 65535) {
          throw new Error('Endpoint یا پورت یا Keepalive در سرور نامعتبر است.');
        }
        const fields = {};
        if (actual['endpoint-address'] !== address) fields['endpoint-address'] = address;
        if (Number(actual['endpoint-port']) !== port) fields['endpoint-port'] = String(port);
        if ((parseRosDuration(actual['persistent-keepalive']) || 0) !== keepalive) {
          fields['persistent-keepalive'] = keepalive + 's';
        }
        if (Object.keys(fields).length) {
          await apiFetch(runtime.wireguardPeersPath + '/' + assertId(actual['.id']), 'PATCH', fields);
        }
      } catch (error) {
        runtime.assertInterfaceSession(session);
        failures.push(iface.name + ' · ' + error.message);
      }
    }
    if (failures.length) throw new Error(failures.join(' | '));
  };
}
