import { isTrue, normPrefix } from '../../shared/router/utilities.js';
import { isNodeOnlyPeer, isServerNodeInterface } from '../server-agents/routing.js';

export function register(runtime) {
runtime.isMullvadDefaultRoute = function isMullvadDefaultRoute(route) {
    return route['routing-table'] === 'mv2tr' && normPrefix(route['dst-address']) === '0.0.0.0/0'
        && !isTrue(route.dynamic);
};

runtime.getMullvadUpstream = function getMullvadUpstream(interfaces, routes) {
    const enabledDefaults = routes.filter(route => runtime.isMullvadDefaultRoute(route) && !isTrue(route.disabled));
    const saved = enabledDefaults.find(route => route.comment === runtime.upstreamRouteTag
        && !/^mv-wg-/i.test(route.gateway || '')
        && !interfaces.some(iface => iface.name === route.gateway && (isNodeOnlyPeer(iface) || isServerNodeInterface(iface))));
    const isWireGuardGateway = route => interfaces.some(iface => iface.name === route.gateway
        && !/^mv-wg-/i.test(iface.name) && !isNodeOnlyPeer(iface) && !isServerNodeInterface(iface));
    const current = saved || routes.find(route => runtime.isDirectMullvadEndpointRoute(route) && isWireGuardGateway(route))
        || enabledDefaults.find(isWireGuardGateway);
    return current?.gateway || '';
};

runtime.readUplinks = async function readUplinks(session = runtime.interfaceToolSession(null), { includeRoutes = true } = {}) {
    const { apiList } = runtime.interfaceRequests(session);
    return Promise.all([
        apiList(runtime.wireguardPath + '?.proplist=.id,name,comment,disabled,running,listen-port,mtu'),
        includeRoutes ? apiList(runtime.uplinkRoutePath + runtime.uplinkRoutesQuery) : []
    ]);
};

runtime.resolvedMullvadExit = function resolvedMullvadExit(...args) { return runtime.relayServices.resolved(...args); };
}
