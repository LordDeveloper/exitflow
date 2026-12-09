import { isTrue, isIpv4, endpointParts } from '../../shared/router/utilities.js';
import { SSTP_ID } from '../sstp/constants.js';

export function initializeExitflowdiagnostics(runtime) {
window.exitflowDiagnostics = {
      pending: null,
      peers() {
          return (runtime.wgCatalog.length ? runtime.wgCatalog : runtime.wgInterfaces).map(model => {
              const endpoint = endpointParts(model.health?.endpoint || model.endpoint || '');
              return {
                  name: model.name, label: runtime.peerLabel(model),
                  endpoint: isIpv4(endpoint.ip) ? endpoint.ip : '', port: String(endpoint.port || '51820'),
                  unhealthy: Boolean(model.health && !model.health.ok), upstream: runtime.resolvedMullvadExit(model.name),
                  defaultUpstream: runtime.mullvadUpstream, isExit: runtime.isExitIfaceName(model.name)
              };
          });
      },
      startSession() {
          if (!runtime.monitoring) return null;
          const session = { base: runtime.getBaseUrl(), headers: runtime.getAuthHeaders(false) };
          const generation = runtime.clientConnectionGeneration;
          const isCurrent = () => runtime.monitoring && generation === runtime.clientConnectionGeneration
              && runtime.getBaseUrl() === session.base && runtime.getAuthHeaders(false).Authorization === session.headers.Authorization;
          const assertCurrent = () => { if (!isCurrent()) throw new Error('Router session changed.'); };
          return {
              isCurrent,
              async request(path, body, timeout = 12000, method = body ? 'POST' : 'GET') {
                  assertCurrent();
                  if (!/^\/(?:ping|tool\/traceroute|interface(?:\/wireguard\/peers)?|routing\/(?:rule|table)|ip\/(?:address|route|firewall\/(?:mangle|nat|filter|address-list)))(?:\?|\/|$)/.test(path)) {
                      throw new Error('Unsupported diagnostic endpoint.');
                  }
                  const result = await runtime.apiFetch(path, method, body, timeout, session);
                  assertCurrent();
                  return result;
              },
              clientRoute(ip) {
                  assertCurrent();
                  const lists = runtime.listsForIp(ip);
                  return { peer: lists.find(runtime.isClientRouteTarget) || '', sstp: lists.some(list => SSTP_ID.test(list)) };
              },
              localInterface(addresses, ip) {
                  assertCurrent();
                  return addresses.find(row => {
                      if (isTrue(row.disabled) || !row.interface) return false;
                      try { const cidr = runtime.chrCidr(row.address); return cidr.contains(ip) && cidr.host !== ip; }
                      catch { return false; }
                  })?.interface || '';
              },
              handshake: runtime.handshakeInfo,
              beginMutation() {
                  assertCurrent();
                  if (runtime.busy) throw new Error('Another router operation is in progress.');
                  runtime.setBusy(true);
                  return () => { if (isCurrent()) runtime.setBusy(false); };
              }
          };
      }
  };
window.openDiagModal = runtime.openDiagModal;
window.openClientPingModal = runtime.openClientPingModal;
}
