import { modemAttachments } from './modem-status.js';
import { isTrue, isIpv4, isPrivateLan, ipOnly, normPrefix, assertId, asList, asId } from '../../shared/router/utilities.js';
import { parseRosDuration } from '../../shared/router/formatting.js';
import { createNetworkService } from './service.js';
import { formatSpeed } from '../devices/monitoring/traffic.js';

export function initializeChrdhcpstate(runtime) {
runtime.chrDhcpState = undefined;
runtime.chrDhcpBusy = false;
runtime.modemNameRows = new Map();
runtime.networkService = createNetworkService({
      live: {
          get chrDhcpState() { return runtime.chrDhcpState; },
          set chrDhcpState(value) { runtime.chrDhcpState = value; },
          get chrDhcpBusy() { return runtime.chrDhcpBusy; },
          set chrDhcpBusy(value) { runtime.chrDhcpBusy = value; },
          get modemNameRows() { return runtime.modemNameRows; },
          set modemNameRows(value) { runtime.modemNameRows = value; },
          get monitoring() { return runtime.monitoring; },
          get clientConnectionGeneration() { return runtime.clientConnectionGeneration; },
          get ifaceModems() { return runtime.ifaceModems; },
          get ifaceModemPolicy() { return runtime.ifaceModemPolicy; },
          get SPEED_GAP_MAX() { return runtime.SPEED_GAP_MAX; },
          get CLIENT_MODEM_PREFIX() { return runtime.CLIENT_MODEM_PREFIX; },
      },
      captureConnection: () => ({ base: runtime.getBaseUrl(), headers: runtime.getAuthHeaders(false), generation: runtime.clientConnectionGeneration }),
      request: (...args) => runtime.apiFetch(...args),
      hooks: {
          isTrue: (...args) => isTrue(...args),
          isIpv4: (...args) => isIpv4(...args),
          ipOnly: (...args) => ipOnly(...args),
          normPrefix: (...args) => normPrefix(...args),
          assertId: (...args) => assertId(...args),
          ifacePolicyAddress: (...args) => runtime.ifacePolicyAddress(...args),
          ensureFibTable: (...args) => runtime.ensureFibTable(...args),
          matchesGatewayFlow: (...args) => runtime.matchesGatewayFlow(...args),
          ensureOwnedRouterRow: (...args) => runtime.ensureOwnedRouterRow(...args),
          modemKey: (...args) => runtime.modemKey(...args),
          setDefaultModemFromCard: (...args) => runtime.setDefaultModemFromCard(...args),
          asList: (...args) => asList(...args),
          asId: (...args) => asId(...args),
          summarizePing: (...args) => runtime.summarizePing(...args),
          showRelayToast: (...args) => runtime.showRelayToast(...args),
          isPrivateLan: (...args) => isPrivateLan(...args),
          flushClientConnections: (...args) => runtime.flushClientConnections(...args),
          ensureClientModemPath: (...args) => runtime.ensureClientModemPath(...args),
          readUplinks: (...args) => runtime.readUplinks(...args),
          modemByKey: (...args) => runtime.modemByKey(...args),
          clearDeletedModemPolicy: async (key, session) => {
              const policy = await runtime.readIfaceModemPolicy(session);
              for (const [name, choice] of policy.byIface) {
                  if (runtime.selectedModemKey(choice) === key)
                      await runtime.writeIfaceModemEntry('iface', name, '', session);
              }
              if (policy.fallback === key) await runtime.writeIfaceModemEntry('default', '', '', session);
          },
          readIfaceModemPolicy: (...args) => runtime.readIfaceModemPolicy(...args),
          ensureModemEgress: (...args) => runtime.ensureModemEgress(...args),
          ensureRouterDefaultViaModem: (...args) => runtime.ensureRouterDefaultViaModem(...args),
          resolvedIfaceModem: (...args) => runtime.resolvedIfaceModem(...args),
          restartAfterModemChanges: (...args) => runtime.restartAfterModemChanges(...args),
          reconcileIfaceModems: (...args) => runtime.reconcileIfaceModems(...args),
          confirmPanel: (...args) => runtime.confirmPanel(...args),
          parseRosDuration: (...args) => parseRosDuration(...args),
          makeLeaseStatic: (...args) => runtime.makeLeaseStatic(...args),
          modemAttachments: (...args) => modemAttachments(runtime, ...args),
          formatSpeed: (...args) => formatSpeed(...args),
          updateModemInventory: (modems, policy) => {
              runtime.ifaceModems = modems;
              if (policy) runtime.ifaceModemPolicy = policy;
              runtime.publishInterfaces();
          },
          loadInterfacePanel: (...args) => runtime.loadInterfacePanel(...args),
          publishInterfaces: (...args) => runtime.publishInterfaces(...args),
          runInterfaceAction: (...args) => runtime.runInterfaceAction(...args),
      }
  });
}
