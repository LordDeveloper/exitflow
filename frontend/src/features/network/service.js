import { createDiscovery } from './discovery.js';
import { createLan } from './lan.js';
import { createLeases } from './leases.js';
import { createProbe } from './probe.js';
import { createRouting } from './routing.js';
import { createRuntime } from './runtime.js';

const factories = [createDiscovery, createLan, createLeases, createProbe, createRouting, createRuntime];
const localCalls = new Set([
  'sameHost', 'gatewayInArp', 'isMainDefault', 'modemMissNote', 'chrIpNumber', 'chrFormatIp', 'chrCidr',
  'chrPoolRanges', 'chrPoolSize', 'poolInsideCidr', 'parseRouteGateway', 'discoverModems', 'modemServerName',
  'modemNameKey', 'modemDefaultName', 'modemDisplayName', 'modemTableName', 'serverPool', 'serverOutsideModem',
  'serverForModem', 'allocateChrPool', 'reservedModemIps', 'lanAddressRow', 'lanServer', 'lanCidrOf',
  'egressModemFor', 'modemPortName', 'sharedClientPort', 'visibleClientPort', 'routeGatewayIp', 'modemRecord',
  'isDashboardAddress', 'dashboardHost', 'isRouterDisconnect', 'moveAccessPortSource', 'releaseClientPortSource',
  'poolOutsideModems', 'serverOutsideModems', 'pickFreshChrAddress', 'dhcpResetSource', 'stickyLeaseSource',
  'pinLanLeasesSource', 'leaseIdOrder', 'hostInterfaces', 'clientInterfaces', 'pingAnswered', 'staticModemAddress',
  'pickProbeAddress', 'sameCidrAddress', 'protectsDashboard', 'networkLanPreview', 'sampleModemConnections',
  'paintModemSpeeds', 'showDhcpToast', 'setChrDhcpStatus', 'setNetworkStatus', 'getNetworkSnapshot', 'modemTraffic',
  'publishNetwork', 'renderChrDhcp',
]);

// Every nested service receives the same context. No shared transport is rebound.
export function createNetworkService({ live, captureConnection, request, hooks }) {
  const store = {
    networkStatus: '', networkModemStatus: '', networkAddStatus: '', networkOperation: null,
    networkGeneration: live.clientConnectionGeneration, networkLanSnapshot: null,
    activeModemPingSources: new Set(), modemStatuses: new Map(),
  };
  for (const name of ['chrDhcpState', 'chrDhcpBusy', 'modemNameRows', 'modemPortRates', 'modemConnectionRates', 'modemConnectionSample']) {
    Object.defineProperty(store, name, { get: () => live[name], set: value => { live[name] = value; } });
  }

  function capture(provided = null) {
    if (provided?.connection) provided = provided.connection;
    const connection = provided || (live.monitoring ? captureConnection() : { base: '', headers: {}, generation: live.clientConnectionGeneration });
    const isCurrent = () => {
      if (!live.monitoring || connection.generation !== live.clientConnectionGeneration) return false;
      const current = captureConnection();
      return current.base === connection.base && current.headers.Authorization === connection.headers.Authorization;
    };
    const assertCurrent = () => { if (!isCurrent()) throw new Error('Router session changed.'); };
    const send = async (path, method = 'GET', body = null, timeout = 12000) => {
      assertCurrent();
      const result = await request(path, method, body, timeout, connection);
      assertCurrent();
      return result;
    };
    const remove = async (path, id) => {
      try { return await send(path + '/' + hooks.assertId(id), 'DELETE'); }
      catch (error) { if (!/404|no such|not found/i.test(error.message)) throw error; }
    };
    const list = async path => {
      try { return hooks.asList(await send(path)); }
      catch (error) {
        if (!String(path).includes('?.proplist=') || !/400|404|unknown/i.test(error.message)) throw error;
        return hooks.asList(await send(String(path).split('?')[0]));
      }
    };
    return {
      connection, isCurrent, assertCurrent, request: send,
      list,
      remove,
      cleanup: (path, method = 'GET', body = null, timeout = 12000) => request(path, method, body, timeout, connection),
    };
  }

  function context(provided = null, cleanup = false) {
    const session = capture(provided);
    const implementations = {};
    const ctx = {
      ...hooks, live, store, connection: session.connection,
      captureNetworkSession: () => session,
      getBaseUrl: () => session.connection.base,
      getAuthHeaders: () => session.connection.headers,
      apiFetch: cleanup ? session.cleanup : session.request,
      apiList: cleanup ? async path => hooks.asList(await session.cleanup(path)) : session.list,
      deleteById: cleanup ? (path, id) => session.cleanup(path + '/' + hooks.assertId(id), 'DELETE') : session.remove,
      cleanupContext: () => context(session.connection, true),
    };
    const pinned = {
      ensureOwnedRouterRow: 4, ensureFibTable: 1,
      flushClientConnections: 2, ensureClientModemPath: 2, makeLeaseStatic: 2,
      setDefaultModemFromCard: 1, readUplinks: 0, readIfaceModemPolicy: 0,
      ensureModemEgress: 2, ensureRouterDefaultViaModem: 2, reconcileIfaceModems: 2,
      loadInterfacePanel: 1, restartAfterModemChanges: 1,
    };
    for (const [name, position] of Object.entries(pinned)) {
      ctx[name] = async (...args) => {
        session.assertCurrent();
        while (args.length < position) args.push(undefined);
        args[position] = session.connection;
        const result = await hooks[name](...args);
        session.assertCurrent();
        return result;
      };
    }
    ctx.confirmPanel = async (...args) => {
      session.assertCurrent();
      const accepted = await hooks.confirmPanel(...args);
      session.assertCurrent();
      return accepted;
    };
    ctx.showRelayToast = (...args) => { if (session.isCurrent()) hooks.showRelayToast(...args); };
    ctx.deleteTrackedConnections = async connections => {
      let next = 0;
      let removed = 0;
      await Promise.all(Array.from({ length: Math.min(6, connections.length) }, async () => {
        while (next < connections.length) {
          const row = connections[next++];
          try { await session.remove('/ip/firewall/connection', row['.id']); removed += 1; }
          catch { /* Connections can disappear before deletion. */ }
        }
      }));
      session.assertCurrent();
      return removed;
    };
    // Bind cross-module calls before constructing factories, without capturing an ambient session.
    const dispatch = new Proxy(ctx, {
      get(target, name) {
        if (name in target) return target[name];
        return (...args) => implementations[name](...args);
      },
    });
    for (const factory of factories) Object.assign(implementations, factory(dispatch));
    Object.assign(ctx, implementations);
    return ctx;
  }

  let localContext;
  let localGeneration;
  let localMonitoring;
  function call(name, args = [], connection = null) {
    const last = args[args.length - 1];
    if (!connection && last && typeof last === 'object' && ((last.base && last.headers) || last.connection)) {
      connection = args.pop();
    }
    if (!connection && localCalls.has(name)) {
      if (!localContext || localGeneration !== live.clientConnectionGeneration || localMonitoring !== live.monitoring) {
        localContext = context();
        localGeneration = live.clientConnectionGeneration;
        localMonitoring = live.monitoring;
      }
      return localContext[name](...args);
    }
    return context(connection)[name](...args);
  }

  const bridge = {
    getSnapshot: () => call('getNetworkSnapshot'),
    diagnostic: (...args) => call('runModemDiagnostic', args),
    preview: (...args) => call('networkLanPreview', args),
    action: (...args) => call('networkAction', args),
  };
  window.exitflowNetwork = bridge;
  window.addEventListener('exitflow:session-state', () => {
    if (store.networkGeneration !== live.clientConnectionGeneration || !live.monitoring) {
      store.networkGeneration = live.clientConnectionGeneration;
      store.chrDhcpState = null;
      store.networkStatus = store.networkModemStatus = store.networkAddStatus = '';
    }
    call('publishNetwork');
  });
  return { call, capture, bridge };
}
