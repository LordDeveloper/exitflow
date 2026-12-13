import { createCredentialService } from '../credentials/service.js';
import { createRelayReconciliation } from './reconciliation.js';
import { createRelaySessionFactory } from './session.js';
import { createRelaySnapshot } from './snapshot.js';
import { createRelayState, endpointTag, exitTable, ipOnly, readExitPolicy, truth } from './state.js';

export function createRelayRuntime(hooks) {
  const store = createRelayState({ isListed: hooks.isListed, toast: hooks.toast, forget: hooks.forget });
  const startSession = createRelaySessionFactory(hooks);
  const credentials = createCredentialService({ dashboard: hooks.dashboard, startSession, id: hooks.id, confirm: hooks.confirm, refresh: hooks.refresh });
  const reconciliation = createRelayReconciliation(store, startSession, {
    id: hooks.id, asId: hooks.asId, policyAddress: hooks.policyAddress, availablePort: hooks.availablePort,
    prefix: hooks.prefix, busy: hooks.busy, upstream: () => hooks.context().upstream,
  });
  const metrics = createRelaySnapshot(store, hooks);
  let operation = null;
  const publish = () => hooks.emit('exitflow:relays-update', metrics.snapshot());
  function begin(session) {
    session.check();
    if (hooks.busy()) throw new Error('عملیات دیگری روی روتر در حال اجراست.');
    const token = {};
    operation = token; hooks.setBusy(true); publish();
    return () => { if (operation === token) { operation = null; hooks.setBusy(false); publish(); } };
  }
  async function loadInstalled(connection = null) {
    const session = startSession(connection);
    if (!session) { store.state.installed = null; return; }
    const [rows, peers] = await Promise.all([
      session.read('/interface/wireguard?.proplist=.id,name,disabled'),
      session.read('/interface/wireguard/peers?.proplist=.id,interface,endpoint-address,public-key'),
    ]);
    session.check(); store.sync(rows, peers);
  }
  async function refresh(session) {
    session.check();
    const [rows, peers, policies] = await Promise.all([
      session.read('/interface/wireguard?.proplist=.id,name,disabled'),
      session.read('/interface/wireguard/peers?.proplist=.id,interface,endpoint-address,public-key'),
      session.read('/ip/firewall/address-list?list=ef-mv-exits'),
    ]);
    session.check(); store.sync(rows, peers); store.state.policy = readExitPolicy(policies); store.state.signature = '';
    publish(); hooks.emit('exitflow:credentials-refresh');
    await hooks.refresh(); session.check();
  }
  async function test(session, name, traffic = false, endpoint = '') {
    session.check();
    const iface = store.state.installed?.get(name.startsWith('mv-wg-') ? name.slice(6) : name);
    const target = traffic ? '1.1.1.1' : endpoint || ipOnly(iface?.peer?.['current-endpoint-address'] || iface?.peer?.['endpoint-address']);
    if (!target) throw new Error('آدرس مقصد پینگ در دسترس نیست.');
    if (hooks.targetBusy(target)) throw new Error('تست دیگری به همین مقصد در حال اجراست.');
    const before = traffic ? (await session.read('/interface?.proplist=name,rx-byte,tx-byte')).find(row => row.name === name) : null;
    const tests = traffic ? hooks.context().traffic : hooks.context().pings;
    const pending = { state: 'running', running: traffic, target, endpoint: !traffic };
    tests.set(name, pending); publish();
    try {
      const rows = await session.request('/ping', 'POST', { address: target, interface: name, count: traffic ? '5' : '1', ...(traffic ? { size: '1200' } : {}) }, 25000);
      const summary = hooks.summarizePing(rows);
      let text = summary.received ? `مسیر به ${target} باز است · ${summary.received} از ${summary.sent} جواب` : `رلهٔ ${target} به پینگ پاسخ نداد`;
      if (traffic) {
        const after = (await session.read('/interface?.proplist=name,rx-byte,tx-byte')).find(row => row.name === name);
        text = `${summary.received} پاسخ · ارسال ${hooks.bytes(Math.max(0, Number(after?.['tx-byte']) - Number(before?.['tx-byte'])))} · دریافت ${hooks.bytes(Math.max(0, Number(after?.['rx-byte']) - Number(before?.['rx-byte'])))} روی اینترفیس`;
      }
      session.check();
      const result = { state: summary.received ? 'ok' : 'fail', endpoint: !traffic, checkedAt: Date.now(), avg: summary.avg, text };
      if (tests.get(name) === pending) { tests.set(name, result); if (!traffic) hooks.rememberPing(name, result); publish(); }
      return text;
    } catch (error) {
      if (session.isCurrent() && tests.get(name) === pending) { tests.set(name, { state: 'error', text: error.message }); publish(); }
      throw error;
    }
  }
  async function provision(session, name) {
    session.check();
    const { usage } = await credentials.loadUsage(session, true);
    session.check();
    const result = await hooks.dashboard('provision', { name, usage });
    try { session.check(); return result; }
    catch (error) { delete result.key; throw error; }
  }
  async function run(action) {
    if (hooks.busy()) return;
    const session = startSession();
    if (!session) return;
    const release = begin(session);
    hooks.emit('exitflow:relays-status', { message: 'در حال انجام…' });
    try { const text = await action(session.connection); session.check(); hooks.emit('exitflow:relays-status', { message: text || 'انجام شد' }); }
    catch (error) { if (session.isCurrent()) hooks.emit('exitflow:relays-status', { message: error.message }); }
    finally { release(); }
  }
  const bridge = {
    snapshot: metrics.snapshot,
    async catalog() {
      const rows = await hooks.dashboard('relays');
      if (!Array.isArray(rows)) throw new Error('Invalid relay catalog response.');
      store.state.catalog = rows.map(({ name, city, country, ip, publicKey, active }) => ({ name, city, country, ip, publicKey, active }));
      return store.state.catalog;
    },
    confirm: hooks.confirm, diagnose: hooks.diagnose, toast: hooks.toast,
    startSession() {
      const session = startSession();
      if (!session) return null;
      return {
        isCurrent: session.isCurrent, request: session.request, upstream: hooks.context().upstream,
        policyAddress: hooks.policyAddress, exitTable,
        begin: () => begin(session), provision: name => provision(session, name),
        test: (name, traffic, endpoint) => test(session, name, traffic, endpoint), refresh: () => refresh(session),
      };
    },
  };
  return {
    state: store.state, bridge, credentials, startSession, publish, loadInstalled, sync: store.sync, run,
    snapshot: metrics.snapshot, latest: metrics.latest, health: metrics.health,
    reset: () => { store.reset(); publish(); },
    resolved: name => store.resolved(name, hooks.context().upstream),
    exitNote: name => store.note(name, hooks.context().upstream),
    plan: rows => store.plan(rows, hooks.context().upstream), reconcile: reconciliation.reconcile, writePolicy: reconciliation.writePolicy, flush: reconciliation.flush,
    loadPanel: async () => { publish(); hooks.emit('exitflow:relays-load'); if (hooks.monitoring() && !store.state.installed) await run(loadInstalled); },
    isDirectEndpointRoute: route => Boolean(route && route['routing-table'] === 'main' && !truth(route.disabled) && String(route['dst-address'] || '').endsWith('/32') && (String(route.comment || '').startsWith(endpointTag) || /^Mullvad endpoint via (exit|totr)$/i.test(String(route.comment || '')))),
  };
}
