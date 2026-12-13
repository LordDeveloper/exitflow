import { exitChoice, exitTable, ipOnly, ipv4, parseExitComment, policyList, policyTag, truth } from './state.js';

const ruleTag = 'Exitflow mullvad exit: ';
const viaTag = 'Exitflow mullvad exit via ';
const tableTag = 'Exitflow mullvad exit table: ';

export function createRelayReconciliation(store, startSession, hooks) {
  const state = store.state;
  function context(connection) {
    const session = startSession(connection);
    if (!session) throw new Error('ابتدا به روتر متصل شوید.');
    const list = session.read;
    const write = session.request;
    const remove = (path, row) => write(path + '/' + hooks.id(row['.id']), 'DELETE');
    async function move(path, row) {
      let failure;
      for (const body of [{ numbers: hooks.id(row['.id']), destination: '0' }, { numbers: hooks.id(row['.id']), destination: 0 }, { '.id': hooks.id(row['.id']), destination: '0' }]) {
        try { await write(path + '/move', 'POST', body); return; }
        catch (error) { session.check(); if (/before itself/i.test(error.message)) return; failure = error; }
      }
      throw failure;
    }
    return { session, list, write, remove, move };
  }
  async function writePolicy(name, uplink, connection = null) {
    const { session, write, remove } = context(connection);
    const row = state.policy.mine.find(item => parseExitComment(item.comment)?.name === name);
    if (!uplink) {
      if (row?.['.id']) await remove('/ip/firewall/address-list', row);
      session.check();
      state.policy.mine = state.policy.mine.filter(item => item !== row);
      return;
    }
    if (!state.uplinks.includes(uplink)) throw new Error('این خروجی الان در دسترس نیست.');
    const body = { list: policyList, address: hooks.policyAddress(name), comment: policyTag + name + ' ' + uplink, disabled: 'yes' };
    if (!row) {
      const result = await write('/ip/firewall/address-list', 'PUT', body);
      session.check();
      state.policy.mine.push({ ...body, '.id': hooks.asId(result) || '' });
    } else {
      await write('/ip/firewall/address-list/' + hooks.id(row['.id']), 'PATCH', body);
      session.check(); row.comment = body.comment;
    }
  }
  async function reconcile(rows, options = {}, connection = null) {
    const session = startSession(connection);
    if (!session) return;
    if (state.pendingReconcile) {
      if (options.quiet) return;
      await state.pendingReconcile.catch(() => undefined);
      session.check();
    }
    if (options.quiet && hooks.busy()) return;
    const operation = run(rows, options, session);
    state.pendingReconcile = operation;
    try { await operation; }
    finally { if (state.pendingReconcile === operation) state.pendingReconcile = null; }
  }
  async function run(rows, options, session) {
    const { list, write, remove, move } = context(session.connection);
    try {
      const interfaces = rows || await list('/interface/wireguard?.proplist=.id,name,listen-port,disabled');
      const preview = store.plan(interfaces, options.upstream ?? hooks.upstream());
      if (preview.portFix) for (const row of interfaces) {
        if (!preview.wanted.has(row.name) || !row['.id']) continue;
        const port = Number(row['listen-port']);
        if (port && !interfaces.some(other => other !== row && Number(other['listen-port']) === port)) continue;
        const next = hooks.availablePort(interfaces);
        await write('/interface/wireguard/' + hooks.id(row['.id']), 'PATCH', { 'listen-port': String(next) });
        row['listen-port'] = String(next);
      }
      const plan = store.plan(interfaces, options.upstream ?? hooks.upstream());
      if (!plan.portFix && plan.signature === state.signature && options.quiet) { state.failedAt = 0; return; }
      const prepared = new Set();
      for (const item of plan.wanted.values()) {
        if (prepared.has(item.uplink)) continue;
        prepared.add(item.uplink);
        const table = exitTable(item.uplink);
        const existing = (await list('/routing/table?.proplist=.id,name,fib')).find(row => row.name === table);
        if (!existing) await write('/routing/table', 'PUT', { name: table, fib: 'yes' });
        else if (!truth(existing.fib)) await write('/routing/table/' + hooks.id(existing['.id']), 'PATCH', { fib: 'yes' });
        const routes = await list('/ip/route?.proplist=.id,dst-address,routing-table,gateway,disabled,dynamic,comment');
        const route = routes.find(row => row['routing-table'] === table && hooks.prefix(row['dst-address']) === '0.0.0.0/0' && !truth(row.dynamic));
        const routeBody = { gateway: item.uplink, disabled: 'no', comment: viaTag + item.uplink };
        if (!route) await write('/ip/route', 'PUT', { ...routeBody, 'dst-address': '0.0.0.0/0', 'routing-table': table });
        else if (route.gateway !== item.uplink || truth(route.disabled) || route.comment !== routeBody.comment) await write('/ip/route/' + hooks.id(route['.id']), 'PATCH', routeBody);
        const rules = await list('/routing/rule?.proplist=.id,action,table,routing-table,routing-mark,dst-address,comment,disabled');
        const rule = rules.find(row => !row['dst-address'] && row['routing-mark'] === table && (row.table || row['routing-table']) === table);
        const ruleBody = { action: 'lookup-only-in-table', table, 'routing-mark': table, comment: tableTag + table, disabled: 'no' };
        if (!rule) await write('/routing/rule', 'PUT', ruleBody);
        else if (rule.action !== ruleBody.action || truth(rule.disabled) || rule.comment !== ruleBody.comment) await write('/routing/rule/' + hooks.id(rule['.id']), 'PATCH', ruleBody);
        const nats = await list('/ip/firewall/nat?.proplist=.id,chain,action,out-interface,disabled,src-address,dst-address,src-address-list,dst-address-list');
        if (!nats.some(row => row.chain === 'srcnat' && row.action === 'masquerade' && row['out-interface'] === item.uplink && !truth(row.disabled) && !['src-address', 'dst-address', 'src-address-list', 'dst-address-list'].some(key => row[key]))) await write('/ip/firewall/nat', 'PUT', { chain: 'srcnat', action: 'masquerade', 'out-interface': item.uplink, comment: 'Exitflow Mullvad uplink' });
      }
      const mangles = await list('/ip/firewall/mangle?.proplist=.id,chain,action,protocol,src-port,new-routing-mark,routing-mark,passthrough,comment,disabled');
      const ours = mangles.filter(row => String(row.comment || '').startsWith(ruleTag));
      for (const [name, item] of plan.wanted) {
        const comment = ruleTag + name;
        const table = exitTable(item.uplink);
        const matches = ours.filter(row => row.comment === comment);
        const current = matches.find(row => row.chain === 'output' && row.action === 'mark-routing' && ['udp', '17'].includes(String(row.protocol).toLowerCase()) && String(row['src-port']) === String(item.port) && (row['new-routing-mark'] || row['routing-mark']) === table && !truth(row.passthrough) && !truth(row.disabled));
        const keeper = current || matches.find(row => row['.id']);
        for (const extra of matches) if (extra !== keeper && extra['.id']) await remove('/ip/firewall/mangle', extra);
        if (current || !item.port) continue;
        const body = { chain: 'output', action: 'mark-routing', protocol: 'udp', 'src-port': String(item.port), 'new-routing-mark': table, passthrough: 'no', comment, disabled: 'no' };
        await write(keeper ? '/ip/firewall/mangle/' + hooks.id(keeper['.id']) : '/ip/firewall/mangle', keeper ? 'PATCH' : 'PUT', body);
      }
      for (const row of ours) if (!plan.wanted.has(String(row.comment).slice(ruleTag.length)) && row['.id']) await remove('/ip/firewall/mangle', row);
      const placed = await list('/ip/firewall/mangle?.proplist=.id,chain,dst-address-list,comment');
      const block = placed.findIndex(row => row.chain === 'output' && row['dst-address-list'] === 'MVIPs');
      if (block >= 0) for (const row of placed.filter((row, index) => index > block && String(row.comment || '').startsWith(ruleTag)).reverse()) if (row['.id']) await move('/ip/firewall/mangle', row);
      for (let pass = 0; pass < 8; pass++) {
        const rules = await list('/routing/rule?.proplist=.id,dst-address,routing-mark,table,routing-table,comment,disabled');
        const blockAt = rules.findIndex(row => (row.table || row['routing-table']) === 'mv2tr' && row['dst-address'] && !row['routing-mark'] && !truth(row.disabled));
        const late = rules.filter((row, index) => blockAt >= 0 && index > blockAt && String(row.comment || '').startsWith(tableTag)).pop();
        if (!late?.['.id']) break;
        await move('/routing/rule', late);
      }
      const keep = new Set([...[...state.policy.byIface.values()].map(exitChoice), ...[...plan.wanted.values()].map(item => item.uplink)].map(exitTable));
      const [routes, rules, tables] = await Promise.all([list('/ip/route?.proplist=.id,routing-table,dynamic,comment'), list('/routing/rule?.proplist=.id,comment,table,routing-table'), list('/routing/table?.proplist=.id,name')]);
      const drop = new Set();
      for (const row of routes) if (!truth(row.dynamic) && String(row.comment || '').startsWith(viaTag) && !keep.has(row['routing-table'])) { if (row['.id']) await remove('/ip/route', row); drop.add(row['routing-table']); }
      for (const row of rules) {
        const table = row.table || row['routing-table'] || '';
        if (String(row.comment || '').startsWith(tableTag) && !keep.has(table)) { if (row['.id']) await remove('/routing/rule', row); drop.add(table); }
      }
      for (const row of tables) if (drop.has(row.name) && !keep.has(row.name) && row['.id']) await remove('/routing/table', row);
      session.check(); state.signature = plan.signature; state.failedAt = 0;
    } catch (error) {
      if (session.isCurrent()) { state.signature = ''; state.failedAt = Date.now(); }
      if (!options.quiet) throw error;
    }
  }
  async function flush(name, connection = null) {
    const { session, list, remove } = context(connection);
    const peers = await list('/interface/wireguard/peers?.proplist=interface,endpoint-address,current-endpoint-address');
    const ips = new Set(peers.filter(row => row.interface === name).flatMap(row => [row['endpoint-address'], row['current-endpoint-address']]).map(ipOnly).filter(ipv4));
    if (!ips.size) return;
    const rows = (await list('/ip/firewall/connection?.proplist=.id,dst-address')).filter(row => row['.id'] && ips.has(ipOnly(row['dst-address'])));
    for (let start = 0; start < rows.length; start += 8) await Promise.all(rows.slice(start, start + 8).map(row => remove('/ip/firewall/connection', row).catch(() => session.check())));
  }
  return { reconcile, writePolicy, flush };
}
