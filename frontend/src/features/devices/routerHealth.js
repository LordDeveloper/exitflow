/** Routing order repairs use one explicit connection for reads, writes and retries. */
export function createDeviceRouterHealth(hooks, requests) {
  const { asList, asId, assertId, normPrefix, isTrue, isInternalId, isMainTable, isPrefix, markOf } = hooks;

  async function placePolicyMangle(session = null) {
    const { apiFetch, moveItem } = requests.bind(session);
    const mangles = asList(await apiFetch('/ip/firewall/mangle'));
    const prerouting = mangles.filter(rule => rule.chain === 'prerouting' && !isTrue(rule.disabled));
    const clients = prerouting.filter(rule => String(rule['src-address-list'] || '').startsWith('mv-wg-'));
    const tunnels = prerouting.filter(rule => markOf(rule) === 'mv2tr' && !clients.some(item => item['.id'] === rule['.id']));
    if (!tunnels.length || !clients.length) return '';
    const order = mangles.map(rule => rule['.id']);
    for (const tunnel of tunnels.slice().reverse()) {
      const id = tunnel['.id'];
      if (!id) continue;
      const index = order.indexOf(id);
      const firstClient = order.findIndex(candidate => clients.some(client => client['.id'] === candidate));
      if (index > firstClient && firstClient !== -1) {
        await moveItem('/ip/firewall/mangle', id);
        order.splice(index, 1);
        order.unshift(id);
      }
    }
    const firstClient = mangles.findIndex(rule => clients.some(client => client['.id'] === rule['.id']));
    const lastTunnel = mangles.reduce((last, rule, index) => tunnels.some(tunnel => tunnel['.id'] === rule['.id']) ? index : last, -1);
    return firstClient === -1 || lastTunnel < firstClient ? '' : 'قانون MVIPs/mv2tr بالای قانون کلاینت‌های mv-wg قرار گرفت';
  }

  async function ensureRouterHealth(session = null) {
    const router = requests.bind(session);
    session = router.session;
    const { apiFetch, moveItem } = router;
    const notes = [];
    const warnings = [];
    const errors = [];
    const record = error => { router.assertCurrent(); errors.push(error.message); };
    let rules = asList(await apiFetch('/routing/rule'));
    const removed = new Set();
    for (const rule of rules.filter(row => normPrefix(row['dst-address']) === '10.0.0.0/8' && row['.id'])) {
      try { await apiFetch('/routing/rule/' + assertId(rule['.id']), 'DELETE'); removed.add(rule['.id']); }
      catch (error) { record(error); }
    }
    if (removed.size) {
      notes.push(removed.size + ' قانون dst-address=10.0.0.0/8 حذف شد');
      rules = rules.filter(rule => !removed.has(rule['.id']));
    }
    const stale = rules.filter(rule => rule['.id'] && (isInternalId(rule['routing-mark']) || isInternalId(rule.table) || isInternalId(rule['routing-table'])));
    for (const rule of stale) {
      try { await apiFetch('/routing/rule/' + assertId(rule['.id']), 'DELETE'); removed.add(rule['.id']); }
      catch (error) { record(error); }
    }
    if (stale.length) {
      notes.push(stale.length + ' قانون routing با routing-mark ناموجود حذف شد');
      rules = rules.filter(rule => !stale.some(item => item['.id'] === rule['.id']));
    }
    let lan = rules.find(rule => normPrefix(rule['dst-address']) === '192.168.0.0/16' && rule.action === 'lookup' && isMainTable(rule));
    if (!lan) {
      const existing = rules.find(rule => normPrefix(rule['dst-address']) === '192.168.0.0/16');
      if (existing?.['.id']) {
        try {
          await apiFetch('/routing/rule/' + assertId(existing['.id']), 'PATCH', { action: 'lookup', table: 'main' });
          lan = { ...existing, action: 'lookup', table: 'main' };
          notes.push('قانون 192.168.0.0/16 به lookup در main اصلاح شد');
        } catch (error) { record(error); lan = existing; }
      } else {
        try {
          const created = await apiFetch('/routing/rule', 'PUT', { 'dst-address': '192.168.0.0/16', action: 'lookup', table: 'main', comment: 'LAN lookup main' });
          const id = asId(created);
          lan = { '.id': id, 'dst-address': '192.168.0.0/16', action: 'lookup', table: 'main' };
          if (!isInternalId(id)) {
            rules = asList(await apiFetch('/routing/rule'));
            lan = rules.find(rule => normPrefix(rule['dst-address']) === '192.168.0.0/16') || lan;
          } else if (!rules.some(rule => rule['.id'] === id)) rules = rules.concat([lan]);
          notes.push('قانون 192.168.0.0/16 با lookup در main ساخته شد');
        } catch (error) {
          router.assertCurrent();
          if (/already/i.test(error.message)) {
            rules = asList(await apiFetch('/routing/rule'));
            lan = rules.find(rule => normPrefix(rule['dst-address']) === '192.168.0.0/16') || null;
          } else errors.push('ساخت قانون LAN ناموفق بود: ' + error.message);
        }
      }
    }
    // Move LAN lookup only when an earlier enabled policy can send LAN traffic into a tunnel.
    if (lan?.['.id']) {
      const index = rules.findIndex(rule => rule['.id'] === lan['.id']);
      if (index > 0 && rules.slice(0, index).some(rule => !isTrue(rule.disabled) && !isMainTable(rule))) {
        try { await moveItem('/routing/rule', lan['.id']); notes.push('قانون 192.168.0.0/16 به ابتدای routing rule منتقل شد'); }
        catch (error) { record(error); }
      }
    }
    const filters = asList(await apiFetch('/ip/firewall/filter'));
    const bypass = filters.filter(rule => /bypass fasttrack/i.test(rule.comment || ''));
    if (bypass.length && !isPrefix(filters, bypass)) {
      try {
        for (const rule of bypass.slice().reverse()) await moveItem('/ip/firewall/filter', rule['.id']);
        notes.push(bypass.length + ' قانون Bypass FastTrack به ابتدای فایروال منتقل شد');
      } catch (error) { record(error); }
    }
    try { const placed = await placePolicyMangle(session); if (placed) notes.push(placed); }
    catch (error) { record(error); }
    if (!notes.length && !warnings.length && !errors.length) notes.push('ترتیب قوانین صحیح است');
    router.assertCurrent();
    return { notes, warnings, errors };
  }
  return { ensureRouterHealth, placePolicyMangle };
}
