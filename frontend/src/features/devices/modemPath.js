export function clientModemTable(key, gateway) {
  let hash = 2166136261;
  for (const char of key) hash = Math.imul(hash ^ char.charCodeAt(0), 16777619);
  return 'ef-cm-' + gateway.replaceAll('.', '-') + '-' + (hash >>> 0).toString(16);
}

export function createClientModemPath(hooks, requests, assignment) {
  async function ensureOwnedRouterRow(path, comment, fields, before, session) {
    const { apiFetch, apiList } = requests.bind(session);
    const body = { ...fields, comment, disabled: 'no' };
    let rows = await apiList(path);
    const row = rows.find(item => item.comment === comment && item['.id']);
    const changed = !row || hooks.isTrue(row.disabled) || Object.entries(fields).some(([field, value]) => {
      if (field === 'passthrough') return row[field] == null || hooks.isTrue(row[field]) !== hooks.isTrue(value);
      if (field === 'dst-address' || field === 'src-address') {
        const prefix = address => hooks.normPrefix(address).replace(/\/32$/, '');
        return prefix(row[field]) !== prefix(value);
      }
      return String(row[field] ?? '') !== String(value);
    });
    if (!row) await apiFetch(path, 'PUT', body);
    else if (changed) await apiFetch(path + '/' + hooks.assertId(row['.id']), 'PATCH', body);
    if (!before) return changed;
    if (changed) rows = await apiList(path);
    const index = rows.findIndex(item => item.comment === comment && item['.id'] && !hooks.isTrue(item.disabled));
    if (index < 0) throw new Error('قانون مودم روی CHR تأیید نشد.');
    const anchor = rows.findIndex((item, position) => position !== index && !hooks.isTrue(item.disabled) && before(item));
    if (anchor < 0 || index < anchor) return changed;
    await apiFetch(path + '/move', 'POST', { numbers: hooks.assertId(rows[index]['.id']), destination: hooks.assertId(rows[anchor]['.id']) });
    rows = await apiList(path);
    const placed = rows.findIndex(item => item.comment === comment && !hooks.isTrue(item.disabled));
    if (placed < 0 || rows.slice(0, placed).some(item => !hooks.isTrue(item.disabled) && before(item))) {
      throw new Error('اولویت قانون مودم روی CHR تأیید نشد.');
    }
    return true;
  }

  async function ensureClientModemPath(list, modem, session) {
    const router = requests.bind(session);
    session = router.session;
    const key = hooks.modemKey(modem);
    const table = clientModemTable(key, modem.gateway);
    await assignment.ensureFibTable(table, session);
    const { lanList, lanPrefixes, gatewayTag } = hooks.config();
    await assignment.ensureAddressPrefixes(lanList, lanPrefixes, 'Exitflow game lan', session);
    const ensure = (path, part, fields, before) => ensureOwnedRouterRow(path, 'Exitflow client modem ' + part + ' ' + key, fields, before, session);
    await ensure('/ip/route', 'route', { 'dst-address': '0.0.0.0/0', gateway: modem.gateway + '%' + modem.iface, 'routing-table': table });
    const routes = await router.apiList('/ip/route?.proplist=.id,comment,routing-table,active,disabled,immediate-gw');
    const installed = routes.find(row => row.comment === 'Exitflow client modem route ' + key && row['routing-table'] === table && !hooks.isTrue(row.disabled));
    const nextHop = installed?.['immediate-gw'] && hooks.parseRouteGateway(installed);
    if (!installed || (installed.active != null && !hooks.isTrue(installed.active))
      || (nextHop && (nextHop.gateway !== modem.gateway || (nextHop.iface && nextHop.iface !== modem.iface)))) {
      throw new Error('مسیر مودم ' + modem.gateway + ' از اینترفیس ' + modem.iface + ' روی CHR فعال نیست.');
    }
    await ensure('/routing/rule', 'lookup', { 'routing-mark': table, action: 'lookup-only-in-table', table }, rule => !rule['routing-mark'] || rule['routing-mark'] === table);
    // Preserve the per-modem connection identity through source NAT on shared Ethernet.
    await ensure('/ip/firewall/mangle', 'connection', {
      chain: 'forward', action: 'mark-connection', 'connection-state': 'new', 'src-address-list': list,
      'out-interface': modem.iface, 'routing-mark': table, 'new-connection-mark': table, passthrough: 'yes',
    }, rule => rule.chain === 'forward' && ['mark-connection', 'accept', 'jump', 'return'].includes(rule.action));
    await ensure('/ip/firewall/nat', 'source-nat', { chain: 'srcnat', action: 'src-nat', 'src-address-list': list,
      'connection-mark': table, 'out-interface': modem.iface, 'to-addresses': modem.chrAddress }, rule => rule.chain === 'srcnat');
    const filters = await router.apiList('/ip/firewall/filter?.proplist=.id,chain,action,disabled');
    const fastTrack = rule => rule.chain === 'forward' && rule.action === 'fasttrack-connection';
    if (filters.some(row => fastTrack(row) && !hooks.isTrue(row.disabled))) {
      for (const direction of ['src', 'dst']) await ensure('/ip/firewall/filter', direction, {
        chain: 'forward', action: 'accept', 'connection-state': 'established,related', [direction + '-address-list']: list,
      }, fastTrack);
    }
    const routing = { chain: 'prerouting', action: 'mark-routing', 'src-address-list': list,
      'dst-address-type': '!local', 'new-routing-mark': table, passthrough: 'no' };
    const beforeOtherRoutes = rule => rule.chain === 'prerouting' && rule['src-address-list'] !== list && !String(rule.comment || '').startsWith(gatewayTag);
    await ensure('/ip/firewall/mangle', 'mark', { ...routing, 'dst-address-list': '!' + lanList }, beforeOtherRoutes);
    // Gateway access must use the same selected modem NAT despite the ordinary LAN exclusion.
    await ensure('/ip/firewall/mangle', 'gateway', { ...routing, 'dst-address': modem.gateway + '/32' }, beforeOtherRoutes);
    const obsolete = new Set(['nat', 'egress-nat'].map(part => 'Exitflow client modem ' + part + ' ' + key));
    const nats = await router.apiList('/ip/firewall/nat?.proplist=.id,comment');
    for (const row of nats.filter(row => row['.id'] && obsolete.has(row.comment))) {
      await router.deleteById('/ip/firewall/nat', row['.id']);
    }
  }
  return { ensureOwnedRouterRow, ensureClientModemPath };
}
