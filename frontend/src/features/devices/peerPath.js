import { isNodeOnlyPeer } from '../server-agents/routing.js';

export function createDevicePeerPath(hooks, requests, assignment, health) {
  const { isTrue, isExitIfaceName, handshakeInfo, ipOnly, endpointOf, isIpv4, normPrefix, markOf, sameIp, assertId } = hooks;

  async function ensurePeerDataPath(peerName, session = null) {
    const router = requests.bind(session);
    session = router.session;
    const { apiFetch, apiList, moveItem } = router;
    const notes = [];
    const warnings = [];
    const [mangles, rules, routes, nats, filters, ifaces, peers] = await Promise.all([
      apiList('/ip/firewall/mangle?.proplist=.id,chain,action,src-address-list,dst-address-list,new-routing-mark,routing-mark,passthrough,disabled'),
      apiList('/routing/rule?.proplist=.id,action,table,routing-table,routing-mark,dst-address,disabled'),
      apiList('/ip/route?.proplist=.id,dst-address,gateway,routing-table,active,disabled,comment'),
      apiList('/ip/firewall/nat?.proplist=.id,chain,action,out-interface,disabled'),
      apiList('/ip/firewall/filter?.proplist=.id,chain,action,src-address-list,comment,disabled'),
      apiList('/interface?.proplist=name,running,disabled,comment'),
      apiList('/interface/wireguard/peers?.proplist=interface,endpoint-address,current-endpoint-address,last-handshake,rx,disabled'),
    ]);
    const iface = ifaces.find(item => item.name === peerName);
    if (isNodeOnlyPeer(iface)) throw new Error('این Peer فقط به IP تونلی نود دسترسی دارد و مسیر اینترنت نیست.');
    if (!iface || isTrue(iface.disabled) || iface.running === 'false') {
      warnings.push(`اینترفیس ${peerName} پایین است. تا هندشیک WireGuard برقرار نشود کلاینت اینترنت نخواهد داشت`);
    }
    const tunnelPeers = peers.filter(peer => peer.interface === peerName);
    const tunnel = handshakeInfo(tunnelPeers);
    if (!tunnel.ok) warnings.push(isExitIfaceName(peerName)
      ? `${peerName}: ${tunnel.text}. تا تونل exit زنده نشود کلاینت اینترنت ندارد`
      : `${peerName}: ${tunnel.text}. TX بدون RX یعنی هندشیک از ${hooks.resolvedMullvadExit(peerName)} جواب نمی‌گیرد؛ تا زنده نشود کلاینت اینترنت ندارد`);
    const endpointIp = ipOnly(endpointOf(tunnelPeers.find(peer => endpointOf(peer)) || null));
    const upstream = hooks.upstream();
    // Catalog /32 routes via exit take precedence; exit's endpoint must remain on the ISP path.
    if (!isExitIfaceName(peerName)) {
      const endpointViaExit = isIpv4(endpointIp) && routes.some(route => route['routing-table'] === 'main'
        && route.gateway === upstream && normPrefix(route['dst-address']) === endpointIp + '/32' && !isTrue(route.disabled));
      const usesMvips = mangles.some(rule => markOf(rule) === 'mv2tr' && rule['dst-address-list'] === 'MVIPs' && !isTrue(rule.disabled));
      if (usesMvips && isIpv4(endpointIp) && !endpointViaExit) {
        const listed = await apiList('/ip/firewall/address-list?list=MVIPs&address=' + encodeURIComponent(endpointIp));
        if (!listed.some(row => sameIp(row.address, endpointIp) && !isTrue(row.disabled))) {
          try {
            await apiFetch('/ip/firewall/address-list', 'PUT', { list: 'MVIPs', address: endpointIp, comment: 'endpoint ' + peerName });
            notes.push(`آدرس ${endpointIp} به MVIPs اضافه شد تا هندشیک از ${upstream} برود`);
          } catch (error) { router.assertCurrent(); if (!/already/i.test(error.message)) throw error; }
        }
      }
    }
    if (!mangles.some(rule => rule['src-address-list'] === peerName && markOf(rule) === peerName && !isTrue(rule.disabled))) {
      await assignment.ensureFibTable(peerName, session);
      await apiFetch('/ip/firewall/mangle', 'PUT', { chain: 'prerouting', action: 'mark-routing', 'src-address-list': peerName,
        'dst-address-type': '!local', 'new-routing-mark': peerName, passthrough: 'no', comment: 'client via ' + peerName });
      notes.push('قانون mangle برای ' + peerName + ' ساخته شد');
    } else {
      for (const rule of mangles.filter(rule => rule['src-address-list'] === peerName && isTrue(rule.passthrough) && rule['.id'])) {
        await apiFetch('/ip/firewall/mangle/' + assertId(rule['.id']), 'PATCH', { passthrough: 'no' });
      }
    }
    if (!rules.some(rule => (rule['routing-mark'] || '') === peerName && (rule.table || rule['routing-table'] || '') === peerName && !isTrue(rule.disabled))) {
      await assignment.ensureFibTable(peerName, session);
      await apiFetch('/routing/rule', 'PUT', { action: 'lookup-only-in-table', table: peerName, 'routing-mark': peerName, comment: 'lookup ' + peerName });
      notes.push('قانون routing برای ' + peerName + ' ساخته شد');
    }
    const defaults = routes.filter(route => (route['routing-table'] || '') === peerName && normPrefix(route['dst-address']) === '0.0.0.0/0' && !isTrue(route.disabled));
    if (!defaults.length) {
      await apiFetch('/ip/route', 'PUT', { 'dst-address': '0.0.0.0/0', gateway: peerName, 'routing-table': peerName, comment: 'default via ' + peerName });
      notes.push('مسیر پیش‌فرض جدول ' + peerName + ' ساخته شد');
    } else if (!defaults.some(route => isTrue(route.active))) warnings.push(`مسیر 0.0.0.0/0 در جدول ${peerName} غیرفعال است، برای همین ترافیک به اینترفیس Mullvad نمی‌رسد`);
    if (!nats.some(rule => rule.chain === 'srcnat' && rule.action === 'masquerade' && rule['out-interface'] === peerName && !isTrue(rule.disabled))) {
      await apiFetch('/ip/firewall/nat', 'PUT', { chain: 'srcnat', action: 'masquerade', 'out-interface': peerName, comment: 'nat ' + peerName });
      notes.push('NAT برای ' + peerName + ' ساخته شد');
    }
    const nat = (await apiList('/ip/firewall/nat?.proplist=.id,chain,action,out-interface,disabled'))
      .find(rule => rule.chain === 'srcnat' && rule.action === 'masquerade' && rule['out-interface'] === peerName && !isTrue(rule.disabled) && rule['.id']);
    if (nat) {
      try { await moveItem('/ip/firewall/nat', nat['.id']); }
      catch { router.assertCurrent(); /* Interface-specific NAT still matches if ordering is unsupported. */ }
    }
    if (!filters.some(rule => rule.chain === 'forward' && rule.action === 'accept' && rule['src-address-list'] === peerName && !isTrue(rule.disabled))) {
      await apiFetch('/ip/firewall/filter', 'PUT', { chain: 'forward', action: 'accept', 'src-address-list': peerName, comment: 'Bypass FastTrack ' + peerName });
      notes.push('قانون Bypass FastTrack برای ' + peerName + ' ساخته شد');
    }
    const placed = await health.placePolicyMangle(session);
    if (placed) notes.push(placed);
    router.assertCurrent();
    return { notes, warnings };
  }
  return { ensurePeerDataPath };
}
