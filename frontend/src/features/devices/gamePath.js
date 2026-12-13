export function createDeviceGamePath(hooks, requests, assignment, peerPath) {
  const { isTrue, assertId, asId, markOf } = hooks;

  function gameMangleSpecs(mark) {
    const config = hooks.config();
    return [
      { protocol: 'udp', 'dst-port': config.udpPorts, 'dst-address-list': '!' + config.lanList, comment: 'game udp via ' + mark, 'new-routing-mark': mark },
      { protocol: 'tcp', 'dst-port': config.tcpPorts, 'dst-address-list': '!' + config.lanList, comment: 'game tcp via ' + mark, 'new-routing-mark': mark },
      { 'dst-address-list': config.serverList, comment: 'game servers via ' + mark, 'new-routing-mark': mark },
    ];
  }

  async function ensureGameDns(sourceList, session = null) {
    const router = requests.bind(session);
    const { apiFetch, apiList, moveItem } = router;
    const { serverList, dnsZones } = hooks.config();
    const notes = [];
    const warnings = [];
    try {
      const dns = await apiFetch('/ip/dns');
      const row = Array.isArray(dns) ? (dns[0] || {}) : (dns || {});
      const patch = {};
      if (!isTrue(row['allow-remote-requests'])) patch['allow-remote-requests'] = 'yes';
      if (!String(row.servers || '').trim()) patch.servers = '1.1.1.1,8.8.8.8';
      if (Object.keys(patch).length) {
        try { await apiFetch('/ip/dns', 'PATCH', patch); }
        catch { router.assertCurrent(); await apiFetch('/ip/dns/set', 'POST', patch); }
        notes.push('DNS روتر برای یادگیری آدرس Xbox آماده شد');
      }
    } catch (error) { router.assertCurrent(); warnings.push('تنظیم DNS روتر: ' + error.message); }
    let statics;
    try { statics = await apiList('/ip/dns/static?.proplist=.id,name,regexp,type,address-list,match-subdomain,comment,disabled'); }
    catch {
      router.assertCurrent();
      try { statics = await apiList('/ip/dns/static'); }
      catch { router.assertCurrent(); statics = []; }
    }
    for (const zone of dnsZones) {
      const comment = 'Exitflow xbox dns ' + zone;
      if (statics.some(item => !isTrue(item.disabled) && item['address-list'] === serverList
          && item.type === 'FWD' && ((item.name === zone && isTrue(item['match-subdomain'])) || (item.comment === comment && item.regexp)))) continue;
      try {
        await apiFetch('/ip/dns/static', 'PUT', { name: zone, type: 'FWD', 'match-subdomain': 'yes', 'address-list': serverList, comment });
        notes.push('زیردامنه‌های ' + zone + ' به مسیر Xbox اضافه شد');
      } catch (error) {
        router.assertCurrent();
        if (!/unknown|argument|match-subdomain|no such|not found/i.test(error.message)) { warnings.push(zone + ': ' + error.message); continue; }
        try {
          await apiFetch('/ip/dns/static', 'PUT', { regexp: '(^|.*[.])' + zone.replace(/\./g, '\\.') + '$', type: 'FWD', 'address-list': serverList, comment });
          notes.push('زیردامنه‌های ' + zone + ' به مسیر Xbox اضافه شد');
        } catch (fallbackError) { router.assertCurrent(); warnings.push(zone + ': ' + fallbackError.message); }
      }
    }
    const nats = await apiList('/ip/firewall/nat?.proplist=.id,chain,action,protocol,dst-port,src-address-list,comment,disabled');
    for (const protocol of ['udp', 'tcp']) {
      const existing = nats.find(item => item.chain === 'dstnat' && item.action === 'redirect'
        && item.protocol === protocol && item['dst-port'] === '53' && item['src-address-list'] === sourceList
        && item.comment === 'Exitflow game dns' && !isTrue(item.disabled));
      if (existing?.['.id']) {
        await moveItem('/ip/firewall/nat', existing['.id']);
        continue;
      }
      const created = await apiFetch('/ip/firewall/nat', 'PUT', { chain: 'dstnat', action: 'redirect', protocol, 'dst-port': '53',
        'src-address-list': sourceList, 'to-ports': '53', comment: 'Exitflow game dns' });
      const id = asId(created);
      if (id) await moveItem('/ip/firewall/nat', id);
      notes.push('درخواست DNS این کنسول از روتر رد می‌شود تا آدرس Xbox یاد گرفته شود');
    }
    const filters = await apiList('/ip/firewall/filter?.proplist=.id,chain,action,protocol,dst-port,src-address-list,comment,disabled');
    for (const protocol of ['udp', 'tcp']) {
      if (filters.some(item => item.chain === 'input' && item.action === 'accept' && item.protocol === protocol && item['src-address-list'] === sourceList && item.comment === 'Exitflow game dns' && !isTrue(item.disabled))) continue;
      await apiFetch('/ip/firewall/filter', 'PUT', { chain: 'input', action: 'accept', protocol, 'dst-port': '53', 'src-address-list': sourceList, comment: 'Exitflow game dns' });
    }
    router.assertCurrent();
    return { notes, warnings };
  }

  async function ensureGamePath(peerName, session = null) {
    const router = requests.bind(session);
    session = router.session;
    const { apiFetch, apiList, moveItem, deleteById } = router;
    const { lanList, lanPrefixes, serverList, serverPrefixes, udpPorts, tcpPorts } = hooks.config();
    const prepared = await peerPath.ensurePeerDataPath(peerName, session);
    const notes = [...prepared.notes];
    const warnings = [...prepared.warnings];
    const lanAdded = await assignment.ensureAddressPrefixes(lanList, lanPrefixes, 'Exitflow game lan', session);
    const previousServers = await apiList('/ip/firewall/address-list?list=' + encodeURIComponent(serverList));
    for (const row of previousServers) {
      if (row.list === serverList && row.comment === 'Exitflow game server' && row['.id'] && !isTrue(row.dynamic)
          && !serverPrefixes.includes(row.address)) await deleteById('/ip/firewall/address-list', row['.id']);
    }
    const serverAdded = await assignment.ensureAddressPrefixes(serverList, serverPrefixes, 'Exitflow game server', session);
    if (lanAdded || serverAdded) notes.push('فهرست آدرس سرورهای بازی به‌روز شد');
    const sourceList = hooks.gameListName(peerName);
    const learned = await ensureGameDns(sourceList, session);
    notes.push(...learned.notes);
    warnings.push(...learned.warnings);
    const mangles = await apiList('/ip/firewall/mangle?.proplist=.id,chain,src-address-list,dst-address-list,protocol,dst-port,new-routing-mark,routing-mark,comment,disabled');
    for (const spec of gameMangleSpecs(peerName)) {
      const existing = mangles.find(item => item.chain === 'prerouting' && item['src-address-list'] === sourceList && item.comment === spec.comment && !isTrue(item.disabled));
      if (!existing) {
        await apiFetch('/ip/firewall/mangle', 'PUT', { chain: 'prerouting', action: 'mark-routing', 'src-address-list': sourceList,
          'dst-address-type': '!local', passthrough: 'no', ...spec });
        notes.push('قانون mangle بازی برای ' + peerName + ' ساخته شد');
        continue;
      }
      const patch = {};
      if (markOf(existing) !== peerName) patch['new-routing-mark'] = peerName;
      for (const field of ['dst-port', 'dst-address-list']) if (field in spec && String(existing[field] || '') !== spec[field]) patch[field] = spec[field];
      if (Object.keys(patch).length && existing['.id']) {
        await apiFetch('/ip/firewall/mangle/' + assertId(existing['.id']), 'PATCH', patch);
        notes.push('قانون mangle بازی برای ' + peerName + ' به‌روز شد');
      }
    }
    const filters = await apiList('/ip/firewall/filter?.proplist=.id,chain,action,src-address-list,dst-address-list,protocol,dst-port,comment,disabled');
    for (const spec of [
      { protocol: 'udp', 'dst-port': udpPorts, 'dst-address-list': '!' + lanList, comment: 'Bypass FastTrack game udp' },
      { protocol: 'tcp', 'dst-port': tcpPorts, 'dst-address-list': '!' + lanList, comment: 'Bypass FastTrack game tcp' },
      { 'dst-address-list': serverList, comment: 'Bypass FastTrack game servers' },
    ]) {
      const existing = filters.find(item => item.chain === 'forward' && item.action === 'accept' && item['src-address-list'] === sourceList && item.comment === spec.comment && !isTrue(item.disabled));
      if (!existing) {
        const created = await apiFetch('/ip/firewall/filter', 'PUT', { chain: 'forward', action: 'accept', 'src-address-list': sourceList, ...spec });
        const id = asId(created);
        if (id && /^\*[0-9A-Fa-f]+$/.test(String(id))) {
          try { await moveItem('/ip/firewall/filter', id); }
          catch { router.assertCurrent(); /* The health repair retries unsupported ordering. */ }
        }
        notes.push('FastTrack برای ترافیک بازی دور زده شد');
        continue;
      }
      const patch = {};
      for (const field of ['dst-port', 'dst-address-list']) if (field in spec && String(existing[field] || '') !== spec[field]) patch[field] = spec[field];
      if (Object.keys(patch).length && existing['.id']) {
        await apiFetch('/ip/firewall/filter/' + assertId(existing['.id']), 'PATCH', patch);
        notes.push('FastTrack برای ترافیک بازی دور زده شد');
      }
    }
    router.assertCurrent();
    return { notes, warnings };
  }
  return { ensureGameDns, ensureGamePath, gameMangleSpecs };
}
