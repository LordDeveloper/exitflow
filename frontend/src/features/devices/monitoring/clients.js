export function clientLinkType(type, { registeredWireless = false, sharedPort = false } = {}) {
  if (registeredWireless) return 'wireless';
  if (/^(ether|ethernet)$/i.test(type || '')) return sharedPort ? '' : 'wired';
  if (/^(wlan|wifi|wireless)$/i.test(type || '')) return 'wireless';
  return '';
}

export function createClientCollector(hooks, requests, samples) {
  const { state, ipOnly, isIpv4, isTrue, isPrivateLan, cleanHost, isExitIfaceName,
    endpointParts, chrCidr, egressModemFor, modemForClient, modemDisplayName } = hooks;
  const reachability = new Map();
  let probeGeneration;
  let loadId = 0;
  let lastModemRead = -Infinity;
  let modemGeneration;
  const macKey = value => String(value || '').toLowerCase().replace(/[:-]/g, '');

  async function checkIdleClients(rows, request, now) {
    const due = rows.filter(row => row.probeEligible && !row.connected && row.mac)
      .map(row => {
        const key = row.ip + '/' + macKey(row.mac);
        return { row, key, cached: reachability.get(key) };
      });
    const keys = new Set(due.map(item => item.key));
    for (const key of reachability.keys()) if (!keys.has(key)) reachability.delete(key);
    for (const { row, cached } of due) {
      if (cached?.reachable && now - cached.at < 20000) row.connected = true;
    }
    const checks = due.filter(({ cached }) => !cached || now - cached.at >= 20000)
      .sort((a, b) => (a.cached?.at ?? -Infinity) - (b.cached?.at ?? -Infinity)).slice(0, 4);
    await Promise.all(checks.map(async ({ row, key }) => {
      let reachable = false;
      try {
        const result = await request.apiFetch('/ping', 'POST', { address: row.ip, count: '1' }, 2500);
        reachable = hooks.summarizePing(result).received > 0;
      } catch {
        request.assertCurrent();
        row.reachabilityUnknown = true;
        return;
      }
      request.assertCurrent();
      if ((reachability.get(key)?.at ?? -Infinity) <= now) reachability.set(key, { at: now, reachable });
      row.connected = reachable;
    }));
  }


  async function readClientDhcpLeases(session = requests.capture()) {
    const request = requests.bind(session);
    const leases = await request.apiList('/ip/dhcp-server/lease?.proplist=.id,address,active-address,mac-address,active-mac-address,host-name,comment,dynamic,status,server,active-server');
    const missingFlag = leases.some((row) => row.dynamic == null && row['.id']);
    let flagged = [];
    if (missingFlag) {
      try {
        flagged = hooks.asList(await request.apiFetch('/ip/dhcp-server/lease/print', 'POST', { '.proplist': ['.id'], '.query': ['dynamic=true'] }));
      } catch { request.assertCurrent(); }
    }
    request.assertCurrent();
    const dynamicIds = new Set(flagged.map((row) => row['.id']).filter(Boolean));
    return leases.flatMap((row) => {
      const active = ipOnly(row['active-address']);
      const configured = ipOnly(row.address);
      const address = isIpv4(active) && active !== '0.0.0.0' ? active : configured;
      if (!isIpv4(address) || address === '0.0.0.0') return [];
      return [{ ...row, address, 'mac-address': row['active-mac-address'] || row['mac-address'], dynamic: row.dynamic == null ? dynamicIds.has(row['.id']) : isTrue(row.dynamic) }];
    });
  }

  async function loadClientsSection(now = Date.now(), routeData, session = requests.capture()) {
    const loading = ++loadId;
    const request = requests.bind(session);
    const optional = async (action, fallback) => {
      try { return await action(); }
      catch { request.assertCurrent(); return fallback; }
    };
    const [leases, connections, arpSnapshot, routerAddrs, routesReady, lanRules, modems, , interfaces, bridgeHosts, wifi, wireless, capsman, neighbors, dnsNames] = await Promise.all([
      readClientDhcpLeases(session),
      request.apiList('/ip/firewall/connection?.proplist=.id,protocol,src-address,dst-address,reply-dst-address,dstnat,orig-bytes,repl-bytes'),
      optional(() => request.apiList('/ip/arp?.proplist=address,mac-address,interface,status,comment'), null),
      optional(() => request.apiList('/ip/address?.proplist=address,interface,disabled,comment'), []),
      routeData,
      optional(() => request.apiList('/routing/rule?.proplist=src-address,table,comment,disabled'), []),
      optional(async () => {
        if (modemGeneration === session.generation && now - lastModemRead < 15000) return undefined;
        const inventory = await hooks.readIfaceModems(session);
        request.assertCurrent();
        if (loading === loadId) {
          modemGeneration = session.generation;
          lastModemRead = now;
        }
        return inventory;
      }, undefined),
      optional(() => hooks.readModemNames(session), undefined),
      optional(() => request.apiList('/interface?.proplist=name,type'), []),
      optional(() => request.apiList('/interface/bridge/host?.proplist=mac-address,on-interface,local'), []),
      ...['/interface/wifi/registration-table', '/interface/wireless/registration-table', '/caps-man/registration-table']
        .map(path => optional(() => request.apiList(path + '?.proplist=mac-address,radio-name'), [])),
      optional(() => request.apiList('/ip/neighbor?.proplist=mac-address,identity,board'), []),
      optional(() => request.apiList('/ip/dns/static?.proplist=name,address,type,disabled'), []),
    ]);
    request.assertCurrent();
    if (routesReady === false || loading !== loadId) return false;
    if (probeGeneration !== session.generation) {
      probeGeneration = session.generation;
      reachability.clear();
    }
    if (modems !== undefined) state.ifaceModems = modems;
    hooks.sampleModemConnections(connections, now);
    state.dhcpLeases = leases;
    const { lanComment, lanName } = hooks.lanConfig();
    let sharedLan = null;
    for (const row of routerAddrs) {
      if (isTrue(row.disabled) || row.comment !== lanComment) continue;
      try { sharedLan = chrCidr(row.address); break; }
      catch { sharedLan = null; }
    }
    const sharedEgress = sharedLan ? egressModemFor({ routingRules: lanRules }, state.ifaceModems, sharedLan.subnet) : null;
    const totals = samples.accumulateClients(connections);
    state.latestClientSpeeds = samples.speedsFromDelta(totals, now);
    const recentUploads = samples.recentClientUploads(connections, now);
    const routerIps = new Set(routerAddrs.filter((row) => !isTrue(row.disabled)).map((row) => ipOnly(row.address)).filter(isIpv4));
    const modemGateways = new Set((state.ifaceModems || []).map(modem => modem.gateway));
    const lanClient = ip => isIpv4(ip) && isPrivateLan(ip) && !routerIps.has(ip) && !modemGateways.has(ip);
    const sessionPorts = hooks.dashboardPorts();
    const sessionIps = new Set();
    for (const row of connections) {
      const dst = endpointParts(row['dst-address']);
      const src = ipOnly(row['src-address']);
      if (sessionPorts.has(dst.port) && routerIps.has(dst.ip) && isPrivateLan(src) && !routerIps.has(src)) sessionIps.add(src);
    }
    const leaseByIp = new Map();
    for (const lease of leases) {
      const ip = ipOnly(lease.address);
      if (!lanClient(ip)) continue;
      const previous = leaseByIp.get(ip);
      if (previous && (previous.status === 'bound' && lease.status !== 'bound'
          || previous.status === lease.status && previous.dynamic && !isTrue(lease.dynamic))) continue;
      leaseByIp.set(ip, lease);
    }
    const arpByIp = new Map();
    for (const row of arpSnapshot || []) {
      const ip = ipOnly(row.address);
      const iface = String(row.interface || '');
      if (!lanClient(ip) || /^(mv-wg-|lo)/i.test(iface) || isExitIfaceName(iface) || !row['mac-address']
          || row.status === 'incomplete' || row.status === 'failed') continue;
      if (arpByIp.get(ip)?.status === 'reachable' && row.status !== 'reachable') continue;
      arpByIp.set(ip, row);
    }
    const typeByName = new Map(interfaces.map(row => [row.name, row.type]));
    const portByMac = new Map(bridgeHosts.filter(row => row['mac-address'] && row['on-interface'] && !isTrue(row.local))
      .map(row => [String(row['mac-address']).toLowerCase(), row['on-interface']]));
    const clients = new Map();
    function client(ip, row, source) {
      const arp = arpByIp.get(ip);
      const recordedLease = leaseByIp.get(ip);
      const arpMac = arp?.['mac-address'];
      const leaseMac = recordedLease?.['mac-address'];
      const lease = arp?.status === 'reachable' && arpMac && leaseMac && macKey(arpMac) !== macKey(leaseMac)
        ? null : recordedLease;
      return {
        ip, host: cleanHost(lease?.['host-name'] || lease?.comment || row?.comment || arp?.comment || ''),
        leaseComment: String(lease?.comment || row?.comment || ''), arpComment: String(arp?.comment || ''),
        mac: lease?.['mac-address'] || arp?.['mac-address'] || '', leaseId: lease?.['.id'] || '',
        dynamic: lease ? isTrue(lease.dynamic) : false, source: lease ? 'dhcp' : arp ? 'arp' : source,
        dhcpServer: lease?.['active-server'] || lease?.server || '', leaseBound: lease?.status === 'bound',
        arpReachable: arp?.status === 'reachable' && macKey(arpMac) === macKey(lease?.['mac-address'] || arpMac),
        probeEligible: Boolean(arp) || lease?.status === 'bound', iface: String(arp?.interface || ''),
      };
    }
    for (const [ip, total] of totals) {
      if (total?.count && lanClient(ip)) clients.set(ip, client(ip, null, 'conn'));
    }
    for (const row of state.addressLists) {
      const ip = ipOnly(row.address);
      if (!clients.has(ip) && lanClient(ip)) clients.set(ip, client(ip, row, 'list'));
    }
    for (const [ip, lease] of leaseByIp) {
      if (lease.status === 'bound' && !clients.has(ip)) clients.set(ip, client(ip, null, 'dhcp'));
    }
    for (const ip of arpByIp.keys()) {
      if (!clients.has(ip)) clients.set(ip, client(ip, null, 'arp'));
    }
    const clientRows = [...clients.values()];
    for (const row of clientRows) row.connected = Boolean(row.arpReachable || recentUploads.has(row.ip));
    await checkIdleClients(clientRows, request, now);
    request.assertCurrent();
    if (loading !== loadId) return false;
    const discoveredNames = new Map();
    for (const hint of [...wifi, ...wireless, ...capsman, ...neighbors]) {
      const mac = macKey(hint['mac-address']);
      const name = cleanHost(hint.identity || hint['radio-name'] || hint.board || '');
      if (mac && name) discoveredNames.set(mac, name);
    }
    const namesByIp = new Map(dnsNames.filter(row => !isTrue(row.disabled) && isIpv4(row.address)
      && (!row.type || row.type === 'A') && row.name && !row.name.includes('*'))
      .map(row => [row.address, cleanHost(row.name)]));
    for (const lease of leases) {
      const mac = macKey(lease['mac-address']);
      const name = cleanHost(lease['host-name'] || lease.comment || '');
      if (mac && name && (lease.status === 'bound' || !discoveredNames.has(mac))) discoveredNames.set(mac, name);
    }
    const wirelessMacs = new Set([...wifi, ...wireless, ...capsman].map(row => macKey(row['mac-address'])).filter(Boolean));
    const portOf = row => portByMac.get(String(row.mac || '').toLowerCase()) || row.iface;
    const macsByPort = new Map();
    for (const row of bridgeHosts.filter(item => !isTrue(item.local))) {
      const mac = macKey(row['mac-address']);
      const port = row['on-interface'];
      if (mac && port) {
        if (!macsByPort.has(port)) macsByPort.set(port, new Set());
        macsByPort.get(port).add(mac);
      }
    }
    for (const row of clientRows) {
      const port = portOf(row);
      const mac = macKey(row.mac);
      if (!port || !mac || !row.connected) continue;
      if (!macsByPort.has(port)) macsByPort.set(port, new Set());
      macsByPort.get(port).add(mac);
    }
    for (const row of clientRows) {
      row.offline = !row.connected;
      row.here = row.connected && sessionIps.has(row.ip);
      const port = portOf(row);
      row.linkType = clientLinkType(typeByName.get(port), {
        registeredWireless: wirelessMacs.has(macKey(row.mac)),
        sharedPort: (macsByPort.get(port)?.size || 0) > 1,
      });
      if (!row.host) row.host = discoveredNames.get(macKey(row.mac)) || namesByIp.get(row.ip) || (row.here ? 'همین کامپیوتر' : 'دستگاه ' + row.ip);
      const place = port ? ' · ' + port : '';
      const modem = modemForClient(row.ip, row.dhcpServer);
      const onSharedDhcp = row.dhcpServer === lanName || sharedLan?.contains(row.ip);
      row.modem = modem ? modemDisplayName(modem) : onSharedDhcp ? sharedEgress ? 'مشترک · ' + modemDisplayName(sharedEgress) : 'DHCP مشترک' : '';
      const linkLabel = row.linkType === 'wired' ? 'سیمی' : row.linkType === 'wireless' ? 'بی‌سیم' : '';
      row.kind = [linkLabel, row.source === 'dhcp' ? 'DHCP' : '',
        !row.here && !linkLabel && row.source !== 'dhcp' ? 'شبکه' : ''].filter(Boolean).join(' · ') + place;
    }
    clientRows.sort((a, b) => Number(b.here) - Number(a.here) || Number(b.connected) - Number(a.connected) || (totals.get(b.ip)?.count || 0) - (totals.get(a.ip)?.count || 0) || a.host.localeCompare(b.host, 'fa'));
    state.latestClientRows = clientRows;
    if (state.iranBypassRules?.size) {
      await hooks.reconcileIran?.(state.iranBypassRules, session);
      request.assertCurrent();
      if (loading !== loadId) return false;
    }
    hooks.notifyClientChanges?.(clientRows, session.generation, now, { complete: arpSnapshot !== null });
    hooks.renderClientCards();
    hooks.updateSummaryStatus();
  }
  return { readClientDhcpLeases, loadClientsSection };
}
