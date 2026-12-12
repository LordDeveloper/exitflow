export function clientLinkType(type) {
  if (/^(ether|ethernet)$/i.test(type || '')) return 'wired';
  if (/^(wlan|wifi|wireless)$/i.test(type || '')) return 'wireless';
  return '';
}

export function createClientCollector(hooks, requests, samples) {
  const { state, ipOnly, isIpv4, isTrue, isPrivateLan, cleanHost, isExitIfaceName,
    endpointParts, chrCidr, egressModemFor, modemForClient, modemDisplayName } = hooks;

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
    const request = requests.bind(session);
    const optional = async (action, fallback) => {
      try { return await action(); }
      catch { request.assertCurrent(); return fallback; }
    };
    const [leases, connections, arpRows, routerAddrs, routesReady, lanRules, modems, , interfaces, bridgeHosts] = await Promise.all([
      readClientDhcpLeases(session),
      request.apiList('/ip/firewall/connection?.proplist=.id,protocol,src-address,dst-address,reply-dst-address,dstnat,orig-bytes,repl-bytes'),
      optional(() => request.apiList('/ip/arp?.proplist=address,mac-address,interface,status,comment'), []),
      optional(() => request.apiList('/ip/address?.proplist=address,interface,disabled,comment'), []),
      routeData,
      optional(() => request.apiList('/routing/rule?.proplist=src-address,table,comment,disabled'), []),
      optional(() => hooks.readIfaceModems(session), undefined),
      optional(() => hooks.readModemNames(session), undefined),
      optional(() => request.apiList('/interface?.proplist=name,type'), []),
      optional(() => request.apiList('/interface/bridge/host?.proplist=mac-address,on-interface,local'), []),
    ]);
    request.assertCurrent();
    if (routesReady === false) return false;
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
      if (!isIpv4(ip) || routerIps.has(ip)) continue;
      const previous = leaseByIp.get(ip);
      if (previous && previous.dynamic && !isTrue(lease.dynamic)) continue;
      leaseByIp.set(ip, lease);
    }
    const arpByIp = new Map();
    for (const row of arpRows) {
      const ip = ipOnly(row.address);
      const iface = String(row.interface || '');
      if (!isPrivateLan(ip) || routerIps.has(ip) || /^(mv-wg-|lo)/i.test(iface) || isExitIfaceName(iface) || row.status === 'incomplete' || row.status === 'failed') continue;
      arpByIp.set(ip, row);
    }
    const typeByName = new Map(interfaces.map(row => [row.name, row.type]));
    const portByMac = new Map(bridgeHosts.filter(row => row['mac-address'] && row['on-interface'] && !isTrue(row.local))
      .map(row => [String(row['mac-address']).toLowerCase(), row['on-interface']]));
    const clients = new Map();
    function client(ip, row, source) {
      const lease = leaseByIp.get(ip);
      const arp = arpByIp.get(ip);
      return {
        ip, host: cleanHost(lease?.['host-name'] || lease?.comment || row?.comment || arp?.comment || ''),
        leaseComment: String(lease?.comment || row?.comment || ''), arpComment: String(arp?.comment || ''),
        mac: lease?.['mac-address'] || arp?.['mac-address'] || '', leaseId: lease?.['.id'] || '',
        dynamic: lease ? isTrue(lease.dynamic) : false, source: lease ? 'dhcp' : arp ? 'arp' : source,
        dhcpServer: lease?.['active-server'] || lease?.server || '', leaseBound: lease?.status === 'bound',
        arpReachable: arp?.status === 'reachable' && arp['mac-address'], iface: String(arp?.interface || ''),
      };
    }
    for (const [ip, total] of totals) {
      if (total?.count && isPrivateLan(ip) && !routerIps.has(ip)) clients.set(ip, client(ip, null, 'conn'));
    }
    for (const row of state.addressLists) {
      const ip = ipOnly(row.address);
      if (isIpv4(ip) && !clients.has(ip) && !routerIps.has(ip) && isPrivateLan(ip)) clients.set(ip, client(ip, row, 'list'));
    }
    const clientRows = [...clients.values()];
    for (const row of clientRows) {
      const reachable = row.arpReachable && String(row.arpReachable).toLowerCase() === row.mac.toLowerCase();
      const hasConnections = Boolean(totals.get(row.ip)?.count);
      row.connected = Boolean(reachable || recentUploads.has(row.ip));
      row.offline = !row.connected;
      row.here = row.connected && sessionIps.has(row.ip);
      const port = portByMac.get(row.mac.toLowerCase()) || row.iface;
      row.linkType = clientLinkType(typeByName.get(port));
      if (!row.host) row.host = row.here ? 'همین کامپیوتر' : 'دستگاه ناشناس';
      const place = port ? ' · ' + port : '';
      const connTag = hasConnections ? ' · ' + (totals.get(row.ip)?.count || 0) + ' کانکشن ثبت‌شده' : ' · بدون کانکشن';
      const modem = modemForClient(row.ip, row.dhcpServer);
      const onSharedDhcp = row.dhcpServer === lanName || sharedLan?.contains(row.ip);
      row.modem = modem ? modemDisplayName(modem) : onSharedDhcp ? sharedEgress ? 'مشترک · ' + modemDisplayName(sharedEgress) : 'DHCP مشترک' : '';
      const linkLabel = row.linkType === 'wired' ? 'سیمی' : row.linkType === 'wireless' ? 'بی‌سیم' : '';
      row.kind = [row.here ? 'همین دستگاه' : '', linkLabel, row.source === 'dhcp' ? 'DHCP' : '',
        !row.here && !linkLabel && row.source !== 'dhcp' ? 'شبکه' : ''].filter(Boolean).join(' · ') + place + connTag;
    }
    clientRows.sort((a, b) => Number(b.here) - Number(a.here) || Number(b.connected) - Number(a.connected) || (totals.get(b.ip)?.count || 0) - (totals.get(a.ip)?.count || 0) || a.host.localeCompare(b.host, 'fa'));
    state.latestClientRows = clientRows;
    hooks.renderClientCards();
    hooks.updateSummaryStatus();
  }
  return { readClientDhcpLeases, loadClientsSection };
}
