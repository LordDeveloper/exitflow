import { IRAN_DESTINATIONS, readIranBypassRules } from '../iranPath.js';
import { interfaceMetadata, isNodeOnlyPeer, isServerNodeInterface } from '../../server-agents/routing.js';

export function createWireguardCollector(hooks, requests, samples) {
  const { state, isTrue, ipOnly, isIpv4, isManagedWireguardInterface, isExitIfaceName,
    readMvExitPolicy, peerFromGameList, isClientAddressList, isSstp, sstpMembership,
    handshakeInfo, comparePeersByPing, markOf, isClientRouteTarget, describePeer,
    clientsForPeer, gameSplitClients, isListedWireGuardPeer } = hooks;

  let filteredGeneration;
  async function readAddressLists(request, session) {
    if (filteredGeneration === session.generation && hooks.readOtherAddressLists) {
      try { return await hooks.readOtherAddressLists(request); }
      catch { request.assertCurrent(); }
    }
    const rows = await request.apiList('/ip/firewall/address-list?.proplist=.id,list,address,comment,disabled');
    if (rows.some(row => row.list === IRAN_DESTINATIONS)) filteredGeneration = session.generation;
    return rows;
  }

  async function loadWireguardSection(now = Date.now(), session = requests.capture()) {
    const request = requests.bind(session);
    const [wgList, allIfaces, wgPeers, mangleRules, addrLists] = await Promise.all([
      request.apiList('/interface/wireguard?.proplist=.id,name,comment,disabled,running,listen-port'),
      request.apiList('/interface?.proplist=name,comment,rx-byte,tx-byte,running,disabled'),
      request.apiList('/interface/wireguard/peers?.proplist=.id,interface,public-key,endpoint-address,endpoint-port,current-endpoint-address,current-endpoint-port,last-handshake,rx,tx,disabled'),
      request.apiList('/ip/firewall/mangle?.proplist=.id,chain,action,new-routing-mark,routing-mark,bytes,comment,src-address-list,dst-address,dst-port,protocol,src-port,disabled'),
      readAddressLists(request, session),
    ]);
    request.assertCurrent();
    state.upstreamInterfaces = new Set(wgList.filter((item) => !isNodeOnlyPeer(item) && !isServerNodeInterface(item)
      && (isManagedWireguardInterface(item) || item.name === state.mullvadUpstream)).map((item) => item.name));
    state.mvExitUplinks = wgList.filter((item) => item.name && !/^mv-wg-/i.test(item.name) && !isTrue(item.disabled)
      && !isNodeOnlyPeer(item) && !isServerNodeInterface(item)).map((item) => item.name).sort((a, b) => a.localeCompare(b, 'en'));
    if (!state.relayBusy) state.mvExitPolicy = readMvExitPolicy(addrLists);
    const gameRoutes = new Map();
    for (const row of addrLists) {
      if (isTrue(row.disabled)) continue;
      const peer = peerFromGameList(row.list);
      const ip = ipOnly(row.address);
      if (peer && isIpv4(ip)) gameRoutes.set(ip, peer);
    }
    state.gameSplitRoutes = gameRoutes;
    state.iranBypassRules = readIranBypassRules(mangleRules);
    if (gameRoutes.size && !state.gameTestHostReady) {
      try {
        for (const peer of new Set(gameRoutes.values())) {
          request.assertCurrent();
          await hooks.ensureGamePath(peer, session);
          request.assertCurrent();
        }
        await hooks.flushClientConnections(new Set(gameRoutes.keys()), session);
        request.assertCurrent();
        state.gameTestHostReady = true;
      } catch { request.assertCurrent(); /* Retry optional game-path repair on the next refresh. */ }
    }
    request.assertCurrent();
    state.addressLists = addrLists.filter((row) => row.list && isClientAddressList(row.list) && !isTrue(row.disabled) && (!isSstp(row.list) || sstpMembership(row)));
    const dnsClientExits = new Map();
    for (const row of addrLists) {
      if (isTrue(row.disabled) || !String(row.list || '').startsWith('gdns-')) continue;
      const ip = ipOnly(row.address);
      if (isIpv4(ip)) dnsClientExits.set(ip, row.list.slice(5));
    }
    state.dnsClientExits = dnsClientExits;
    hooks.flushFreshDnsClients(dnsClientExits.keys(), session);

    const ifaceByName = new Map(allIfaces.filter((row) => row.name).map((row) => [row.name, row]));
    const peersByIface = new Map();
    for (const peer of wgPeers) {
      if (!peer.interface) continue;
      if (!peersByIface.has(peer.interface)) peersByIface.set(peer.interface, []);
      peersByIface.get(peer.interface).push(peer);
    }
    state.wgInterfaces = wgList.filter((item) => item.name && !isNodeOnlyPeer(item) && !isServerNodeInterface(item)
      && (String(item.name).startsWith('mv-wg-') || isExitIfaceName(item.name))).map((item) => {
      const iface = ifaceByName.get(item.name) || {};
      let health = handshakeInfo(peersByIface.get(item.name) || []);
      if (isTrue(item.disabled) || isTrue(iface.disabled) || iface.running === 'false' || item.running === 'false') {
        health = { ...health, ok: false, text: 'غیرفعال' };
      }
      return { name: item.name, comment: String(iface.comment || item.comment || '').trim(), disabled: isTrue(item.disabled) || isTrue(iface.disabled), endpoint: health.endpoint, handshake: health.text, handshakeOk: health.ok };
    }).sort(comparePeersByPing);

    const { stats: ifaceStats, portRates, advanced } = samples.interfaces(allIfaces, now);
    if (advanced) hooks.updatePortRates(portRates);
    const mangleBytes = new Map();
    const dnsBytes = new Map();
    let upstreamMangleBytes = 0;
    for (const rule of mangleRules) {
      if (rule.action === 'mark-connection' && !isTrue(rule.disabled)
          && (/^Exitflow dns [A-Za-z0-9_.-]+(?: secondary)?$/.test(rule.comment || '')
            || (String(rule.comment || '').startsWith('Exitflow smart DNS ') && String(rule['dst-port']) === '53'))) {
        const address = ipOnly(rule['dst-address']);
        if (isIpv4(address)) dnsBytes.set(address, (dnsBytes.get(address) || 0) + (Number(rule.bytes) || 0));
      }
      const mark = markOf(rule);
      if (mark === 'mv2tr') upstreamMangleBytes += Number(rule.bytes) || 0;
      const list = rule['src-address-list'] || '';
      const key = isClientRouteTarget(mark) ? mark : isClientAddressList(list) ? list : '';
      if (!key || mangleBytes.has(rule['.id']) || (isExitIfaceName(key) && mark === 'mv2tr')) continue;
      mangleBytes.set(rule['.id'], { key, bytes: Number(rule.bytes) || 0 });
    }
    const mangleByPeer = new Map();
    for (const row of mangleBytes.values()) mangleByPeer.set(row.key, (mangleByPeer.get(row.key) || 0) + row.bytes);
    const modemMarks = new Map(mangleRules.filter(rule => rule.chain === 'output' && rule.action === 'mark-routing'
      && !isTrue(rule.disabled) && String(rule.comment || '').startsWith('Exitflow iface modem: '))
      .map(rule => [String(rule.comment).slice('Exitflow iface modem: '.length), rule]));
    state.wgCatalog = wgList.filter((item) => item.name && !isNodeOnlyPeer(item) && !isServerNodeInterface(item)).map((item) => {
      const iface = ifaceByName.get(item.name) || {};
      const stats = ifaceStats.get(item.name) || { rx: 0, tx: 0, rxSpeed: 0, txSpeed: 0, running: isTrue(item.running) };
      const disabled = isTrue(item.disabled) || isTrue(iface.disabled);
      let health = handshakeInfo(peersByIface.get(item.name) || []);
      if (disabled) health = { ...health, ok: false, text: 'غیرفعال' };
      else if (stats.running === false) health = { ...health, ok: false, text: 'اینترفیس خاموش' };
      const comment = String(iface.comment || item.comment || '').trim();
      return {
        name: item.name,
        modemTable: String(modemMarks.get(item.name)?.['src-port']) === String(item['listen-port'])
          ? markOf(modemMarks.get(item.name)) : '',
        metadata: interfaceMetadata(item) || interfaceMetadata(iface),
        comment: comment ? describePeer(item.name, comment) : isExitIfaceName(item.name) ? 'تونل خروجی · ' + item.name : String(item.name).startsWith('mv-wg-') ? describePeer(item.name, '') : 'اینترفیس WireGuard',
        disabled, health, stats,
        mangleBytes: (mangleByPeer.get(item.name) || 0) + (isExitIfaceName(item.name) ? upstreamMangleBytes : 0),
        clients: clientsForPeer(item.name).concat(gameSplitClients(item.name, clientsForPeer(item.name))),
      };
    });
    const rank = (model) => model.disabled ? 2 : model.clients.length || model.stats.rxSpeed > 0 || model.stats.txSpeed > 0 || model.health.ok ? 0 : 1;
    state.wgCatalog.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name, 'en'));
    hooks.noteConsoleDnsUse(dnsBytes, now);
    hooks.publishNavigation({ wireguard: state.wgCatalog.filter(isListedWireGuardPeer).length });
    if (!state.relayBusy && hooks.syncInstalledRelays(wgList, wgPeers) && hooks.activeTab() === 'wireguard') hooks.renderRelayManagement();
    else hooks.updateRelayCardStats();
    hooks.updateSummaryStatus();
  }
  return { loadWireguardSection };
}
