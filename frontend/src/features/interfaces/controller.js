import { isPrivateLan } from '../../shared/router/utilities.js';
import { isNodeOnlyPeer, isServerNodeInterface } from '../server-agents/routing.js';
import { matchesAgentPeer } from '../server-agents/peer-link.js';

export function createInterfaceController(ctx) {
  const drafts = new Map();
  let nextToken = 0;
  const { state, hooks } = ctx;
  const check = session => hooks.assertInterfaceSession(session);
  function capture(generation) {
    if (!state.monitoring || generation !== state.clientConnectionGeneration) throw new Error('اتصال به روتر تغییر کرد.');
    return hooks.interfaceToolSession(null);
  }
  function target(name) {
    const row = state.interfaceRows.find(iface => iface.name === name);
    if (!row) throw new Error('اینترفیس در روتر پیدا نشد.');
    return { ...row };
  }
  function getDraft(token) {
    const draft = drafts.get(token);
    if (!draft) throw new Error('فرم بسته شده است. دوباره آن را باز کنید.');
    check(draft.session);
    return draft;
  }
  function remember(session, row) {
    check(session);
    const token = ++nextToken;
    drafts.set(token, { session, target: row });
    return token;
  }
  async function operation(session, action) {
    check(session);
    if (state.interfaceBusy || state.relayBusy || state.interfacePingAllBusy || state.chrDhcpBusy) throw new Error('پس از پایان عملیات جاری دوباره تلاش کنید.');
    state.interfaceBusy = state.relayBusy = true;
    hooks.publishInterfaces();
    try { const result = await action(); check(session); return result; }
    finally { state.interfaceBusy = state.relayBusy = false; hooks.publishInterfaces(); }
  }
  const bridge = {
    snapshot: hooks.interfacesSnapshot,
    refresh: generation => hooks.loadInterfacePanel({}, capture(generation)),
    release: token => drafts.delete(token),
    async exportConfig(generation, name) {
      const session = capture(generation);
      const result = await hooks.exportInterfaceConfig(target(name), session);
      check(session);
      return result;
    },
    async editor(generation, name) {
      const session = capture(generation);
      const result = await hooks.readInterfaceDraft(name ? target(name) : null, session);
      return { ...result, token: remember(session, result.target) };
    },
    async save(input) {
      const draft = getDraft(input.token);
      await operation(draft.session, () => hooks.saveInterfaceDraft(input, draft.target, draft.session));
    },
    async peers(generation, name) {
      const row = target(name);
      const session = capture(generation); session.iface = row;
      const peers = await hooks.readInterfacePeers(row, session);
      return { token: remember(session, row), name, peers };
    },
    async savePeer(token, id, values) {
      const draft = getDraft(token);
      return operation(draft.session, async () => {
        const peers = await hooks.readInterfacePeers(draft.target, draft.session);
        const peer = id ? peers.find(row => row['.id'] === id) : null;
        if (id && !peer) throw new Error('peer تغییر کرده است؛ فهرست را دوباره باز کنید.');
        await hooks.saveInterfacePeer({ ...draft.target, session: draft.session }, peers, peer, values);
        return { token, name: draft.target.name, peers: await hooks.readInterfacePeers(draft.target, draft.session) };
      });
    },
    async removePeer(token, id) {
      const draft = getDraft(token);
      return operation(draft.session, async () => {
        const peers = await hooks.readInterfacePeers(draft.target, draft.session);
        const peer = peers.find(row => row['.id'] === id);
        if (!peer) throw new Error('peer تغییر کرده است؛ فهرست را دوباره باز کنید.');
        await hooks.removeWireguardPeer({ ...draft.target, session: draft.session }, peer);
        return { token, name: draft.target.name, peers: await hooks.readInterfacePeers(draft.target, draft.session) };
      });
    },
    async peerAction(token, action, name) {
      const draft = getDraft(token);
      if (!name || name !== draft.target.name) throw new Error('Peer interface does not match the current draft.');
      await operation(draft.session, async () => {
        const tests = { ping: hooks.testUplinkInternetPing, traffic: hooks.testPeerTraffic, publicIp: hooks.testUplinkPublicIp };
        if (tests[action]) await tests[action](name);
        else if (action === 'route') await hooks.saveMullvadUpstream(name, draft.session);
        else throw new Error('Unknown peer action.');
        check(draft.session);
        await hooks.loadInterfacePanel({}, draft.session);
      });
    },
    async managedPeer(token) {
      const draft = getDraft(token);
      const current = await hooks.readToolInterface({ ...draft.session, iface: draft.target });
      check(draft.session);
      return hooks.openTunnelCreate('wireguard', current);
    },
    async import(generation, files, name, keepalive, progress) {
      const session = capture(generation);
      return operation(session, () => hooks.importInterfaceFiles(files, name, keepalive, progress, session));
    },
    async dnsSettings(generation, name) {
      const session = capture(generation); session.iface = target(name);
      const row = await hooks.readToolInterface(session);
      if (/^mv-wg-/i.test(name) || isNodeOnlyPeer(row) || isServerNodeInterface(row) || !hooks.isManagedWireguardInterface(row)) {
        throw new Error('تنظیم DNS برای این اینترفیس در دسترس نیست.');
      }
      const settings = await hooks.readConsoleDnsSettings(row, session);
      return { token: remember(session, row), ...settings };
    },
    async dnsSetupStatus(token) {
      const { session } = getDraft(token);
      const stage = await hooks.checkSmartDnsContainer(session);
      check(session);
      return stage;
    },
    async saveDnsSettings(token, settings, setupAction) {
      const { session } = getDraft(token);
      const addresses = settings?.addresses;
      if (typeof settings?.enabled !== 'boolean' || !Array.isArray(addresses) || addresses.length !== 2) {
        throw new Error('تنظیمات DNS نامعتبر است.');
      }
      const manual = addresses.some(Boolean);
      if (manual && (!addresses.every(ip => isPrivateLan(ip) && String(ip).split('.').every(part => String(Number(part)) === part))
          || new Set(addresses).size !== 2)) {
        throw new Error('دو آدرس IPv4 خصوصی و متفاوت وارد کنید یا هر دو فیلد را خالی بگذارید.');
      }
      return operation(session, async () => {
        const row = await hooks.readToolInterface(session);
        check(session);
        if (isNodeOnlyPeer(row) || isServerNodeInterface(row)) throw new Error('نوع اینترفیس تغییر کرده است.');
        if (settings.enabled) {
          const stage = await hooks.checkSmartDnsContainer?.(session, setupAction);
          if (stage && stage !== 'ready') return { stage };
        }
        const resolved = manual || settings.enabled ? await hooks.validateConsoleDnsAddresses(row, addresses, session) : [];
        const smart = settings.enabled || hooks.consoleDnsConfiguration?.(row)?.mode === 'smart';
        const config = { enabled: settings.enabled, addresses: resolved, ...(smart ? { mode: 'smart' } : {}) };
        const comment = hooks.consoleDnsSettingsComment(row, config);
        if (comment !== row.comment) {
          await hooks.apiFetch('/interface/wireguard/' + hooks.assertId(row['.id']), 'PATCH', { comment }, 8000, session);
          if ((await hooks.readToolInterface(session)).comment !== comment) throw new Error('تنظیمات DNS روی روتر تأیید نشد.');
        }
        check(session);
        await hooks.applySingleInterfaceDns({ ...row, comment }, session);
        check(session);
        hooks.showRelayToast('تنظیمات DNS ذخیره شد', row.name);
      });
    },
    async tool(generation, name, kind) {
      const session = capture(generation); session.iface = target(name);
      const row = await hooks.readToolInterface(session);
      return { token: remember(session, row), name, kind, mtu: row.mtu || '' };
    },
    async toolPing(token, raw, size) {
      const { session } = getDraft(token);
      if (raw.includes('/') || (size !== undefined && !hooks.isIpv4(raw))) throw new Error('یک آدرس IP معتبر وارد کنید.');
      const address = hooks.ipOnly(hooks.parseWireGuardAddress(raw.trim(), false).address);
      const current = await hooks.readToolInterface(session); check(session);
      if (hooks.isTrue(current.disabled)) throw new Error('اینترفیس غیرفعال است.');
      const result = await hooks.pingToolInterface(session, address, size === undefined ? {} : { size: String(size), 'do-not-fragment': 'yes' });
      getDraft(token);
      const sample = hooks.summarizePing(result);
      return { received: sample.received, avg: sample.avg || '', milliseconds: hooks.pingMilliseconds(sample.avg) };
    },
    async toolMtu(token, mtu) {
      const { session } = getDraft(token);
      if (!Number.isInteger(mtu) || mtu < 68 || mtu > 65535) throw new Error('MTU نامعتبر است.');
      await operation(session, async () => {
        const current = await hooks.readToolInterface(session); check(session);
        if (Number(current.mtu) !== mtu) {
          await hooks.apiFetch('/interface/wireguard/' + hooks.assertId(current['.id']), 'PATCH', { mtu: String(mtu) }, 8000, session);
          if (Number((await hooks.readToolInterface(session)).mtu) !== mtu) throw new Error('مقدار MTU روی روتر تأیید نشد.');
        }
        check(session); await hooks.loadInterfacePanel({}, session);
        check(session); hooks.showRelayToast('MTU ذخیره شد', session.iface.name + ' · ' + mtu);
      });
    },
    async syncNodeWireguard(generation, server, parentId, peerId) {
      const session = capture(generation);
      await operation(session, async () => {
        try {
          await hooks.syncNodeWireguard(server, parentId, session, peerId);
        } finally {
          check(session);
          await hooks.loadInterfacePanel({}, session);
          check(session);
          void hooks.loadWireguardSection().catch(error => hooks.setPollStatus(error.message));
        }
      });
    },
    async action(action, generation, name, value) {
      const session = capture(generation);
      if (action === 'dns') return hooks.applyInterfaceDns(session);
      if (action === 'pingAll') return hooks.pingAllInterfaces(session);
      if (action === 'restartAll') return operation(session, async () => {
        try { await hooks.restartWireguardInterfaces(session); }
        finally { check(session); await hooks.loadInterfacePanel({}, session); }
        check(session);
        hooks.showRelayToast('راه‌اندازی مجدد WireGuard انجام شد');
        void hooks.loadWireguardSection().catch(error => hooks.setPollStatus(error.message));
      });
      if (action === 'createTunnel') return hooks.openTunnelCreate('wireguard');
      const row = target(name);
      if (action === 'modem') return hooks.changeInterfaceModem(name, value, session);
      const tests = { ping: hooks.testUplinkInternetPing, traffic: hooks.testPeerTraffic, publicIp: hooks.testUplinkPublicIp };
      if (tests[action]) { await tests[action](name); check(session); return; }
      return operation(session, async () => {
        if (action === 'route') await hooks.saveMullvadUpstream(name, session);
        else if (action === 'power') await hooks.setPeerDisabledState(name, !hooks.isTrue(row.disabled), undefined, session);
        else if (action === 'restart') await hooks.bounceWireGuardInterface(name, session);
        else if (action === 'remove') {
          if (!await hooks.removeUplink(row, session)) return false;
          check(session);
          await hooks.loadInterfacePanel({}, session);
          return true;
        }
        else throw new Error('Unknown interface action.');
        check(session); await hooks.loadInterfacePanel({}, session);
        check(session); void hooks.loadWireguardSection().catch(error => hooks.setPollStatus(error.message));
      });
    },
    async pingNodePeers(generation, peers, progress, quiet = true) {
      const session = capture(generation);
      await operation(session, async () => {
        for (const [index, peer] of peers.entries()) {
          check(session);
          if (peer.target && !hooks.isIpv4(peer.target)) throw new Error('آدرس تونلی نود نامعتبر است.');
          progress(index, peers.length);
          await hooks.testUplinkInternetPing(target(peer.name).name, quiet, peer.target);
        }
        check(session);
        progress(peers.length, peers.length);
      });
    },
    async removeNodePeerExits(generation, names, onRemoved, options = {}) {
      const session = capture(generation);
      await operation(session, async () => {
        try {
          for (const name of names) {
            check(session);
            if (!await hooks.removeUplink(target(name), session, { confirm: false, refresh: false,
              ...(options.serverRemoved?.includes(name) ? { serverRemoved: true } : {}),
              ...(hooks.finishNodePeerRemoval ? { deferEndpointSync: true } : {}) })) {
              throw new Error('حذف خروجی Peer کامل نشد.');
            }
            onRemoved(name);
          }
        } finally {
          check(session);
          try {
            if (hooks.finishNodePeerRemoval) await hooks.finishNodePeerRemoval(session);
          } finally {
            check(session);
            await hooks.loadInterfacePanel({}, session);
            check(session);
            void hooks.refreshAll().catch(error => hooks.setPollStatus(error.message));
          }
        }
      });
    },
    async manageAgentPeer(generation, server, parentId, peerId, action, name) {
      const session = capture(generation);
      await operation(session, async () => {
        let current;
        let wasEnabled = false;
        if (name) {
          current = await hooks.readToolInterface({ ...session, iface: target(name) });
          const comment = String(current.comment || '');
          let metadata;
          try { metadata = JSON.parse(comment.slice(comment.indexOf(' {') + 1)); } catch { /* No managed peer metadata. */ }
          if (!matchesAgentPeer(metadata, server, parentId, peerId)) {
            throw new Error('اینترفیس CHR به این Peer تعلق ندارد.');
          }
          check(session);
          wasEnabled = !hooks.isTrue(current.disabled);
          await hooks.setPeerDisabledState(name, true, [current], session);
        }
        try {
          check(session);
          try {
            await hooks.requestAgentPeer(server.id, { action, id: peerId });
          } catch (error) {
            check(session);
            if (wasEnabled) {
              await hooks.setPeerDisabledState(name, false, undefined, session);
            }
            throw error;
          }
          check(session);
          if (current && action !== 'stop') {
            await hooks.attachAgentPeer(server.id, parentId, peerId, name);
            check(session);
            await hooks.setPeerDisabledState(name, false, [current], session);
          }
        } finally {
          check(session);
          await hooks.loadInterfacePanel({}, session);
        }
        check(session);
        void hooks.loadWireguardSection().catch(error => hooks.setPollStatus(error.message));
      });
    },
    async attachAgentPeer(generation, serverId, parentId, peerId) {
      const session = capture(generation);
      await operation(session, async () => {
        await hooks.attachAgentPeer(serverId, parentId, peerId);
        check(session);
        await hooks.loadInterfacePanel({}, session);
        check(session);
        void hooks.loadWireguardSection().catch(error => hooks.setPollStatus(error.message));
      });
    },
    openTunnelCreate(generation, protocol, target, serverNode) {
      capture(generation);
      return serverNode ? hooks.openTunnelCreate(protocol, target, true) : hooks.openTunnelCreate(protocol, target);
    },
  };
  return { bridge, invalidate: () => drafts.clear() };
}
