export function createInterfaceEditor({ hooks, state }) {
  const { interfaceRequests, readUplinks, readInterfaceAddresses, assertInterfaceSession,
    isTrue, publicInterfacePeer, parseWireGuardAddress, validateInterfaceName,
    parseExitConfig, applyExitConfig, newWireguardInterfaceTag, upstreamInterfaceTag,
    moveInterfacePing, saveInterfacePublicIps, loadInterfacePanel, loadWireguardSection,
    showRelayToast } = hooks;

  async function readInterfaceDraft(target, session) {
    const { apiList } = interfaceRequests(session);
    const [[interfaces], peers, addresses] = await Promise.all([
      readUplinks(session),
      apiList('/interface/wireguard/peers?.proplist=.id,comment,interface,public-key,endpoint-address,endpoint-port,allowed-address,persistent-keepalive,disabled'),
      target ? readInterfaceAddresses(target.name, false, session) : [],
    ]);
    assertInterfaceSession(session);
    const iface = target ? interfaces.find(row => row['.id'] === target['.id'] && row.name === target.name) : null;
    if (target && !iface) throw new Error('اینترفیس در روتر پیدا نشد.');
    let suffix = 1;
    while (interfaces.some(row => row.name === 'wireguard-' + suffix)) suffix++;
    const publicTarget = iface ? Object.fromEntries(['.id', 'name', 'mtu', 'listen-port', 'disabled', 'comment'].map(key => [key, iface[key] || ''])) : null;
    return { target: publicTarget, name: iface?.name || 'wireguard-' + suffix, mtu: iface?.mtu || '1420',
      port: iface?.['listen-port'] || '', disabled: isTrue(iface?.disabled),
      addresses: addresses.map(row => row.address).join('\n'), peers: peers.filter(peer => iface && peer.interface === iface.name).map(publicInterfacePeer) };
  }

  function readManualInterfaceConfig(values, peerValues) {
    const fields = { get: key => String(values[key] ?? ''), has: key => Boolean(values[key]) };
    const settings = { mtu: fields.get('mtu'), disabled: fields.has('interface-disabled') ? 'yes' : 'no' };
    if (fields.get('listen-port')) settings['listen-port'] = fields.get('listen-port');
    const key = value => {
      if (!/^[A-Za-z0-9+/]{43}=$/.test(value)) throw new Error('فرمت یکی از کلیدهای WireGuard نامعتبر است.');
      return value;
    };
    const privateKey = fields.get('private-key').trim();
    if (privateKey) settings['private-key'] = key(privateKey);
    const addresses = fields.get('addresses').split(/[\s,]+/).filter(Boolean).map(value => parseWireGuardAddress(value));
    const peers = peerValues.map(group => {
      const value = name => String(group.values[name] ?? '').trim();
      const checked = name => Boolean(group.values[name]);
      const endpoint = value('endpoint-address');
      const port = value('endpoint-port');
      if (endpoint.includes(':')) parseWireGuardAddress(endpoint, false);
      else if (endpoint && !/^[a-z0-9.-]+$/i.test(endpoint)) throw new Error('آدرس Endpoint نامعتبر است.');
      if (endpoint && !Number(port)) throw new Error('برای آدرس Endpoint پورت معتبر وارد کنید.');
      const allowed = value('allowed-address').split(/[\s,]+/).filter(Boolean).map(address => parseWireGuardAddress(address, false).address);
      if (!allowed.length) throw new Error('برای هر Peer دست‌کم یک Allowed IP وارد کنید.');
      const peer = { 'public-key': key(value('public-key')), 'endpoint-address': endpoint, 'endpoint-port': port || '0',
        'allowed-address': allowed.join(','), 'persistent-keepalive': value('persistent-keepalive') + 's', disabled: checked('disabled') ? 'yes' : 'no' };
      const psk = value('preshared-key');
      if (psk && checked('clear-preshared-key')) throw new Error('برای کلید مشترک، حذف یا جایگزینی را انتخاب کنید.');
      if (psk) peer['preshared-key'] = key(psk);
      else if (checked('clear-preshared-key')) peer['preshared-key'] = '';
      return { id: group.id, fields: peer };
    });
    return { settings, addresses: [...new Map(addresses.map(row => [row.address, row])).values()], peers };
  }

  async function saveInterfaceDraft(input, target, session) {
    const name = validateInterfaceName(input.name);
    const file = input.file;
    const fromFile = input.mode === 'file';
    if (fromFile && (!file || file.size > 65536)) throw new Error('یک فایل کانفیگ حداکثر ۶۴ کیلوبایتی انتخاب کنید.');
    const config = fromFile ? parseExitConfig(await file.text()) : readManualInterfaceConfig(input.values, input.peers);
    assertInterfaceSession(session);
    await applyExitConfig(config, name, target, !target, newWireguardInterfaceTag, session);
    assertInterfaceSession(session);
    if (target && name !== target.name) {
      moveInterfacePing(target.name, name);
      const previousIp = state.interfacePublicIps.get(target.name);
      if (previousIp) { state.interfacePublicIps.delete(target.name); state.interfacePublicIps.set(name, previousIp); saveInterfacePublicIps(); }
    }
    if (target) state.peerTrafficTests.delete(target.name);
    state.consoleDnsSignature = '';
    if (await loadInterfacePanel({ provisionDns: Boolean(target) }, session)) {
      assertInterfaceSession(session);
      state.status = target ? 'تغییرات ' + name + ' ذخیره شد.' : 'اینترفیس ' + name + ' ایجاد شد.';
    }
    assertInterfaceSession(session);
    void loadWireguardSection();
  }

  function exitNameFromFile(file) {
    return file.name.replace(/\.[^.]+$/, '').replace(/[^A-Za-z0-9_.-]/g, '-').slice(0, 63);
  }

  async function importInterfaceFiles(files, singleName, keepalive, progress, session) {
    assertInterfaceSession(session);
    if (!files.length) return [];
    if (keepalive && (!/^\d{1,5}$/.test(keepalive) || Number(keepalive) > 65535)) throw new Error('Persistent Keepalive نامعتبر است.');
    const heading = 'وارد کردن کانفیگ WireGuard';
    let applied = 0;
    const rejectedFiles = [];
    const errors = [];
    try {
      for (const [index, file] of files.entries()) {
        assertInterfaceSession(session);
        progress(`در حال بررسی ${index + 1} از ${files.length}…`);
        try {
          if (file.size > 65536) throw new Error('حجم کانفیگ باید حداکثر ۶۴ کیلوبایت باشد.');
          const config = parseExitConfig(await file.text());
          assertInterfaceSession(session);
          config.peer['persistent-keepalive'] = (keepalive || '1') + 's';
          const name = validateInterfaceName(files.length > 1 ? exitNameFromFile(file) : singleName);
          await applyExitConfig(config, name, null, true, upstreamInterfaceTag, session);
          applied++;
        } catch (error) {
          assertInterfaceSession(session);
          rejectedFiles.push(file); errors.push(file.name + ' · ' + error.message);
        }
      }
      const summary = `${applied} کانفیگ اعمال شد · ${rejectedFiles.length} فایل اعمال نشد`;
      let dnsReady = true;
      if (applied) {
        progress('در حال ساخت DNS…'); dnsReady = await loadInterfacePanel({ provisionDns: true }, session);
        assertInterfaceSession(session); void loadWireguardSection();
      } else if (rejectedFiles.length) await loadInterfacePanel({}, session);
      assertInterfaceSession(session);
      if (!dnsReady) errors.push('ساخت DNS کامل نشد. جزئیات روی کارت اینترفیس آمده است.');
      showRelayToast(summary, errors.join(' | '), errors.length > 0, errors.length ? 12000 : 5000);
      progress(summary + (errors.length ? ' · ' + errors.join(' | ') : ''));
      return rejectedFiles;
    } catch (error) {
      assertInterfaceSession(session);
      showRelayToast(heading, [...errors, error.message].join(' | '), true, 12000);
      throw error;
    }
  }
  return { readInterfaceDraft, readManualInterfaceConfig, saveInterfaceDraft, exitNameFromFile, importInterfaceFiles };
}
