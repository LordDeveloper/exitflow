export function createDeviceAssignment(hooks, requests) {
  async function makeLeaseStatic(leaseId, dynamic, session) {
    const { apiFetch, assertCurrent } = requests.bind(session);
    const id = hooks.assertId(leaseId);
    if (!dynamic) return;
    let lastError;
    for (const [path, method, body] of [
      ['/ip/dhcp-server/lease/make-static', 'POST', { '.id': id }],
      ['/ip/dhcp-server/lease/make-static', 'POST', { numbers: id }],
      ['/ip/dhcp-server/lease/' + id, 'PATCH', { dynamic: 'false' }],
    ]) {
      try { await apiFetch(path, method, body); return; }
      catch (error) {
        assertCurrent();
        lastError = error;
        if (/not dynamic|already static|cannot make|can not make/i.test(error.message)) return;
      }
    }
    throw lastError || new Error('ثابت کردن DHCP lease ناموفق بود');
  }

  async function removeGameSplitIp(ip, session) {
    const { apiList, deleteById } = requests.bind(session);
    for (const row of await apiList('/ip/firewall/address-list?.proplist=.id,list,address')) {
      if (row['.id'] && hooks.peerFromGameList(row.list) && hooks.sameIp(row.address, ip)) {
        await deleteById('/ip/firewall/address-list', row['.id']);
      }
    }
  }

  async function flushClientConnections(ip, { preserveGateways = false } = {}, session) {
    const router = requests.bind(session);
    const ips = ip instanceof Set ? ip : new Set([ip]);
    if (!ips.size) return 0;
    const [connections, nat] = await Promise.all([
      router.apiList('/ip/firewall/connection?.proplist=.id,src-address,dst-address,reply-dst-address'),
      preserveGateways ? router.apiList('/ip/firewall/nat?.proplist=src-address,dst-address,to-addresses,comment,disabled') : [],
    ]);
    const gateways = nat.filter(row => !hooks.isTrue(row.disabled) && String(row.comment || '').startsWith(hooks.gatewayTag() + 'nat '));
    const matches = connections.filter(row => row['.id']
      && (ips.has(hooks.ipOnly(row['src-address'])) || ips.has(hooks.ipOnly(row['dst-address'])))
      && !gateways.some(rule => hooks.matchesGatewayFlow(rule, row) && hooks.ipOnly(row['reply-dst-address']) === rule['to-addresses']));
    let removed = 0;
    await hooks.mapPool(matches, 6, async row => {
      try { await router.deleteById('/ip/firewall/connection', row['.id']); removed += 1; }
      catch { router.assertCurrent(); /* A tracked connection may close before deletion. */ }
    });
    router.assertCurrent();
    return removed;
  }

  async function ensureFibTable(name, session) {
    const { apiList, apiFetch } = requests.bind(session);
    const row = (await apiList('/routing/table?.proplist=.id,name,fib')).find(item => item.name === name);
    if (!row) await apiFetch('/routing/table', 'PUT', { name, fib: 'yes' });
    else if (!hooks.isTrue(row.fib) && row['.id']) {
      await apiFetch('/routing/table/' + hooks.assertId(row['.id']), 'PATCH', { fib: 'yes' });
    }
  }

  async function ensureAddressPrefixes(list, prefixes, comment, session) {
    const { apiList, apiFetch, assertCurrent } = requests.bind(session);
    const rows = await apiList('/ip/firewall/address-list?list=' + encodeURIComponent(list) + '&.proplist=address,disabled,comment');
    const have = new Set(rows.filter(row => !hooks.isTrue(row.disabled)).map(row => hooks.normPrefix(row.address)));
    const missing = prefixes.filter(prefix => !have.has(hooks.normPrefix(prefix)));
    await hooks.mapPool(missing, 4, async address => {
      try { await apiFetch('/ip/firewall/address-list', 'PUT', { list, address, comment }); }
      catch (error) { assertCurrent(); if (!/already/i.test(error.message)) throw error; }
    });
    assertCurrent();
    return missing.length;
  }

  async function assignClient(ip, target, host, leaseId, dynamic, gameOnly = false, session) {
    const router = requests.bind(session);
    session = router.session;
    const modemId = hooks.clientModemKey(target);
    const modem = hooks.modemByKey(hooks.modems(), modemId);
    if (modemId && (!modem || !hooks.isIpv4(modem.chrAddress))) throw new Error('مودم انتخاب‌شده در دسترس نیست.');
    if (target && !modem && !hooks.isClientRouteTarget(target) && !hooks.isSstp(target)) throw new Error('مسیر خروجی نامعتبر است.');
    if (gameOnly && (modem || hooks.isSstp(target))) throw new Error('مسیر جداگانهٔ بازی برای این انتخاب در دسترس نیست.');
    if (gameOnly && !target) throw new Error('اول اینترفیس خروجی را انتخاب کن');
    const notes = [];
    const warnings = [];
    if (target) {
      try {
        if (modem) await hooks.ensureClientModemPath(target, modem, session);
        else if (hooks.isSstp(target)) {
          const config = (await hooks.readSstp(session)).get(target);
          router.assertCurrent();
          if (!config || hooks.isTrue(config.row.disabled)) throw new Error('اینترفیس SSTP در دسترس نیست یا غیرفعال است.');
          await hooks.sstpTransaction(undo => hooks.sstpEnsurePath(session, config, undo));
          router.assertCurrent();
          if (!hooks.isTrue(config.row.running)) warnings.push('تونل SSTP هنوز متصل نشده است.');
        } else {
          const prepared = await (gameOnly ? hooks.ensureGamePath(target, session) : hooks.ensurePeerDataPath(target, session));
          router.assertCurrent();
          notes.push(...prepared.notes);
          warnings.push(...prepared.warnings);
        }
      } catch (error) {
        router.assertCurrent();
        throw new Error((modem ? 'آماده‌سازی مسیر مودم: ' : gameOnly ? 'آماده‌سازی مسیر بازی: ' : 'آماده‌سازی مسیر Peer: ') + error.message);
      }
      if (dynamic && !hooks.isSstp(target)) {
        try {
          if (!leaseId) throw new Error('شناسه DHCP lease پیدا نشد');
          await makeLeaseStatic(leaseId, true, session);
        } catch (error) {
          router.assertCurrent();
          warnings.push('DHCP ثابت نشد. تخصیص برای IP فعلی اعمال می‌شود: ' + error.message);
        }
      }
    }
    const path = '/ip/firewall/address-list';
    const read = async () => (await router.apiList(path + '?.proplist=.id,list,address,disabled'))
      .filter(row => row['.id'] && !hooks.isSstp(row.list) && hooks.isClientAddressList(row.list) && hooks.sameIp(row.address, ip));
    let changedSstp;
    try {
      changedSstp = !gameOnly && await hooks.sstpChangeAssignment(ip, target, host, session);
      router.assertCurrent();
      if (!changedSstp) {
        await removeGameSplitIp(ip, session);
        let mine = await read();
        let keep = !gameOnly && target && mine.find(row => row.list === target && !hooks.isTrue(row.disabled));
        if (!gameOnly && target && !keep) {
          const disabled = mine.find(row => row.list === target);
          if (disabled) await router.apiFetch(path + '/' + hooks.assertId(disabled['.id']), 'PATCH', { disabled: 'no' });
          else await router.apiFetch(path, 'PUT', { list: target, address: ip, comment: hooks.safeComment(host) });
          mine = await read();
          keep = mine.find(row => row.list === target && !hooks.isTrue(row.disabled));
          if (!keep) throw new Error(`IP ${ip} در فهرست ${target} تأیید نشد`);
        }
        for (const row of mine) if (row['.id'] !== keep?.['.id']) await router.deleteById(path, row['.id']);
        if (gameOnly) await router.apiFetch(path, 'PUT', { list: hooks.gameListName(target), address: ip, comment: hooks.safeComment(host) });
      }
    } catch (error) {
      router.assertCurrent();
      throw new Error('ثبت تخصیص در Address List: ' + error.message);
    }
    let removed = changedSstp?.removed || 0;
    try { removed += await flushClientConnections(ip, { preserveGateways: true }, session); }
    catch (error) {
      router.assertCurrent();
      warnings.push('تخصیص ثبت شد، اما بستن اتصال‌های قبلی ناموفق بود: ' + error.message);
    }
    try { await hooks.syncConsoleDnsClients(undefined, session); router.assertCurrent(); }
    catch (error) {
      router.assertCurrent();
      warnings.push('فهرست DNS کنسول به‌روز نشد: ' + error.message);
    }
    return { removed, notes, warnings };
  }
  return { assignClient, makeLeaseStatic, removeGameSplitIp, flushClientConnections, ensureFibTable, ensureAddressPrefixes };
}
