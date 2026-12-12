export function createProbe(ctx) {
  const { chrFormatIp, chrCidr, discoverModems, modemRecord, isDashboardAddress, dashboardHost, ensureModemPath, setChrDhcpStatus, isTrue, ipOnly, apiList, apiFetch, assertId, deleteById, getBaseUrl, asList, asId } = ctx;

  function hostInterfaces(state) {
      const names = new Set(state?.eligible || []);
      for (const row of state?.ifaceRows || []) {
          if (row.disabled || !row.name) continue;
          if (!['ether', 'bridge', 'vlan'].includes(row.type)) continue;
          names.add(row.name);
      }
      return [...names].sort();
  }

  function clientInterfaces(state) {
      const modemIfaces = new Set(discoverModems(state).map(modem => modem.iface));
      return [...state.eligible].filter(name => !modemIfaces.has(name)).sort();
  }

  function pingAnswered(result) {
      return asList(result).some(row => {
          const received = Number(row.received);
          if (Number.isFinite(received) && received > 0) return true;
          const status = String(row.status || '').toLowerCase();
          if (status.includes('timeout') || status.includes('unreachable') || status.includes('error')) return false;
          return Boolean(row.time) || status.includes('echo');
      });
  }

  function staticModemAddress(rows, iface, cidr, gateway) {
      return rows.find(row => {
          if (row.interface !== iface || isTrue(row.disabled) || isTrue(row.invalid) || isTrue(row.dynamic)) return false;
          if (row.comment === 'CHR management access') return false;
          try {
              const parsed = chrCidr(row.address);
              return parsed.subnet === cidr.subnet && parsed.host !== gateway;
          } catch { return false; }
      });
  }

  function pickProbeAddress(cidr, gateway, occupied) {
      for (let value = cidr.network + cidr.size - 2; value > cidr.network; value -= 1) {
          const ip = chrFormatIp(value);
          if (ip !== gateway && !occupied.has(ip)) return ip;
      }
      throw new Error('در ' + cidr.subnet + ' آدرس آزادی برای تست CHR پیدا نشد.');
  }

  function sameCidrAddress(row, wanted) {
      try {
          const parsed = chrCidr(row.address);
          const target = chrCidr(wanted);
          return parsed.host === target.host && parsed.prefix === target.prefix;
      } catch { return false; }
  }

  function protectsDashboard(row, host) {
      return row.comment === 'CHR management access' || (host && ipOnly(row.address) === host);
  }

  async function placeChrAddress(iface, wanted, comment) {
      const host = dashboardHost();
      const rows = await apiList('/ip/address?.proplist=.id,address,interface,comment,dynamic,disabled');
      const matches = rows.filter(row => row['.id'] && !isTrue(row.dynamic) && sameCidrAddress(row, wanted));
      const session = matches.find(row => protectsDashboard(row, host));
      if (session) return session.address;
      const onTarget = matches.find(row => row.interface === iface);
      if (onTarget) {
          if (onTarget.comment !== comment || isTrue(onTarget.disabled)) {
              await apiFetch('/ip/address/' + assertId(onTarget['.id']), 'PATCH', { comment, disabled: 'no' });
          }
          for (const row of matches) {
              if (row !== onTarget) await deleteById('/ip/address', row['.id']);
          }
          return onTarget.address;
      }
      if (matches[0]) {
          await apiFetch('/ip/address/' + assertId(matches[0]['.id']), 'PATCH', { interface: iface, comment, disabled: 'no' });
          for (const row of matches.slice(1)) await deleteById('/ip/address', row['.id']);
          return matches[0].address || wanted;
      }
      await apiFetch('/ip/address', 'PUT', { address: wanted, interface: iface, comment });
      return wanted;
  }

  async function addProbeAddress(iface, ip, prefix, comment = 'Exitflow modem probe') {
      const created = await apiFetch('/ip/address', 'PUT', {
          address: ip + '/' + prefix, interface: iface, comment
      });
      let id = asId(created);
      if (!id || !/^\*[0-9A-Fa-f]+$/.test(String(id))) {
          const rows = await apiList('/ip/address?.proplist=.id,address,interface,comment');
          id = rows.find(row => row.interface === iface && row.comment === comment && ipOnly(row.address) === ip)?.['.id'] || null;
      }
      return id;
  }

  async function pingFromInterface(gateway, iface, src) {
      const body = { address: gateway, interface: iface, count: '1' };
      if (src) body['src-address'] = src;
      for (let attempt = 0; attempt < 2; attempt += 1) {
          try {
              if (pingAnswered(await apiFetch('/ping', 'POST', body, 12000))) return true;
          } catch { /* the first packets can miss while ARP is still resolving */ }
          if (attempt === 0) await new Promise(resolve => setTimeout(resolve, 700));
      }
      return false;
  }

  async function detectNewModem(state, raw) {
      const text = raw.includes('/') ? raw : raw + '/24';
      const cidr = chrCidr(text);
      const gateway = cidr.host;
      const existingModems = discoverModems(state);
      if (existingModems.some(modem => modem.gateway === gateway)) {
          throw new Error('مودمی با این گیت‌وی از قبل ثبت شده است.');
      }
      const conflicts = existingModems.find(modem => {
          const existing = modem.cidr || chrCidr(modem.subnet);
          return existing.contains(gateway) || cidr.contains(existing.host);
      });
      if (conflicts) throw new Error('شبکهٔ مودم جدید با شبکهٔ مودم ' + conflicts.gateway + ' هم‌پوشانی دارد.');
      const [interfaces, bridgePorts] = await Promise.all([
          apiList('/interface?.proplist=name,type,disabled,running'),
          apiList('/interface/bridge/port?.proplist=interface,bridge,disabled')
      ]);
      const bridges = new Map(bridgePorts.filter(row => !isTrue(row.disabled))
          .map(row => [row.interface, row.bridge]));
      const physical = interfaces.filter(row => ['ether', 'vlan'].includes(row.type)
          && !isTrue(row.disabled) && row.name !== 'ef-dns');
      const host = dashboardHost();
      const accessPorts = new Set((state.allAddresses || [])
          .filter(row => !isTrue(row.invalid) && isDashboardAddress(row, host))
          .map(row => row.interface));
      const linked = new Set(physical.filter(row => row.running === undefined || isTrue(row.running)).map(row => row.name));
      const ordered = [...physical].sort((a, b) => {
          const rank = name => accessPorts.has(name) ? 0 : linked.has(name) ? 1 : 2;
          return rank(a.name) - rank(b.name) || a.name.localeCompare(b.name);
      });
      if (!ordered.length) throw new Error('اینترفیس آزادی برای تست مودم پیدا نشد.');
      const activeMain = existingModems.filter(modem => modem.mainDefault && !modem.disabled);
      const incumbent = activeMain.length === 1 ? activeMain[0] : null;
      const verifiedBefore = incumbent ? (await ctx.pingModemInternet(incumbent, true)).received > 0 : false;
      let interrupted = false;
      const tested = new Set();
      let hit = '';
      let address = '';
      let addedAddressId = null;
      const tried = [];
      for (const row of ordered) {
          const iface = row.name;
          const holdIface = bridges.get(iface) || iface;
          if (tested.has(holdIface)) continue;
          tested.add(holdIface);
          let probeId = null;
          let probeSource = '';
          let answered = false;
          let cleanupError;
          try {
              const fresh = await apiList('/ip/address?.proplist=.id,address,interface,dynamic,disabled,invalid,comment');
              const present = staticModemAddress(fresh, holdIface, cidr, gateway);
              if (!present && fresh.some(item => {
                  if (item.interface === holdIface || isTrue(item.disabled) || isTrue(item.invalid)) return false;
                  try {
                      const existing = chrCidr(item.address);
                      return existing.contains(gateway) || cidr.contains(existing.host);
                  } catch { return false; }
              })) {
                  tried.push(holdIface + ': هم‌پوشانی با شبکهٔ یک اینترفیس دیگر');
                  continue;
              }
              let source = '';
              if (present) {
                  source = chrCidr(present.address).host;
              } else {
                  const arp = await apiList('/ip/arp?.proplist=address,interface,mac-address');
                  const occupied = new Set([
                      ...fresh.map(item => ipOnly(item.address)),
                      ...arp.filter(item => item.interface === holdIface && item['mac-address']).map(item => ipOnly(item.address))
                  ]);
                  if (host) occupied.add(host);
                  // The same LAN may already use .254 on a device outside CHR.
                  for (let attempt = 0; attempt < 4; attempt++) {
                      const candidate = pickProbeAddress(cidr, gateway, occupied);
                      const reply = await apiFetch('/ping', 'POST', { address: candidate, interface: holdIface,
                          'arp-ping': 'yes', count: '1' }, 2500).catch(error => {
                          ctx.captureNetworkSession().assertCurrent();
                          if (/unknown|not supported|invalid argument|timeout|زمان اتصال/i.test(error.message)) return [];
                          throw error;
                      });
                      if (!pingAnswered(reply)) {
                          source = candidate;
                          break;
                      }
                      occupied.add(candidate);
                  }
                  if (!source) throw new Error('آدرس آزاد برای CHR پیدا نشد.');
                  setChrDhcpStatus('آدرس موقت ' + source + '/' + cidr.prefix + ' روی ' + holdIface + ' ساخته می‌شود…');
                  probeSource = source;
                  probeId = await addProbeAddress(holdIface, source, cidr.prefix);
                  await new Promise(resolve => setTimeout(resolve, 800));
              }
              setChrDhcpStatus('پینگ ' + gateway + ' از ' + holdIface + ' با ' + source + '…');
              answered = await pingFromInterface(gateway, holdIface, source);
              if (answered && probeId && verifiedBefore) {
                  // A new CHR address installs a connected route even before
                  // we create the modem's dedicated routing table.
                  const first = await ctx.pingModemInternet(incumbent, true);
                  if (!first.received && !(await ctx.pingModemInternet(incumbent, true)).received) {
                      interrupted = true;
                      throw new Error('پس از افزودن آدرس CHR، مسیر مودم قبلی ' + incumbent.gateway + ' پاسخ نداد.');
                  }
              }
              if (answered && probeId) {
                  await apiFetch('/ip/address/' + assertId(probeId), 'PATCH', {
                      comment: 'Exitflow modem ' + gateway + ' ' + iface
                  });
              }
              if (answered) {
                  if (!present && !probeId) throw new Error('آدرس آزمایشی روی روتر پیدا نشد.');
                  hit = holdIface;
                  address = present?.address || source + '/' + cidr.prefix;
                  addedAddressId = probeId;
              }
              tried.push(iface + ' با ' + source + (answered ? ' جواب داد' : ' جواب نداد'));
          } catch (error) {
              answered = false;
              tried.push(iface + ': ' + error.message);
          } finally {
              if (!hit && (probeId || probeSource)) {
                  const cleanup = ctx.cleanupContext();
                  try {
                      if (!probeId) {
                          const rows = await cleanup.apiList('/ip/address?.proplist=.id,address,interface,comment');
                          probeId = rows.find(item => item.interface === holdIface && item.comment === 'Exitflow modem probe'
                              && item.address === probeSource + '/' + cidr.prefix)?.['.id'];
                      }
                      if (probeId) await cleanup.deleteById('/ip/address', probeId);
                  } catch (error) {
                      cleanupError = error;
                  }
              }
          }
          ctx.captureNetworkSession().assertCurrent();
          if (cleanupError) throw new Error('پاک‌سازی آدرس آزمایشی مودم روی CHR تأیید نشد: ' + cleanupError.message);
          if (interrupted) {
              throw new Error('افزودن مودم متوقف شد تا مسیر مودم قبلی حفظ شود. ' + tried.at(-1));
          }
          if (hit) break;
      }
      if (!hit) {
          throw new Error(gateway + ' از این پورت‌ها جواب نگرفت: ' + tried.join('، ') + '.');
      }
      setChrDhcpStatus('مودم روی ' + hit + ' است. آدرس روی همین پورت می‌ماند…');
      const modem = modemRecord(gateway, hit, address);
      try {
          await ensureModemPath(modem, { preserveDefault: true });
      } catch (error) {
          if (addedAddressId) {
              try { await ctx.cleanupContext().deleteById('/ip/address', addedAddressId); }
              catch (cleanupError) {
                  throw new Error(error.message + ' · پاک‌سازی آدرس تازه ناموفق بود: ' + cleanupError.message);
              }
          }
          throw error;
      }
      return 'مودم ' + gateway + ' روی ' + hit + ' اضافه شد.';
  }

  async function ensureStaticModemAddress(state, gateway, iface, prefix, port = '') {
      const cidr = chrCidr(gateway + '/' + prefix);
      const comment = 'Exitflow modem ' + gateway + (port && port !== iface ? ' ' + port : '');
      let dashboardHost = '';
      try { dashboardHost = new URL(getBaseUrl()).hostname; } catch { /* no saved router address */ }
      const matching = state.allAddresses.filter(row => {
          if (isTrue(row.dynamic) || isTrue(row.disabled) || row.comment === 'CHR management access') return false;
          if (dashboardHost && ipOnly(row.address) === dashboardHost) return false;
          try {
              const parsed = chrCidr(row.address);
              return parsed.subnet === cidr.subnet && parsed.host !== gateway;
          } catch { return false; }
      });
      let onTarget = matching.find(row => row.interface === iface && !isTrue(row.invalid));
      if (!onTarget) {
          const donor = matching.find(row => row.interface === port) || matching[0];
          const ip = donor ? chrCidr(donor.address).host : pickProbeAddress(cidr, gateway, new Set(matching.map(row => ipOnly(row.address))));
          for (const row of matching) {
              if (!row['.id']) continue;
              try {
                  if (chrCidr(row.address).host === ip) continue;
              } catch { continue; }
              await deleteById('/ip/address', row['.id']);
          }
          const address = await placeChrAddress(iface, ip + '/' + prefix, comment);
          onTarget = { address, interface: iface, comment };
          state.routerIps.push(ip);
          state.allAddresses.push(onTarget);
      } else if (onTarget['.id'] && onTarget.comment !== comment) {
          await apiFetch('/ip/address/' + assertId(onTarget['.id']), 'PATCH', { comment });
          for (const row of matching) {
              if (row !== onTarget && row['.id']) await deleteById('/ip/address', row['.id']);
          }
      }
      return onTarget.address;
  }

  return { hostInterfaces, clientInterfaces, pingAnswered, staticModemAddress, pickProbeAddress, sameCidrAddress, protectsDashboard, placeChrAddress, addProbeAddress, pingFromInterface, detectNewModem, ensureStaticModemAddress };
}
