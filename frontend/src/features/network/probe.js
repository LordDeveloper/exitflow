import { CLIENT_BRIDGE } from './constants.js';

export function createProbe(ctx) {
  const store = ctx.store;
  const { readChrDhcp, chrFormatIp, chrCidr, parseRouteGateway, discoverModems, lanServer, lanCidrOf, egressModemFor, modemRecord, isDashboardAddress, dashboardHost, ensureModemPath, ensureModemInternet, setChrDhcpStatus, isTrue, ipOnly, apiList, apiFetch, normPrefix, assertId, deleteById, getBaseUrl, asList, asId } = ctx;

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
      const body = { address: gateway, interface: iface, count: '4' };
      if (src) body['src-address'] = src;
      for (let attempt = 0; attempt < 2; attempt += 1) {
          try {
              if (pingAnswered(await apiFetch('/ping', 'POST', body, 12000))) return true;
          } catch { /* the first packets can miss while ARP is still resolving */ }
          if (attempt === 0) await new Promise(resolve => setTimeout(resolve, 700));
      }
      return false;
  }

  async function bridgeMembership(port) {
      const ports = await apiList('/interface/bridge/port?.proplist=.id,interface,bridge,horizon');
      return ports.find(row => row.interface === port) || null;
  }

  async function liftForProbe(port) {
      const existing = await bridgeMembership(port);
      if (!existing?.['.id']) return null;
      const addresses = await apiList('/ip/address?.proplist=interface,comment,address,dynamic,invalid');
      const host = dashboardHost();
      const carriesSession = row => isDashboardAddress(row, host) || (host && ipOnly(row.address) === host);
      if (addresses.some(row => (row.interface === port || row.interface === existing.bridge) && carriesSession(row))) {
          return existing.bridge === CLIENT_BRIDGE ? 'stay' : null;
      }
      if (existing.bridge === CLIENT_BRIDGE) return 'stay';
      try { await deleteById('/interface/bridge/port', existing['.id']); }
      catch (error) {
          if (!ctx.captureNetworkSession().isCurrent()) {
              await ctx.cleanupContext().restoreLiftedPort(port, existing).catch(() => undefined);
          }
          throw error;
      }
      return { bridge: existing.bridge, horizon: existing.horizon || '1' };
  }

  async function restoreLiftedPort(port, lifted) {
      if (!lifted?.bridge || await bridgeMembership(port)) return;
      const body = { interface: port, bridge: lifted.bridge };
      if (lifted.bridge === CLIENT_BRIDGE) body.horizon = String(lifted.horizon || '1');
      await apiFetch('/interface/bridge/port', 'PUT', body);
  }

  async function ensureDetectedModemRoute(gateway, iface) {
      const routes = await apiList('/ip/route?.proplist=.id,dst-address,routing-table,disabled,gateway,immediate-gw,comment');
      const gatewayOnIface = gateway + '%' + iface;
      const existing = routes.find(row => normPrefix(row['dst-address']) === '0.0.0.0/0'
          && (row['routing-table'] || 'main') === 'main'
          && parseRouteGateway(row)?.gateway === gateway);
      if (!existing) {
          await apiFetch('/ip/route', 'PUT', {
              'dst-address': '0.0.0.0/0', gateway: gatewayOnIface, comment: 'Internet via modem'
          });
          return;
      }
      const parsed = parseRouteGateway(existing);
      if (isTrue(existing.disabled) || parsed?.iface !== iface) {
          await apiFetch('/ip/route/' + assertId(existing['.id']), 'PATCH', { gateway: gatewayOnIface, disabled: 'no' });
      }
  }

  async function detectNewModem(state, raw) {
      const text = raw.includes('/') ? raw : raw + '/24';
      const cidr = chrCidr(text);
      const gateway = cidr.host;
      const interfaces = await apiList('/interface?.proplist=name,type,disabled,running');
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
      const preferred = pickProbeAddress(cidr, gateway, new Set());
      let hit = '';
      const tried = [];
      for (const row of ordered) {
          const iface = row.name;
          const lifted = await liftForProbe(iface);
          const stayOnBridge = lifted === 'stay';
          const removed = stayOnBridge ? null : lifted;
          const holdIface = stayOnBridge ? CLIENT_BRIDGE : iface;
          let probeId = null;
          let probeSource = '';
          let answered = false;
          const displaced = [];
          try {
              const fresh = await apiList('/ip/address?.proplist=.id,address,interface,dynamic,disabled,invalid,comment');
              const present = staticModemAddress(fresh, holdIface, cidr, gateway);
              let source = '';
              if (present) {
                  source = chrCidr(present.address).host;
              } else {
                  const holders = fresh.filter(item => item['.id'] && item.interface !== holdIface && ipOnly(item.address) === preferred);
                  const unsafe = holders.some(item => protectsDashboard(item, host) || accessPorts.has(item.interface));
                  const canTake = !unsafe && holders.every(item => isTrue(item.invalid) || item.interface === CLIENT_BRIDGE
                      || item.comment === 'Exitflow modem probe' || String(item.comment || '').startsWith('Exitflow modem '));
                  if (canTake) {
                      for (const other of holders) {
                          displaced.push({ address: other.address, interface: other.interface, comment: other.comment || '' });
                          await deleteById('/ip/address', other['.id']);
                      }
                      source = preferred;
                  } else {
                      const occupied = new Set(fresh.map(item => ipOnly(item.address)).filter(ip => cidr.contains(ip)));
                      if (host) occupied.add(host);
                      source = pickProbeAddress(cidr, gateway, occupied);
                  }
                  setChrDhcpStatus('آدرس موقت ' + source + '/' + cidr.prefix + ' روی ' + holdIface + ' ساخته می‌شود…');
                  probeSource = source;
                  probeId = await addProbeAddress(holdIface, source, cidr.prefix);
                  await new Promise(resolve => setTimeout(resolve, 800));
              }
              setChrDhcpStatus('پینگ ' + gateway + ' از ' + holdIface + ' با ' + source + '…');
              answered = await pingFromInterface(gateway, holdIface, source);
              if (answered && probeId) {
                  await apiFetch('/ip/address/' + assertId(probeId), 'PATCH', {
                      comment: 'Exitflow modem ' + gateway + ' ' + iface
                  });
              }
              if (answered) {
                  hit = iface;
              }
              tried.push(iface + ' با ' + source + (answered ? ' جواب داد' : ' جواب نداد'));
          } catch (error) {
              answered = false;
              tried.push(iface + ': ' + error.message);
          } finally {
              if (!hit) {
                  const cleanup = ctx.cleanupContext();
                  if (probeId || probeSource) {
                      try {
                          if (!probeId) {
                              const rows = await cleanup.apiList('/ip/address?.proplist=.id,address,interface,comment');
                              probeId = rows.find(item => item.interface === holdIface && item.comment === 'Exitflow modem probe'
                                  && item.address === probeSource + '/' + cidr.prefix)?.['.id'];
                          }
                          if (probeId) await cleanup.deleteById('/ip/address', probeId);
                      } catch { /* try the next port */ }
                  }
                  for (const item of displaced) {
                      try {
                          await cleanup.apiFetch('/ip/address', 'PUT', {
                              address: item.address, interface: item.interface, comment: item.comment
                          });
                      } catch { /* the next port can still be tested */ }
                  }
                  if (removed) {
                      try { await cleanup.restoreLiftedPort(iface, removed); } catch { /* leave the port unbridged */ }
                  }
              }
          }
          ctx.captureNetworkSession().assertCurrent();
          if (hit) break;
      }
      if (!hit) {
          throw new Error(gateway + ' از این پورت‌ها جواب نگرفت: ' + tried.join('، ') + '.');
      }
      setChrDhcpStatus('مودم روی ' + hit + ' است. آدرس روی همین پورت می‌ماند…');
      const fresh = await readChrDhcp();
      const address = await ensureStaticModemAddress(fresh, gateway, hit, cidr.prefix, hit);
      const modem = modemRecord(gateway, hit, address);
      modem.port = hit;
      await ensureModemPath(modem);
      const lan = lanCidrOf(fresh);
      if (lan) {
          const server = lanServer(fresh);
          if (server?.['.id'] && server.interface !== hit) {
              await apiFetch('/ip/dhcp-server/' + assertId(server['.id']), 'PATCH', { interface: hit, disabled: 'no' });
          }
          const modems = discoverModems(fresh);
          if (!egressModemFor(fresh, modems, lan.subnet)) await ensureModemInternet(lan.subnet, modem);
      }
      return 'مودم ' + gateway + ' روی ' + hit + ' ماند. کلاینت‌های همین پورت از DHCP مشترک آدرس می‌گیرند.';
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

  return { hostInterfaces, clientInterfaces, pingAnswered, staticModemAddress, pickProbeAddress, sameCidrAddress, protectsDashboard, placeChrAddress, addProbeAddress, pingFromInterface, bridgeMembership, liftForProbe, restoreLiftedPort, ensureDetectedModemRoute, detectNewModem, ensureStaticModemAddress };
}
