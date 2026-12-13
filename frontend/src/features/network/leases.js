import { clientModemTable } from '../devices/modemPath.js';
import { MODEM_GATEWAY_TAG } from './constants.js';
import { DHCP_RESET_SCRIPT, LAN_DHCP_NAME, LAN_DHCP_COMMENT } from './constants.js';

export function createLeases(ctx) {
  const store = ctx.store;
  const { chrFormatIp, chrCidr, chrPoolRanges, discoverModems, modemServerName, modemNameKey, modemDisplayName, modemTableName, serverPool, serverForModem, allocateChrPool, reservedModemIps, routeGatewayIp, isTrue, isIpv4, ipOnly, apiList, apiFetch, assertId, deleteById, getBaseUrl, confirmPanel, parseRosDuration, makeLeaseStatic, captureNetworkSession } = ctx;

  async function preserveEnabledDhcpServers(servers, iface) {
      for (const other of servers) {
          if (!other['.id'] || other.interface === iface) continue;
          await apiFetch('/ip/dhcp-server/' + assertId(other['.id']), 'PATCH', { disabled: 'no' });
      }
  }

  async function deleteModemSetup(state, modem) {
      const session = captureNetworkSession();
      const apiList = session.list;
      const deleteById = session.remove;
      const listed = discoverModems(state);
      const current = listed.find(item => item.gateway === modem.gateway && (
          item.iface === modem.iface || item.port === modem.port || item.iface === modem.port || item.port === modem.iface
      )) || listed.find(item => item.gateway === modem.gateway) || modem;
      const label = modemDisplayName(current);
      if (!await confirmPanel(
          'مودم «' + label + '» حذف شود؟ DHCP، اجاره‌ها، آدرس CHR و مسیر پیش‌فرض همین مودم برداشته می‌شود.',
          { title: 'حذف مودم', acceptLabel: 'حذف مودم', destructive: true }
      )) return 'حذف لغو شد.';
      session.assertCurrent();
      const server = serverForModem(state, current);
      if (server?.['.id']) await deleteById('/ip/dhcp-server', server['.id']);
      for (const lease of state.leases) {
          const active = ipOnly(lease['active-address']);
          const address = isIpv4(active) && active !== '0.0.0.0' ? active : ipOnly(lease.address);
          const owner = lease['active-server'] || lease.server;
          if (!lease['.id']) continue;
          if ((server && owner === server.name) || (isIpv4(address) && current.cidr?.contains(address))) {
              await deleteById('/ip/dhcp-server/lease', lease['.id']);
          }
      }
      const poolNames = new Set([modemServerName(current.gateway)]);
      if (server?.['address-pool']) poolNames.add(server['address-pool']);
      for (const pool of state.pools) {
          if (!pool['.id'] || pool.name === LAN_DHCP_NAME || !poolNames.has(pool.name)) continue;
          const shared = state.servers.some(row => row !== server && row['address-pool'] === pool.name);
          if (!shared) await deleteById('/ip/pool', pool['.id']);
      }
      for (const network of state.networks) {
          if (network['.id'] && network.address === current.subnet) await deleteById('/ip/dhcp-server/network', network['.id']);
      }
      for (const rule of state.nat) {
          const comment = String(rule.comment || '');
          if (!rule['.id']) continue;
          const owned = comment.startsWith('Exitflow DHCP Internet') || comment === 'Exitflow modem egress: ' + current.gateway;
          if (!owned) continue;
          if (comment === 'Exitflow modem egress: ' + current.gateway || rule['src-address'] === current.subnet || comment === 'Exitflow DHCP Internet: ' + current.subnet
              || (rule['out-interface'] === current.iface && rule['to-addresses'] === current.chrAddress)) {
              await deleteById('/ip/firewall/nat', rule['.id']);
          }
      }
      const table = modemTableName(current.gateway);
      for (const rule of await apiList('/routing/rule?.proplist=.id,comment,src-address,table')) {
          const comment = String(rule.comment || '');
          if (!rule['.id']) continue;
          const owned = comment.startsWith('Exitflow DHCP Internet') || comment === 'Exitflow iface modem mark: ' + table;
          if (!owned) continue;
          if (rule['src-address'] === current.subnet || comment.endsWith(current.subnet) || rule.table === table) {
              await deleteById('/routing/rule', rule['.id']);
          }
      }
      for (const route of state.routes) {
          if (!route['.id'] || isTrue(route.dynamic)) continue;
          const comment = String(route.comment || '');
          if (routeGatewayIp(route) !== current.gateway) continue;
          const nextHop = String(route.gateway || '');
          if (nextHop.includes('%') && nextHop !== current.gateway + '%' + current.iface) continue;
          const managed = comment.startsWith('Exitflow') || comment === 'Internet via modem';
          if (managed) await deleteById('/ip/route', route['.id']);
      }
      let management = '';
      try { management = new URL(getBaseUrl()).hostname; } catch { /* no saved router address */ }
      const gatewayMark = 'Exitflow modem ' + current.gateway;
      const belongsToModem = row => {
          if (!row['.id'] || row.comment === 'CHR management access') return false;
          if (management && ipOnly(row.address) === management) return false;
          if (row.comment === gatewayMark || row.comment === gatewayMark + ' ' + current.iface) return true;
          try { return row.interface === current.iface && ipOnly(row.address) === current.chrAddress; } catch { return false; }
      };
      for (const row of state.allAddresses) {
          if (belongsToModem(row)) await deleteById('/ip/address', row['.id']);
      }
      const savedName = store.modemNameRows.get(modemNameKey(current)) || store.modemNameRows.get(modemNameKey(modem));
      if (savedName?.id) {
          await deleteById('/ip/firewall/address-list', savedName.id);
          store.modemNameRows.delete(modemNameKey(current));
          store.modemNameRows.delete(modemNameKey(modem));
      }
      const stillThere = await apiList('/ip/address?.proplist=.id,address,interface,comment');
      for (const row of stillThere) {
          if (belongsToModem(row)) await deleteById('/ip/address', row['.id']);
      }
      const key = ctx.modemKey(current);
      const clientList = ctx.live.CLIENT_MODEM_PREFIX + key;
      const clientTable = clientModemTable(key, current.gateway);
      const firewallPaths = ['/ip/firewall/mangle', '/ip/firewall/nat', '/ip/firewall/filter', '/ip/firewall/raw'];
      const dependencyPaths = [...firewallPaths, '/routing/rule', '/ip/route'];
      const rowsByPath = await Promise.all(dependencyPaths.map(async path => [path, await apiList(path)]));
      const assignments = await apiList('/ip/firewall/address-list?.proplist=.id,list,address,dynamic');
      const remaining = [];
      const tables = new Set([table, clientTable]);
      const clientParts = new Set(['route', 'lookup', 'connection', 'source-nat', 'src', 'dst', 'mark', 'gateway', 'nat', 'egress-nat']
          .map(part => 'Exitflow client modem ' + part + ' ' + key));
      const gatewayParts = new Set(['route', 'nat', 'out', 'in', 'mark'].map(part => MODEM_GATEWAY_TAG + part + ' ' + current.gateway));
      for (const [path, rows] of rowsByPath) {
          for (const row of rows) {
              if (row['.id'] && !isTrue(row.dynamic) && (clientParts.has(row.comment) || gatewayParts.has(row.comment))) {
                  await deleteById(path, row['.id']);
              } else remaining.push(row);
          }
      }
      const referencesList = remaining.some(row => ['src-address-list', 'dst-address-list']
          .some(field => String(row[field] || '').replace(/^!/, '') === clientList));
      const assigned = assignments.filter(row => row.list === clientList && !isTrue(row.dynamic));
      if (!referencesList) {
          for (const row of assigned) if (row['.id']) await deleteById('/ip/firewall/address-list', row['.id']);
      }
      await ctx.clearDeletedModemPolicy(key, session.connection);
      const refreshed = await ctx.readChrDhcp();
      session.assertCurrent();
      ctx.updateModemInventory(discoverModems(refreshed), await ctx.readIfaceModemPolicy());
      await ctx.rebuildModemRules(refreshed, { retiredSource: current.chrAddress });
      const dependencies = await Promise.all(dependencyPaths.map(path => apiList(path)));
      for (const row of await apiList('/routing/table?.proplist=.id,name,dynamic')) {
          if (!row['.id'] || isTrue(row.dynamic) || !tables.has(row.name)) continue;
          if (!dependencies.flat().some(item => ['routing-table', 'table', 'routing-mark', 'new-routing-mark']
              .some(field => String(item[field] || '').replace(/^!/, '') === row.name))) {
              await deleteById('/routing/table', row['.id']);
          }
      }
      const ips = new Set(assigned.map(row => ipOnly(row.address)).filter(isIpv4));
      if (!referencesList && ips.size) await ctx.flushClientConnections(ips, { preserveGateways: true });
      return 'مودم «' + label + '» حذف شد. DHCP مشترک برای مودم‌های دیگر روشن می‌ماند.';
  }

  async function retireServer(server, state, keepSubnets) {
      const tag = 'Exitflow DHCP: ' + server.name;
      const pool = serverPool(state, server);
      const shared = pool && (state.servers.some(row => row !== server && row['address-pool'] === pool.name)
          || state.pools.some(row => row['next-pool'] === pool.name));
      await deleteById('/ip/dhcp-server', server['.id']);
      for (const lease of state.leases) {
          if (!lease['.id'] || !isTrue(lease.dynamic) || (lease['active-server'] || lease.server) !== server.name) continue;
          await deleteById('/ip/dhcp-server/lease', lease['.id']);
      }
      if (pool?.['.id'] && !shared) {
          const kept = chrPoolRanges(pool).some(([first]) => keepSubnets.some(cidr => cidr.contains(first)));
          if (!kept) await deleteById('/ip/pool', pool['.id']);
      }
      const management = new URL(getBaseUrl()).hostname;
      for (const network of state.networks) {
          if (network.comment !== tag || !network['.id'] || keepSubnets.some(cidr => cidr.subnet === network.address)) continue;
          await deleteById('/ip/dhcp-server/network', network['.id']);
          for (const rule of state.nat) {
              if (rule['.id'] && rule.comment === 'Exitflow DHCP Internet: ' + network.address) {
                  await deleteById('/ip/firewall/nat', rule['.id']);
              }
          }
      }
      for (const row of state.allAddresses) {
          if (row.comment !== tag || !row['.id'] || ipOnly(row.address) === management) continue;
          await deleteById('/ip/address', row['.id']);
      }
  }

  function poolOutsideModems(pool, modems) {
      const ranges = chrPoolRanges(pool);
      if (!ranges.length) return false;
      return ranges.every(([first, last]) => !modems.some(modem => modem.cidr.contains(first) && modem.cidr.contains(last)));
  }

  function serverOutsideModems(state, server, modems) {
      const pool = serverPool(state, server);
      if (pool) return poolOutsideModems(pool, modems);
      if (modems.some(modem => modem.iface === server.interface)) return false;
      return String(server.comment || '').startsWith('Exitflow DHCP');
  }

  async function removeOutsideModemSubnets(state, modems) {
      if (!modems.length) throw new Error('مودمی در مسیر پیش‌فرض دیده نشد. چیزی پاک نشد.');
      const management = new URL(getBaseUrl()).hostname;
      for (const server of state.servers) {
          if (server['.id'] && serverOutsideModems(state, server, modems)) await deleteById('/ip/dhcp-server', server['.id']);
      }
      for (const lease of state.leases) {
          const address = ipOnly(lease.address);
          if (!lease['.id'] || !isIpv4(address) || address === '0.0.0.0') continue;
          if (!modems.some(modem => modem.cidr.contains(address))) await deleteById('/ip/dhcp-server/lease', lease['.id']);
      }
      for (const pool of state.pools) {
          if (pool['.id'] && poolOutsideModems(pool, modems)) await deleteById('/ip/pool', pool['.id']);
      }
      for (const network of state.networks) {
          if (network['.id'] && !modems.some(modem => modem.subnet === network.address)) {
              await deleteById('/ip/dhcp-server/network', network['.id']);
          }
      }
      for (const rule of state.nat) {
          const comment = String(rule.comment || '');
          if (!rule['.id'] || !comment.startsWith('Exitflow DHCP Internet')) continue;
          if (!modems.some(modem => rule['src-address'] === modem.subnet || comment === 'Exitflow DHCP Internet: ' + modem.subnet)) {
              await deleteById('/ip/firewall/nat', rule['.id']);
          }
      }
      for (const rule of await apiList('/routing/rule?.proplist=.id,comment,src-address')) {
          const comment = String(rule.comment || '');
          if (!rule['.id'] || !comment.startsWith('Exitflow DHCP Internet')) continue;
          if (!modems.some(modem => rule['src-address'] === modem.subnet || comment.endsWith(modem.subnet))) {
              await deleteById('/routing/rule', rule['.id']);
          }
      }
      for (const route of state.routes) {
          const comment = String(route.comment || '');
          if (!route['.id'] || !comment.startsWith('Exitflow DHCP Internet:')) continue;
          if (!modems.some(modem => routeGatewayIp(route) === modem.gateway)) await deleteById('/ip/route', route['.id']);
      }
      for (const row of state.allAddresses) {
          if (!row['.id'] || ipOnly(row.address) === management) continue;
          if (!String(row.comment || '').startsWith('Exitflow DHCP')) continue;
          try {
              const cidr = chrCidr(row.address);
              if (!modems.some(modem => modem.subnet === cidr.subnet || modem.chrAddress === cidr.host)) {
                  await deleteById('/ip/address', row['.id']);
              }
          } catch { /* address is not a prefixed IPv4 */ }
      }
  }

  function pickFreshChrAddress(state, modem) {
      const occupied = new Set([modem.gateway, modem.chrAddress, ...state.arp.map(row => row.address),
          ...state.leases.flatMap(row => [row.address, row['active-address']]), ...state.routerIps]
          .filter(ip => isIpv4(ip) && modem.cidr.contains(ip)));
      for (let value = modem.cidr.network + modem.cidr.size - 2; value > modem.cidr.network; value -= 1) {
          const ip = chrFormatIp(value);
          if (!occupied.has(ip)) return ip;
      }
      throw new Error('در ' + modem.subnet + ' آدرس آزادی برای CHR پیدا نشد.');
  }

  async function replaceModemChrAddress(state, modem) {
      const next = pickFreshChrAddress(state, modem);
      for (const row of state.allAddresses) {
          if (!row['.id'] || row.interface !== modem.iface || row.comment === 'CHR management access') continue;
          try {
              if (chrCidr(row.address).subnet !== modem.subnet) continue;
          } catch { continue; }
          await deleteById('/ip/address', row['.id']);
      }
      await apiFetch('/ip/address', 'PUT', {
          address: next + '/' + modem.prefix, interface: modem.iface, comment: 'Exitflow modem ' + modem.gateway
      });
      return next;
  }

  async function restoreModemAccess(state, modem) {
      const comment = 'Exitflow DHCP: ' + modem.gateway;
      const network = state.networks.find(row => row.address === modem.subnet);
      if (!network) {
          await apiFetch('/ip/dhcp-server/network', 'PUT', {
              address: modem.subnet, gateway: modem.chrAddress, 'dns-server': '1.1.1.1,1.0.0.1', comment
          });
      } else if (network.gateway !== modem.chrAddress) {
          await apiFetch('/ip/dhcp-server/network/' + assertId(network['.id']), 'PATCH', {
              gateway: modem.chrAddress, comment
          });
      }
      const server = serverForModem(state, modem);
      const ranges = allocateChrPool(modem.cidr, 50, reservedModemIps(state, modem));
      const poolName = server ? (() => {
          const current = serverPool(state, server);
          const shared = current && (state.servers.some(row => row !== server && row['address-pool'] === current.name)
              || state.pools.some(row => row['next-pool'] === current.name));
          return current && !shared ? current.name : modemServerName(modem.gateway);
      })() : modemServerName(modem.gateway);
      const existingPool = state.pools.find(row => row.name === poolName);
      if (!existingPool) await apiFetch('/ip/pool', 'PUT', { name: poolName, ranges, comment });
      else if (existingPool.ranges !== ranges) await apiFetch('/ip/pool/' + assertId(existingPool['.id']), 'PATCH', { ranges });
      const alreadyOn = state.servers.filter(row => row['.id'] && row['.id'] !== server?.['.id'] && !isTrue(row.disabled));
      if (server) {
          await apiFetch('/ip/dhcp-server/' + assertId(server['.id']), 'PATCH', {
              interface: modem.iface, 'address-pool': poolName, disabled: 'no', comment
          });
      } else {
          await apiFetch('/ip/dhcp-server', 'PUT', {
              name: poolName, interface: modem.iface, 'address-pool': poolName, disabled: 'no', comment
          });
      }
      await preserveEnabledDhcpServers(alreadyOn, modem.iface);
  }

  async function resetChrDhcpAccess() {
      const session = captureNetworkSession();
      if (!await confirmPanel(
          'فقط DHCP این بخش پاک می‌شود: سرور، محدوده و شبکه. اینترفیس exit و مسیرهای دیگر روتر پاک نمی‌شوند.',
          { title: 'ریست DHCP', acceptLabel: 'ریست DHCP' }
      )) return 'ریست لغو شد.';
      session.assertCurrent();
      await ensureDhcpResetScript(session);
      const rows = await session.list('/system/script?.proplist=.id,name');
      const existing = rows.find(row => row.name === DHCP_RESET_SCRIPT);
      if (!existing?.['.id']) throw new Error('اسکریپت ریست روی CHR ساخته نشد.');
      await session.request('/system/script/run', 'POST', { number: existing['.id'] });
      return 'DHCP این بخش پاک شد. اینترفیس‌ها و مسیرهای دیگر روتر سر جایشان ماندند.';
  }

  function dhcpResetSource() {
      return String.raw`:foreach id in=[/ip dhcp-server lease find where server="exitflow-lan" or server~"^exitflow-"] do={
    :do { /ip dhcp-server lease remove $id } on-error={}
  }
  :foreach id in=[/ip dhcp-server find where name="exitflow-lan" or name~"^exitflow-"] do={
    :do { /ip dhcp-server remove $id } on-error={}
  }
  :foreach id in=[/ip pool find where name="exitflow-lan" or name~"^exitflow-"] do={
    :do { /ip pool remove $id } on-error={}
  }
  :foreach id in=[/ip dhcp-server network find where comment="Exitflow DHCP LAN" or comment~"^Exitflow DHCP:"] do={
    :do { /ip dhcp-server network remove $id } on-error={}
  }
  :log info "exitflow-reset cleared only the DHCP section"
  `;
  }

  function stickyLeaseSource() {
      const server = LAN_DHCP_NAME;
      return [
          ':if ($leaseBound = 1) do={',
          '  :if ($leaseServerName = "' + server + '") do={',
          '    :local mac $leaseActMAC',
          '    :local host $"lease-hostname"',
          '    :local sticky [/ip dhcp-server lease find where server="' + server + '" and mac-address=$mac and dynamic=no]',
          '    :local rows [/ip dhcp-server lease find where server="' + server + '" and mac-address=$mac]',
          '    :if ([:len $host] > 1) do={',
          '      :local named [/ip dhcp-server lease find where server="' + server + '" and host-name=$host and dynamic=no]',
          '      :if ([:len $named] > 0) do={ :set sticky $named }',
          '      :set rows [/ip dhcp-server lease find where server="' + server + '" and host-name=$host]',
          '    }',
          '    :local keep [:pick $rows 0]',
          '    :if ([:len $sticky] > 0) do={ :set keep [:pick $sticky 0] }',
          '    :foreach extra in=$rows do={',
          '      :if ($extra != $keep) do={',
          '        :do { /ip dhcp-server lease remove $extra } on-error={}',
          '      }',
          '    }',
          '    :do { /ip dhcp-server lease set $keep mac-address=$mac } on-error={}',
          '    :do { /ip dhcp-server lease make-static numbers=$keep } on-error={}',
          '    :do { /ip dhcp-server lease make-static $keep } on-error={}',
          '    :do { /ip dhcp-server lease unset numbers=$keep client-id } on-error={}',
          '  }',
          '}'
      ].join('\n');
  }

  function pinLanLeasesSource() {
      return [
          ':foreach id in=[/ip dhcp-server lease find where server="' + LAN_DHCP_NAME + '"] do={',
          '  :do {',
          '    :local mac [/ip dhcp-server lease get $id mac-address]',
          '    :local sticky [/ip dhcp-server lease find where server="' + LAN_DHCP_NAME + '" and mac-address=$mac and dynamic=no]',
          '    :local rows [/ip dhcp-server lease find where server="' + LAN_DHCP_NAME + '" and mac-address=$mac]',
          '    :local keep [:pick $rows 0]',
          '    :if ([:len $sticky] > 0) do={ :set keep [:pick $sticky 0] }',
          '    :foreach extra in=$rows do={',
          '      :if ($extra != $keep) do={',
          '        /ip dhcp-server lease remove $extra',
          '      }',
          '    }',
          '    :do { /ip dhcp-server lease make-static numbers=$keep } on-error={}',
          '      :do { /ip dhcp-server lease make-static $keep } on-error={}',
          '    :do { /ip dhcp-server lease unset numbers=$keep client-id } on-error={}',
          '  } on-error={}',
          '}'
      ].join('\n');
  }

  function leaseIdOrder(id) {
      const value = parseInt(String(id || '').replace('*', ''), 16);
      return Number.isFinite(value) ? value : 0;
  }

  async function clearLeaseClientId(id) {
      const safeId = assertId(id);
      const attempts = [
          () => apiFetch('/ip/dhcp-server/lease/unset', 'POST', { numbers: safeId, 'value-name': 'client-id' }),
          () => apiFetch('/ip/dhcp-server/lease/unset', 'POST', { '.id': safeId, 'value-name': 'client-id' }),
          () => apiFetch('/ip/dhcp-server/lease/' + safeId, 'PATCH', { 'client-id': '' })
      ];
      for (const run of attempts) {
          try {
              await run();
              return;
          } catch { /* the lease script clears it on the next bind */ }
      }
  }

  async function pinLanLeasesByMac() {
      const servers = await apiList('/ip/dhcp-server?.proplist=.id,name,comment,authoritative,lease-script');
      const server = servers.find(row => row.name === LAN_DHCP_NAME || row.comment === LAN_DHCP_COMMENT);
      if (!server?.['.id']) return;
      const source = stickyLeaseSource();
      if (server.authoritative !== 'yes' || server['lease-script'] !== source) {
          await apiFetch('/ip/dhcp-server/' + assertId(server['.id']), 'PATCH', {
              authoritative: 'yes', 'lease-time': '1d', 'lease-script': source
          });
      }
      const leases = await apiList('/ip/dhcp-server/lease?.proplist=.id,address,mac-address,host-name,last-seen,server,active-server,dynamic,client-id');
      const mine = leases.filter(row => (row['active-server'] || row.server) === LAN_DHCP_NAME && row['mac-address'] && row['.id']);
      const removed = new Set();
      const macOf = row => String(row['mac-address'] || '').toUpperCase();
      const hostOf = row => {
          const host = String(row['host-name'] || '').trim().toLowerCase();
          return host.length > 1 ? host : '';
      };
      const ageOf = row => {
          const age = parseRosDuration(row['last-seen']);
          return age == null ? Number.POSITIVE_INFINITY : age;
      };
      async function collapse(rows, macFrom) {
          if (rows.length < 2) return rows[0] || null;
          const ordered = rows.slice().sort((a, b) => leaseIdOrder(a['.id']) - leaseIdOrder(b['.id']));
          const keep = ordered.find(row => !removed.has(row['.id'])) || ordered[0];
          const current = macFrom || ordered.slice().sort((a, b) => ageOf(a) - ageOf(b))[0];
          for (const extra of ordered) {
              if (extra === keep || removed.has(extra['.id'])) continue;
              await deleteById('/ip/dhcp-server/lease', extra['.id']);
              removed.add(extra['.id']);
          }
          if (current && macOf(keep) !== macOf(current)) {
              await apiFetch('/ip/dhcp-server/lease/' + assertId(keep['.id']), 'PATCH', { 'mac-address': macOf(current) });
              keep['mac-address'] = macOf(current);
          }
          return keep;
      }
      const byMac = new Map();
      for (const row of mine) {
          const mac = macOf(row);
          if (!byMac.has(mac)) byMac.set(mac, []);
          byMac.get(mac).push(row);
      }
      const kept = [];
      for (const rows of byMac.values()) kept.push(await collapse(rows));
      const byHost = new Map();
      for (const row of kept) {
          if (!row || removed.has(row['.id'])) continue;
          const host = hostOf(row);
          if (!host) continue;
          if (!byHost.has(host)) byHost.set(host, []);
          byHost.get(host).push(row);
      }
      const finalRows = [];
      const mergedHosts = new Set();
      for (const [host, rows] of byHost) {
          if (rows.length < 2) continue;
          mergedHosts.add(host);
          finalRows.push(await collapse(rows));
      }
      for (const row of kept) {
          if (!row || removed.has(row['.id']) || mergedHosts.has(hostOf(row))) continue;
          finalRows.push(row);
      }
      for (const row of finalRows) {
          if (!row || removed.has(row['.id'])) continue;
          if (isTrue(row.dynamic)) await makeLeaseStatic(row['.id'], true);
          if (row['client-id']) await clearLeaseClientId(row['.id']);
      }
  }

  async function ensureDhcpResetScript(session = captureNetworkSession()) {
      const apiFetch = session.request;
      const apiList = session.list;
      const source = dhcpResetSource();
      const rows = await apiList('/system/script?.proplist=.id,name,source');
      const existing = rows.find(row => row.name === DHCP_RESET_SCRIPT);
      const body = {
          name: DHCP_RESET_SCRIPT,
          source,
          policy: 'read,write,policy,test',
          'dont-require-permissions': 'yes'
      };
      if (!existing) await apiFetch('/system/script', 'PUT', body);
      else if (existing.source !== source) await apiFetch('/system/script/' + assertId(existing['.id']), 'PATCH', body);
  }

  return { preserveEnabledDhcpServers, deleteModemSetup, retireServer, poolOutsideModems, serverOutsideModems, removeOutsideModemSubnets, pickFreshChrAddress, replaceModemChrAddress, restoreModemAccess, resetChrDhcpAccess, dhcpResetSource, stickyLeaseSource, pinLanLeasesSource, leaseIdOrder, clearLeaseClientId, pinLanLeasesByMac, ensureDhcpResetScript };
}
