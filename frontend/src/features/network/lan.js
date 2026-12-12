import { LAN_DHCP_NAME, LAN_DHCP_COMMENT, CLIENT_BRIDGE } from './constants.js';

export function createLan(ctx) {
  const { readChrDhcp, chrIpNumber, chrCidr, chrPoolRanges, discoverModems, modemServerName, modemTableName, serverPool, serverForModem, allocateChrPool, reservedModemIps, lanServer, sharedClientPort, visibleClientPort, preserveEnabledDhcpServers, retireServer, stickyLeaseSource, pinLanLeasesByMac, placeChrAddress, ensureStaticModemAddress, setChrDhcpStatus, isTrue, isIpv4, ipOnly, apiList, apiFetch, assertId, deleteById, getBaseUrl, confirmPanel } = ctx;

  async function removeLegacyModemDhcp(state) {
      for (const server of state.servers) {
          if (!server['.id']) continue;
          if (server.name === LAN_DHCP_NAME || server.comment === LAN_DHCP_COMMENT) continue;
          const comment = String(server.comment || '');
          if (!comment.startsWith('Exitflow DHCP:') && !String(server.name || '').startsWith('exitflow-')) continue;
          await deleteById('/ip/dhcp-server', server['.id']);
      }
      for (const lease of state.leases) {
          const owner = lease['active-server'] || lease.server;
          if (!lease['.id'] || !owner || owner === LAN_DHCP_NAME || !String(owner).startsWith('exitflow-')) continue;
          await deleteById('/ip/dhcp-server/lease', lease['.id']);
      }
      for (const network of state.networks) {
          if (network['.id'] && String(network.comment || '').startsWith('Exitflow DHCP:')) {
              await deleteById('/ip/dhcp-server/network', network['.id']);
          }
      }
      for (const pool of state.pools) {
          if (!pool['.id'] || pool.name === LAN_DHCP_NAME) continue;
          if (String(pool.comment || '').startsWith('Exitflow DHCP:')) await deleteById('/ip/pool', pool['.id']);
      }
  }

  async function ensureClientBridge() {
      const bridges = await apiList('/interface/bridge?.proplist=.id,name,protocol-mode');
      const bridge = bridges.find(row => row.name === CLIENT_BRIDGE);
      if (!bridge) {
          await apiFetch('/interface/bridge', 'PUT', {
              name: CLIENT_BRIDGE, 'protocol-mode': 'none', comment: LAN_DHCP_COMMENT
          });
      } else if (bridge['protocol-mode'] && bridge['protocol-mode'] !== 'none' && bridge['.id']) {
          await apiFetch('/interface/bridge/' + assertId(bridge['.id']), 'PATCH', { 'protocol-mode': 'none' });
      }
      return CLIENT_BRIDGE;
  }

  function isDashboardAddress(row, host) {
      return !isTrue(row.dynamic) && (
          row.comment === 'CHR management access' || (host && ipOnly(row.address) === host)
      );
  }

  function dashboardHost() {
      try { return new URL(getBaseUrl()).hostname; } catch { return ''; }
  }

  function isRouterDisconnect(error) {
      return /زمان اتصال|اتصال به روتر|Failed to fetch|network|timeout|aborted/i.test(String(error?.message || ''));
  }

  function moveAccessPortSource(port, gateway, prefSrc) {
      const lines = [
          ':local port "' + port + '"',
          ':local bridge "' + CLIENT_BRIDGE + '"',
          ':if ([:len [/interface bridge find where name=$bridge]] = 0) do={',
          '  /interface bridge add name=$bridge protocol-mode=none comment="' + LAN_DHCP_COMMENT + '"',
          '}',
          ':local member [/interface bridge port find where interface=$port]',
          ':if ([:len $member] = 0) do={',
          '  /interface bridge port add interface=$port bridge=$bridge horizon=1',
          '} else={',
          '  :if ([/interface bridge port get [:pick $member 0] bridge] != $bridge) do={',
          '    :error "port is in another bridge"',
          '  }',
          '}',
          ':local ids [/ip address find where interface=$port]',
          ':foreach id in=$ids do={',
          '  :local dyn [/ip address get $id dynamic]',
          '  :if ($dyn != true && $dyn != "yes") do={',
          '    :local addr [/ip address get $id address]',
          '    :local note [/ip address get $id comment]',
          '    /ip address remove $id',
          '    :if ([:len [/ip address find where address=$addr interface=$bridge]] = 0) do={',
          '      :if ([:len $note] = 0) do={',
          '        /ip address add address=$addr interface=$bridge',
          '      } else={',
          '        /ip address add address=$addr interface=$bridge comment=$note',
          '      }',
          '    }',
          '  }',
          '}'
      ];
      if (isIpv4(gateway) && isIpv4(prefSrc)) {
          const table = modemTableName(gateway);
          lines.push(
              ':local table "' + table + '"',
              ':local gw "' + gateway + '"',
              ':local src "' + prefSrc + '"',
              ':if ([:len [/routing table find where name=$table]] = 0) do={',
              '  /routing table add name=$table fib',
              '}',
              ':local want ($gw . "%" . $bridge)',
              ':do {',
              '  :local found [/ip route find where routing-table=$table dst-address=0.0.0.0/0]',
              '  :if ([:len $found] = 0) do={',
              '    /ip route add dst-address=0.0.0.0/0 gateway=$want routing-table=$table pref-src=$src comment=("Exitflow DHCP Internet: " . $gw)',
              '  } else={',
              '    /ip route set [:pick $found 0] gateway=$want pref-src=$src disabled=no',
              '  }',
              '} on-error={',
              '  :log warning "exitflow could not add the modem route"',
              '}'
          );
      }
      lines.push(':log info ("exitflow moved " . $port . " onto " . $bridge)');
      return lines.join('\n');
  }

  async function runRouterScript(name, source) {
      const rows = await apiList('/system/script?.proplist=.id,name,source');
      const existing = rows.find(row => row.name === name);
      const body = {
          name,
          source,
          policy: 'read,write,policy,test',
          'dont-require-permissions': 'yes'
      };
      if (!existing) await apiFetch('/system/script', 'PUT', body);
      else if (existing.source !== source) await apiFetch('/system/script/' + assertId(existing['.id']), 'PATCH', body);
      const again = await apiList('/system/script?.proplist=.id,name');
      const row = again.find(item => item.name === name);
      if (!row?.['.id']) throw new Error('اسکریپت روی CHR ساخته نشد.');
      await apiFetch('/system/script/run', 'POST', { number: row['.id'] }, 15000);
  }

  async function moveAccessPortOntoBridge(port, gateway, prefSrc) {
      if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(port)) throw new Error('نام پورت برای انتقال معتبر نیست.');
      setChrDhcpStatus('آدرس دسترسی از ' + port + ' به بریج ' + CLIENT_BRIDGE + ' منتقل می‌شود…');
      await ensureClientBridge();
      let dropped = false;
      try {
          await runRouterScript('exitflow-move-port', moveAccessPortSource(port, gateway, prefSrc));
      } catch (error) {
          if (!isRouterDisconnect(error)) throw error;
          dropped = true;
      }
      if (!dropped) return;
      const moved = new Error('پورت ' + port + ' به بریج ' + CLIENT_BRIDGE + ' اضافه شد و آدرس دسترسی داشبورد روی همان بریج ماند. با همان آدرس دوباره وصل شوید.');
      moved.accessMoved = true;
      throw moved;
  }

  async function attachModemPort(port, gateway = '', prefSrc = '') {
      if (!port || port === CLIENT_BRIDGE || port === 'ef-dns') return CLIENT_BRIDGE;
      const rows = await apiList('/ip/address?.proplist=.id,address,interface,comment,dynamic');
      if (rows.some(row => row.interface === port && !isTrue(row.dynamic))) {
          await moveAccessPortOntoBridge(port, gateway, prefSrc);
          return CLIENT_BRIDGE;
      }
      await ensureClientBridge();
      const ports = await apiList('/interface/bridge/port?.proplist=.id,interface,bridge,horizon');
      const existing = ports.find(row => row.interface === port);
      if (existing && existing.bridge !== CLIENT_BRIDGE) {
          throw new Error(port + ' عضو بریج ' + existing.bridge + ' است و به DHCP مشترک اضافه نشد.');
      }
      if (!existing) {
          await apiFetch('/interface/bridge/port', 'PUT', { interface: port, bridge: CLIENT_BRIDGE, horizon: '1' });
      } else if (String(existing.horizon) !== '1' && existing['.id']) {
          await apiFetch('/interface/bridge/port/' + assertId(existing['.id']), 'PATCH', { horizon: '1' });
      }
      return CLIENT_BRIDGE;
  }

  function releaseClientPortSource(port) {
      return [
          ':local port "' + port + '"',
          ':local bridge "' + CLIENT_BRIDGE + '"',
          ':local member [/interface bridge port find where interface=$port bridge=$bridge]',
          ':if ([:len $member] > 0) do={',
          '  /interface bridge port remove [:pick $member 0]',
          '}',
          ':foreach id in=[/ip address find where interface=$bridge] do={',
          '  :local note [/ip address get $id comment]',
          '  :if ([:find $note "Exitflow"] = 0) do={',
          '    /ip address set $id interface=$port',
          '  }',
          '  :if ($note = "CHR management access") do={',
          '    /ip address set $id interface=$port',
          '  }',
          '}',
          ':local lan [/ip dhcp-server find where name="' + LAN_DHCP_NAME + '"]',
          ':if ([:len $lan] > 0) do={',
          '  /ip dhcp-server set [:pick $lan 0] interface=$port disabled=no',
          '}',
          ':log info ("exitflow dhcp stays on " . $port)'
      ].join('\n');
  }

  async function releaseClientPort(port) {
      if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(port)) throw new Error('نام پورت کلاینت معتبر نیست.');
      const ports = await apiList('/interface/bridge/port?.proplist=.id,interface,bridge');
      const addresses = await apiList('/ip/address?.proplist=.id,interface,comment');
      const member = ports.some(row => row.interface === port && row.bridge === CLIENT_BRIDGE);
      const parked = addresses.some(row => row.interface === CLIENT_BRIDGE && (
          String(row.comment || '').startsWith('Exitflow') || row.comment === 'CHR management access'
      ));
      if (!member && !parked) return;
      setChrDhcpStatus('DHCP روی ' + port + ' می‌ماند و از بریج جدا می‌شود…');
      let dropped = false;
      try {
          await runRouterScript('exitflow-keep-port', releaseClientPortSource(port));
      } catch (error) {
          if (!isRouterDisconnect(error)) throw error;
          dropped = true;
      }
      if (!dropped) return;
      const moved = new Error('پورت ' + port + ' از بریج جدا شد. با همان آدرس دوباره وصل شوید و به‌روزرسانی DHCP را یک بار دیگر بزنید.');
      moved.accessMoved = true;
      throw moved;
  }

  async function saveLanDhcp(state, input) {
      const modems = discoverModems(state);
      const physical = sharedClientPort(modems) || visibleClientPort(state, modems);
      const slave = physical && (state.ifaceRows || []).some(row => row.name === physical && row.slave);
      const iface = physical && !slave ? physical : await ensureClientBridge();
      const raw = input.address.includes('/') ? input.address : input.address + '/16';
      const cidr = chrCidr(raw);
      if (cidr.prefix < 8) throw new Error('رنج DHCP باید از /8 کوچک‌تر نباشد. برای کلاینت‌ها /16 مناسب است.');
      if (modems.some(modem => modem.cidr.contains(cidr.host) || cidr.contains(modem.gateway))) {
          throw new Error('رنج DHCP نباید با شبکهٔ مودم تداخل داشته باشد. یک رنج جدا مثل 10.48.0.1/16 بگذارید.');
      }
      const egress = modems.find(modem => input.egress === modem.gateway + '%' + modem.iface
          || input.egress === modem.gateway + '%' + (modem.port || ''));
      if (modems.length && !egress) throw new Error('مودم خروجی اینترنت را انتخاب کنید.');
      await removeLegacyModemDhcp(state);
      if (physical && !slave) {
          for (const modem of modems) {
              await ensureStaticModemAddress(state, modem.gateway, physical, modem.prefix, physical);
              modem.port = physical;
              modem.iface = physical;
          }
      } else if (!physical) {
          const joined = new Set();
          for (const modem of modems) {
              const port = modem.port || modem.iface;
              if (!port || port === iface || joined.has(port)) continue;
              joined.add(port);
              await attachModemPort(port);
              modem.port = port;
          }
          state = await readChrDhcp();
          for (const modem of modems) {
              const port = modem.port || modem.iface;
              if (!port || port === iface) continue;
              await ensureStaticModemAddress(state, modem.gateway, iface, modem.prefix, port);
              modem.iface = iface;
          }
      }
      if (!Number.isInteger(input.count) || input.count < 1) throw new Error('تعداد IP باید یک عدد درست باشد.');
      const dns = [...new Set(input.dns.filter(isIpv4))];
      if (!dns.length) throw new Error('حداقل یک DNS برای کلاینت‌ها انتخاب کنید.');
      const ranges = allocateChrPool(cidr, input.count, [cidr.host, ...state.routerIps.filter(ip => cidr.contains(ip))]);
      for (const other of state.servers) {
          if (!other['.id'] || other.interface !== iface || isTrue(other.disabled)) continue;
          if (other.name === LAN_DHCP_NAME || other.comment === LAN_DHCP_COMMENT) continue;
          await apiFetch('/ip/dhcp-server/' + assertId(other['.id']), 'PATCH', { disabled: 'yes' });
      }
      await placeChrAddress(iface, cidr.host + '/' + cidr.prefix, LAN_DHCP_COMMENT);
      const pool = state.pools.find(row => row.name === LAN_DHCP_NAME);
      if (!pool) await apiFetch('/ip/pool', 'PUT', { name: LAN_DHCP_NAME, ranges, comment: LAN_DHCP_COMMENT });
      else if (pool.ranges !== ranges || pool.comment !== LAN_DHCP_COMMENT) {
          await apiFetch('/ip/pool/' + assertId(pool['.id']), 'PATCH', { ranges, comment: LAN_DHCP_COMMENT });
      }
      const network = state.networks.find(row => row.address === cidr.subnet);
      const networkBody = { address: cidr.subnet, gateway: cidr.host, 'dns-server': dns.join(','), comment: LAN_DHCP_COMMENT };
      if (!network) await apiFetch('/ip/dhcp-server/network', 'PUT', networkBody);
      else await apiFetch('/ip/dhcp-server/network/' + assertId(network['.id']), 'PATCH', networkBody);
      const server = lanServer(state);
      const serverBody = {
          name: LAN_DHCP_NAME, interface: iface, 'address-pool': LAN_DHCP_NAME, disabled: 'no', comment: LAN_DHCP_COMMENT,
          authoritative: 'yes', 'lease-time': '1d', 'lease-script': stickyLeaseSource()
      };
      if (!server) await apiFetch('/ip/dhcp-server', 'PUT', serverBody);
      else await apiFetch('/ip/dhcp-server/' + assertId(server['.id']), 'PATCH', serverBody);
      await pinLanLeasesByMac();
      if (egress) await ensureModemInternet(cidr.subnet, egress);
      const where = egress
          ? ' اینترنت از مودم ' + egress.gateway + ' خارج می‌شود.'
          : ' هنوز مودمی برای اینترنت انتخاب نشده است.';
      return 'DHCP مشترک روی ' + iface + ' و رنج ' + cidr.subnet + ' روشن است. هر دستگاه با همان MAC روی هر مودم همان آیپی را می‌گیرد و Gateway آن‌ها ' + cidr.host + ' است.' + where;
  }

  async function ensureModemPath(modem, { preserveDefault = false } = {}) {
      const table = modemTableName(modem.gateway);
      const tables = await apiList('/routing/table?.proplist=.id,name');
      if (!tables.some(row => row.name === table)) {
          await apiFetch('/routing/table', 'PUT', { name: table, fib: 'yes' });
      }
      const routes = await apiList('/ip/route?.proplist=.id,dst-address,routing-table,gateway,pref-src,active,disabled,comment');
      const gateway = modem.gateway + '%' + modem.iface;
      const dedicated = routes.find(row => row['routing-table'] === table && row['dst-address'] === '0.0.0.0/0');
      if (dedicated?.comment === 'Exitflow paused modem: ' + modem.gateway && isTrue(dedicated.disabled)) {
          throw new Error('ابتدا مودم را فعال کنید.');
      }
      if (preserveDefault && dedicated && String(dedicated.gateway || '') !== gateway) {
          throw new Error('گیت‌وی انتخاب‌شده از قبل در یک مسیر اختصاصی ثبت شده است.');
      }
      const routeBody = {
          'dst-address': '0.0.0.0/0', gateway, 'routing-table': table,
          comment: 'Exitflow DHCP Internet: ' + modem.gateway, disabled: 'no'
      };
      if (modem.chrAddress) routeBody['pref-src'] = modem.chrAddress;
      if (!dedicated) {
          try {
              await apiFetch('/ip/route', 'PUT', routeBody);
          } catch (error) {
              if (!routeBody['pref-src'] || !/unknown|argument|pref/i.test(error.message)) throw error;
              delete routeBody['pref-src'];
              await apiFetch('/ip/route', 'PUT', routeBody);
          }
      } else if (!preserveDefault && (isTrue(dedicated.disabled) || String(dedicated.gateway || '') !== gateway
          || (modem.chrAddress && ipOnly(dedicated['pref-src'] || '') !== modem.chrAddress))) {
          const patch = { gateway, disabled: 'no' };
          if (modem.chrAddress) patch['pref-src'] = modem.chrAddress;
          try {
              await apiFetch('/ip/route/' + assertId(dedicated['.id']), 'PATCH', patch);
          } catch (error) {
              if (!patch['pref-src'] || !/unknown|argument|pref/i.test(error.message)) throw error;
              await apiFetch('/ip/route/' + assertId(dedicated['.id']), 'PATCH', { gateway, disabled: 'no' });
          }
      }
      const mainActive = routes.some(row => row['dst-address'] === '0.0.0.0/0' && (row['routing-table'] || 'main') === 'main' && (preserveDefault || isTrue(row.active) && !isTrue(row.disabled)));
      if (!mainActive) {
          const main = { 'dst-address': '0.0.0.0/0', gateway, comment: 'Internet via modem' };
          if (modem.chrAddress) main['pref-src'] = modem.chrAddress;
          try {
              await apiFetch('/ip/route', 'PUT', main);
          } catch (error) {
              if (!main['pref-src'] || !/unknown|argument|pref/i.test(error.message)) throw error;
              delete main['pref-src'];
              await apiFetch('/ip/route', 'PUT', main);
          }
      }
  }

  async function ensureModemInternet(subnet, egress, { ensurePath = true } = {}) {
      if (ensurePath) await ensureModemPath(egress);
      const table = modemTableName(egress.gateway);
      // Appended after the Mullvad mark rules, so only unmarked clients use this modem.
      const comment = 'Exitflow DHCP Internet route: ' + subnet;
      const rules = await apiList('/routing/rule?.proplist=.id,src-address,action,table,comment,disabled');
      const rule = rules.find(row => row.comment === comment)
          || rules.find(row => row['src-address'] === subnet && row.table === table);
      const body = { 'src-address': subnet, action: 'lookup', table, comment, disabled: 'no' };
      if (!rule) await apiFetch('/routing/rule', 'PUT', body);
      else await apiFetch('/routing/rule/' + assertId(rule['.id']), 'PATCH', body);
      const tag = 'Exitflow DHCP Internet: ' + subnet;
      const natRules = await apiList('/ip/firewall/nat?.proplist=.id,chain,src-address,comment');
      const nat = natRules.find(row => row.chain === 'srcnat' && (row.comment === tag || row['src-address'] === subnet && String(row.comment || '').startsWith('Exitflow DHCP Internet')));
      const natBody = {
          chain: 'srcnat', action: 'src-nat', 'src-address': subnet, 'out-interface': egress.iface,
          'to-addresses': egress.chrAddress, comment: tag, disabled: 'no'
      };
      if (!nat) await apiFetch('/ip/firewall/nat', 'PUT', natBody);
      else await apiFetch('/ip/firewall/nat/' + assertId(nat['.id']), 'PATCH', natBody);
  }

  async function clearOldChrDhcpLeases(serverName, ranges) {
      const windows = chrPoolRanges({ ranges }).map(([first, last]) => [chrIpNumber(first), chrIpNumber(last)]);
      const leases = await apiList('/ip/dhcp-server/lease?.proplist=.id,address,active-address,server,active-server,dynamic');
      const stale = leases.filter(row => {
          if (!row['.id'] || (row['active-server'] || row.server) !== serverName || !isTrue(row.dynamic)) return false;
          const active = ipOnly(row['active-address']);
          const address = isIpv4(active) && active !== '0.0.0.0' ? active : ipOnly(row.address);
          return isIpv4(address) && !windows.some(([first, last]) => chrIpNumber(address) >= first && chrIpNumber(address) <= last);
      });
      for (const lease of stale) await deleteById('/ip/dhcp-server/lease', lease['.id']);
      return stale.length;
  }

  async function saveModemDhcp(state, modem, egress, input) {
      const currentModem = discoverModems(state).find(item => item.gateway === modem.gateway && item.iface === modem.iface);
      const currentEgress = discoverModems(state).find(item => egress && item.gateway === egress.gateway && item.iface === egress.iface);
      if (!currentModem || !currentEgress) throw new Error('مودم دیگری در مسیر پیش‌فرض دیده می‌شود. فهرست را تازه کنید.');
      if (!Number.isInteger(input.count) || input.count < 1) throw new Error('تعداد IP باید یک عدد درست باشد.');
      const dns = [...new Set(input.dns.filter(isIpv4))];
      if (!dns.length) throw new Error('حداقل یک DNS برای کلاینت‌ها انتخاب کنید.');
      const ranges = allocateChrPool(currentModem.cidr, input.count, reservedModemIps(state, currentModem));
      const network = state.networks.find(row => row.address === currentModem.subnet);
      if (network && network.gateway !== currentModem.chrAddress && !await confirmPanel(
          'Gateway کلاینت‌ها از ' + network.gateway + ' به ' + currentModem.chrAddress + ' تغییر کند؟ آدرس‌ها در ' + currentModem.subnet + ' می‌مانند.'
      )) return 'ذخیره لغو شد.';
      const enable = await confirmPanel(
          'اگر DHCP خود مودم خاموش است، می‌توانید DHCP را روی CHR روشن کنید.',
          { title: 'ذخیرهٔ تنظیمات DHCP', acceptLabel: 'ذخیره و روشن‌کردن', cancelLabel: 'ذخیره در حالت خاموش' }
      );
      const keeper = serverForModem(state, currentModem);
      for (const server of state.servers) {
          if (keeper && server['.id'] === keeper['.id']) continue;
          if (server.interface !== currentModem.iface) continue;
          await retireServer(server, state, [currentModem.cidr]);
      }
      const name = keeper?.name || modemServerName(currentModem.gateway);
      const poolName = (() => {
          const current = serverPool(state, keeper);
          const shared = current && (state.servers.some(row => row !== keeper && row['address-pool'] === current.name)
              || state.pools.some(row => row['next-pool'] === current.name));
          return current && !shared ? current.name : modemServerName(currentModem.gateway);
      })();
      const comment = 'Exitflow DHCP: ' + currentModem.gateway;
      const existingPool = state.pools.find(row => row.name === poolName);
      if (!existingPool) await apiFetch('/ip/pool', 'PUT', { name: poolName, ranges, comment });
      else if (existingPool.ranges !== ranges) await apiFetch('/ip/pool/' + assertId(existingPool['.id']), 'PATCH', { ranges });
      if (!network) {
          await apiFetch('/ip/dhcp-server/network', 'PUT', {
              address: currentModem.subnet, gateway: currentModem.chrAddress, 'dns-server': dns.join(','), comment
          });
      } else {
          await apiFetch('/ip/dhcp-server/network/' + assertId(network['.id']), 'PATCH', {
              gateway: currentModem.chrAddress, 'dns-server': dns.join(','), comment
          });
      }
      await ensureModemInternet(currentModem.subnet, currentEgress);
      const alreadyOn = state.servers.filter(row => row['.id'] && row['.id'] !== keeper?.['.id'] && !isTrue(row.disabled));
      if (keeper) {
          await apiFetch('/ip/dhcp-server/' + assertId(keeper['.id']), 'PATCH', {
              interface: currentModem.iface, 'address-pool': poolName, disabled: enable ? 'no' : 'yes', comment
          });
          if (enable) await preserveEnabledDhcpServers(alreadyOn, currentModem.iface);
          const removed = await clearOldChrDhcpLeases(name, ranges);
          return 'DHCP مودم ' + currentModem.gateway + ' ذخیره شد. Gateway کلاینت‌ها ' + currentModem.chrAddress
              + ' است و اینترنت از ' + currentEgress.gateway + ' خارج می‌شود. اجاره‌های پویای حذف‌شده: ' + removed + '.';
      }
      await apiFetch('/ip/dhcp-server', 'PUT', {
          name, interface: currentModem.iface, 'address-pool': poolName, disabled: enable ? 'no' : 'yes', comment
      });
      if (enable) await preserveEnabledDhcpServers(alreadyOn, currentModem.iface);
      return 'DHCP مودم ' + currentModem.gateway + (enable ? ' روشن شد. ' : ' ذخیره شد و خاموش ماند. ')
          + 'کلاینت‌ها از ' + currentModem.subnet + ' آدرس می‌گیرند، Gateway آن‌ها ' + currentModem.chrAddress
          + ' است و اینترنت از ' + currentEgress.gateway + ' خارج می‌شود.';
  }

  return { removeLegacyModemDhcp, ensureClientBridge, isDashboardAddress, dashboardHost, isRouterDisconnect, moveAccessPortSource, runRouterScript, moveAccessPortOntoBridge, attachModemPort, releaseClientPortSource, releaseClientPort, saveLanDhcp, ensureModemPath, ensureModemInternet, clearOldChrDhcpLeases, saveModemDhcp };
}
