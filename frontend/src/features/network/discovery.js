import { MODEM_NAME_LIST, MODEM_NAME_PREFIX, LAN_DHCP_NAME, LAN_DHCP_COMMENT, CLIENT_BRIDGE } from './constants.js';

export function createDiscovery(ctx) {
  const store = ctx.store;
  const { isTrue, isIpv4, ipOnly, apiList, apiFetch, normPrefix, assertId, ifacePolicyAddress, captureNetworkSession } = ctx;

  async function readChrDhcp({ includeLeases = true } = {}) {
      if (!ctx.live.monitoring) throw new Error('ابتدا به CHR متصل شوید.');
      const [addresses, servers, interfaces, pools, leases, arp, networks, routes, nat, routingRules] = await Promise.all([
          apiList('/ip/address?.proplist=.id,address,interface,dynamic,disabled,invalid,comment'),
          apiList('/ip/dhcp-server?.proplist=.id,name,interface,disabled,invalid,address-pool,comment'),
          apiList('/interface?.proplist=name,type,disabled,running,slave'),
          apiList('/ip/pool?.proplist=.id,name,ranges,next-pool,comment'),
          includeLeases ? apiList('/ip/dhcp-server/lease?.proplist=.id,address,active-address,mac-address,active-mac-address,server,active-server,dynamic,status,host-name') : [],
          apiList('/ip/arp?.proplist=address,interface'),
          apiList('/ip/dhcp-server/network?.proplist=.id,address,gateway,dns-server,comment'),
          apiList('/ip/route?.proplist=.id,dst-address,routing-table,active,disabled,gateway,immediate-gw,comment,distance,pref-src'),
          apiList('/ip/firewall/nat?.proplist=.id,chain,action,disabled,out-interface,src-address,dst-address,to-addresses,comment'),
          apiList('/routing/rule?.proplist=.id,src-address,action,table,comment,disabled')
      ]);
      const eligible = new Set(interfaces.filter(row => ['ether', 'bridge', 'vlan'].includes(row.type)
          && !isTrue(row.disabled) && !isTrue(row.slave)).map(row => row.name));
      const running = new Map(interfaces.map(row => [row.name, row.running === undefined ? null : isTrue(row.running)]));
      const staticAddresses = addresses.filter(row => !isTrue(row.dynamic) && !isTrue(row.disabled)
          && !isTrue(row.invalid) && eligible.has(row.interface) && isIpv4(ipOnly(row.address)) && row.address.includes('/'));
      const snapshot = {
          addresses: staticAddresses,
          pools,
          networks,
          leases,
          routes,
          nat,
          arp,
          eligible,
          running,
          ifaceRows: interfaces.map(row => ({
              name: row.name,
              type: row.type,
              disabled: isTrue(row.disabled),
              slave: isTrue(row.slave)
          })),
          routerIps: addresses.map(row => ipOnly(row.address)).filter(isIpv4),
          allAddresses: addresses,
          servers,
          routingRules
      };
      return probeModemGateways(snapshot);
  }

  function sameHost(ip) {
      const host = ipOnly(ip);
      return isIpv4(host) ? host.split('.').map(Number).join('.') : '';
  }

  function gatewayInArp(state, gateway, iface) {
      return state.arp.some(row => sameHost(row.address) === gateway && (!row.interface || row.interface === iface));
  }

  async function probeModemGateways(state) {
      if (discoverModems(state).length) return state;
      const targets = new Map();
      for (const route of state.routes) {
          if (!isMainDefault(route)) continue;
          const parsed = parseRouteGateway(route);
          if (!parsed?.iface || !state.eligible.has(parsed.iface) || state.running.get(parsed.iface) === false
              || gatewayInArp(state, parsed.gateway, parsed.iface)) continue;
          if (!state.addresses.some(row => {
              if (row.interface !== parsed.iface || ipOnly(row.address) === parsed.gateway) return false;
              try { return chrCidr(row.address).contains(parsed.gateway); }
              catch { return false; }
          })) continue;
          targets.set(parsed.gateway + '%' + parsed.iface, parsed);
          if (targets.size === 2) break;
      }
      if (!targets.size) return state;
      await Promise.allSettled([...targets.values()].map(({ gateway, iface }) =>
          apiFetch('/ping', 'POST', { address: gateway, interface: iface, count: '1' }, 2500)
      ));
      const [arp, routes] = await Promise.all([
          apiList('/ip/arp?.proplist=address,interface'),
          apiList('/ip/route?.proplist=.id,dst-address,routing-table,active,disabled,gateway,immediate-gw,comment,distance,pref-src')
      ]);
      return Object.assign({}, state, { arp, routes });
  }

  function isMainDefault(route) {
      return normPrefix(route['dst-address']) === '0.0.0.0/0' && (route['routing-table'] || 'main') === 'main' && !isTrue(route.disabled);
  }

  function modemMissNote(state) {
      const notes = [];
      for (const route of state.routes) {
          if (!isMainDefault(route)) continue;
          const parsed = parseRouteGateway(route);
          if (!parsed) {
              notes.push('مسیر پیش‌فرض گیت‌وی قابل‌خواندن ندارد.');
              continue;
          }
          const where = parsed.gateway + (parsed.iface ? ' روی ' + parsed.iface : '');
          const reasons = [];
          if (parsed.iface && state.running.get(parsed.iface) === false) reasons.push('لینک اینترفیس قطع است');
          else if (parsed.iface && !state.eligible.has(parsed.iface)) reasons.push('اینترفیس برای DHCP مناسب نیست');
          const hasAddress = state.addresses.some(row => {
              if (parsed.iface && row.interface !== parsed.iface) return false;
              try {
                  const cidr = chrCidr(row.address);
                  return cidr.contains(parsed.gateway) && cidr.host !== parsed.gateway;
              } catch { return false; }
          });
          if (!hasAddress) reasons.push('CHR در ساب‌نت این گیت‌وی آدرس ندارد');
          if (!isTrue(route.active)) reasons.push('مسیر پیش‌فرض غیرفعال است');
          if (!gatewayInArp(state, parsed.gateway, parsed.iface)) reasons.push('گیت‌وی در ARP نیست');
          notes.push(reasons.length ? where + ': ' + reasons.join('، ') + '.' : where + ' دیده شد ولی به‌عنوان مودم قبول نشد.');
      }
      if (notes.length) return 'مودم متصلی دیده نشد. ' + notes.join(' ');
      const up = [...state.running.entries()].filter(([, running]) => running).map(([name]) => name);
      return 'مودم متصلی دیده نشد. مسیر پیش‌فرض main به سمت مودم وجود ندارد. اینترفیس‌های روشن: ' + (up.join('، ') || 'هیچ') + '.';
  }

  function chrIpNumber(ip) {
      return ip.split('.').reduce((value, part) => value * 256 + Number(part), 0);
  }

  function chrFormatIp(value) {
      return [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join('.');
  }

  function chrCidr(address) {
      const [host, prefixText] = String(address || '').split('/');
      if (!prefixText || prefixText !== String(Number(prefixText))) throw new Error('prefix');
      const prefix = Number(prefixText);
      if (!isIpv4(host) || !Number.isInteger(prefix) || prefix < 0 || prefix > 30) {
          throw new Error('آدرس رابط CHR باید یک IPv4 با prefix معتبر باشد.');
      }
      const size = 2 ** (32 - prefix);
      const network = Math.floor(chrIpNumber(host) / size) * size;
      const contains = ip => {
          const number = chrIpNumber(ip);
          return number >= network && number <= network + size - 1;
      };
      return {
          host: host.split('.').map(Number).join('.'),
          prefix,
          network,
          size,
          contains,
          subnet: chrFormatIp(network) + '/' + prefix
      };
  }

  function chrPoolRanges(pool) {
      return (pool?.ranges || '').split(',').map(range => {
          const [first, last = first] = range.trim().split('-');
          return [first, last];
      }).filter(([first, last]) => isIpv4(first) && isIpv4(last));
  }

  function chrPoolSize(pool) {
      return chrPoolRanges(pool).reduce((total, [first, last]) => total + chrIpNumber(last) - chrIpNumber(first) + 1, 0);
  }

  function poolInsideCidr(pool, cidr) {
      const ranges = chrPoolRanges(pool);
      return ranges.length > 0 && ranges.every(([first, last]) => cidr.contains(first) && cidr.contains(last));
  }

  function parseRouteGateway(route) {
      const source = String(route['immediate-gw'] || route.gateway || '');
      const match = source.match(/(\d{1,3}(?:\.\d{1,3}){3})(?:%([^@,\s]+))?/);
      if (!match || !isIpv4(match[1])) return null;
      return {
          gateway: match[1].split('.').map(Number).join('.'),
          iface: match[2] || ''
      };
  }

  function discoverModems(state) {
      const found = new Map();
      for (const route of state.routes) {
          if (!isMainDefault(route)) continue;
          const parsed = parseRouteGateway(route);
          if (!parsed) continue;
          const candidates = state.addresses.filter(row => {
              if (!state.eligible.has(row.interface)) return false;
              try { return chrCidr(row.address).contains(parsed.gateway) && chrCidr(row.address).host !== parsed.gateway; }
              catch { return false; }
          });
          let iface = parsed.iface;
          if (iface && !state.eligible.has(iface)) continue;
          if (!iface) {
              if (candidates.length !== 1) continue;
              iface = candidates[0].interface;
          }
          if (state.running.get(iface) === false) continue;
          const reachable = candidates.filter(row => row.interface === iface);
          const preferred = ipOnly(route['pref-src'] || '');
          const address = reachable.find(row => ipOnly(row.address) === preferred)
              || reachable.find(row => String(row.comment || '').split(' ').slice(0, 3).join(' ') === 'Exitflow modem ' + parsed.gateway)
              || reachable[0];
          if (!address) continue;
          const distance = isTrue(route.active) ? Number(route.distance || 1) : Infinity;
          const seen = gatewayInArp(state, parsed.gateway, iface);
          if (!isTrue(route.active) && !seen) continue;
          const cidr = chrCidr(address.address);
          const key = parsed.gateway + '%' + iface;
          const existing = found.get(key);
          if (existing) {
              if (isTrue(route.active)) {
                  existing.mainDefault = true;
                  existing.mainDefaultDistance = Math.min(existing.mainDefaultDistance, distance);
              }
              continue;
          }
          found.set(key, {
              gateway: parsed.gateway,
              iface,
              chrAddress: cidr.host,
              prefix: cidr.prefix,
              subnet: cidr.subnet,
              cidr,
              seen, mainDefault: isTrue(route.active), mainDefaultDistance: distance
          });
      }
      for (const row of state.addresses) {
          const tagged = String(row.comment || '').match(/^Exitflow modem (\d{1,3}(?:\.\d{1,3}){3})(?:\s+(\S+))?$/);
          if (!tagged) continue;
          const gateway = tagged[1].split('.').map(Number).join('.');
          if (!isIpv4(gateway) || !state.eligible.has(row.interface)) continue;
          let cidr;
          try { cidr = chrCidr(row.address); }
          catch { continue; }
          if (!cidr.contains(gateway) || cidr.host === gateway) continue;
          const port = tagged[2] || row.interface;
          const key = gateway + '%' + port;
          if (found.has(key)) continue;
          found.set(key, {
              gateway,
              iface: row.interface,
              port,
              chrAddress: cidr.host,
              prefix: cidr.prefix,
              subnet: cidr.subnet,
              cidr,
              seen: gatewayInArp(state, gateway, row.interface) || gatewayInArp(state, gateway, port)
          });
      }
      for (const route of state.routes) {
          const comment = String(route.comment || '');
          if (!comment.startsWith('Exitflow DHCP Internet:') && !comment.startsWith('Exitflow iface modem:')
              && !comment.startsWith('Exitflow paused modem: ')) continue;
          const parsed = parseRouteGateway(route);
          if (!parsed?.gateway || !parsed.iface || !state.eligible.has(parsed.iface)) continue;
          const address = state.addresses.find(row => {
              if (row.interface !== parsed.iface) return false;
              try {
                  const cidr = chrCidr(row.address);
                  return cidr.contains(parsed.gateway) && cidr.host !== parsed.gateway;
              } catch { return false; }
          });
          if (!address) continue;
          const key = parsed.gateway + '%' + parsed.iface;
          if (found.has(key)) continue;
          const cidr = chrCidr(address.address);
          found.set(key, {
              gateway: parsed.gateway,
              iface: parsed.iface,
              chrAddress: cidr.host,
              prefix: cidr.prefix,
              subnet: cidr.subnet,
              cidr,
              seen: gatewayInArp(state, parsed.gateway, parsed.iface)
          });
      }
      return [...found.values()].map(modem => ({
          ...modem,
          disabled: state.routes.some(route => route.comment === 'Exitflow paused modem: ' + modem.gateway
              && route['routing-table'] === modemTableName(modem.gateway)
              && route.gateway === modem.gateway + '%' + modem.iface && isTrue(route.disabled))
      }));
  }

  function modemServerName(gateway) {
      return 'exitflow-' + gateway.replaceAll('.', '-');
  }

  function modemNameKey(modem) {
      return modem.gateway + '%' + modem.iface;
  }

  function modemDefaultName(modem) {
      return (modem.port || modem.iface) + ' ' + modem.gateway;
  }

  function modemDisplayName(modem) {
      return store.modemNameRows.get(modemNameKey(modem))?.name || modemDefaultName(modem);
  }

  async function readModemNames() {
      const session = captureNetworkSession();
      const rows = await session.list('/ip/firewall/address-list?.proplist=.id,list,comment,disabled');
      session.assertCurrent();
      const next = new Map();
      for (const row of rows) {
          if (row.list !== MODEM_NAME_LIST) continue;
          const comment = String(row.comment || '');
          if (!comment.startsWith(MODEM_NAME_PREFIX)) continue;
          const rest = comment.slice(MODEM_NAME_PREFIX.length);
          const split = rest.indexOf(' ');
          if (split < 1) continue;
          const name = rest.slice(split + 1).trim();
          if (name) next.set(rest.slice(0, split), { name, id: row['.id'] });
      }
      store.modemNameRows = next;
  }

  async function writeModemName(modem, raw) {
      const session = captureNetworkSession();
      const apiFetch = session.request;
      const apiList = session.list;
      const deleteById = session.remove;
      const name = String(raw || '').trim();
      if (!name || name.length > 64 || /[\r\n]/.test(name)) {
          throw new Error('نام باید یک خط و حداکثر ۶۴ نویسه باشد.');
      }
      const key = modemNameKey(modem);
      const existing = store.modemNameRows.get(key);
      if (name === modemDefaultName(modem)) {
          if (existing?.id) await deleteById('/ip/firewall/address-list', existing.id);
          store.modemNameRows.delete(key);
          return name;
      }
      const body = {
          list: MODEM_NAME_LIST,
          address: ifacePolicyAddress(key),
          comment: MODEM_NAME_PREFIX + key + ' ' + name,
          disabled: 'yes'
      };
      if (!existing?.id) {
          await apiFetch('/ip/firewall/address-list', 'PUT', body);
          const rows = await apiList('/ip/firewall/address-list?.proplist=.id,list,comment');
          const row = rows.find(item => item.list === MODEM_NAME_LIST && item.comment === body.comment);
          store.modemNameRows.set(key, { name, id: row?.['.id'] || '' });
      } else {
          await apiFetch('/ip/firewall/address-list/' + assertId(existing.id), 'PATCH', body);
          existing.name = name;
      }
      return name;
  }

  function modemTableName(gateway) {
      return 'dhcp-' + gateway.replaceAll('.', '-');
  }

  function serverPool(state, server) {
      return state.pools.find(row => row.name === server?.['address-pool']);
  }

  function serverOutsideModem(state, server, modem) {
      const pool = serverPool(state, server);
      if (!pool) return false;
      const ranges = chrPoolRanges(pool);
      return ranges.length > 0 && ranges.every(([first, last]) => !modem.cidr.contains(first) || !modem.cidr.contains(last));
  }

  function serverForModem(state, modem) {
      const named = state.servers.find(row => row.name === modemServerName(modem.gateway));
      if (named && !serverOutsideModem(state, named, modem)) return named;
      const local = state.servers.filter(row => row.interface === modem.iface && !serverOutsideModem(state, row, modem));
      return local.find(row => {
          const pool = serverPool(state, row);
          return pool && poolInsideCidr(pool, modem.cidr);
      }) || local[0] || null;
  }

  function allocateChrPool(cidr, count, reserved) {
      const blocked = new Set(reserved.filter(isIpv4).map(chrIpNumber));
      const picks = [];
      for (let value = cidr.network + 1; value <= cidr.network + cidr.size - 2 && picks.length < count; value += 1) {
          if (!blocked.has(value)) picks.push(value);
      }
      if (picks.length < count) {
          throw new Error('در ' + cidr.subnet + ' فقط ' + picks.length + ' آدرس آزاد برای کلاینت هست.');
      }
      const ranges = [];
      let from = picks[0];
      let previous = picks[0];
      for (const value of picks.slice(1)) {
          if (value === previous + 1) {
              previous = value;
              continue;
          }
          ranges.push(chrFormatIp(from) + (from === previous ? '' : '-' + chrFormatIp(previous)));
          from = previous = value;
      }
      ranges.push(chrFormatIp(from) + (from === previous ? '' : '-' + chrFormatIp(previous)));
      return ranges.join(',');
  }

  function reservedModemIps(state, modem) {
      return [...new Set([modem.gateway, modem.chrAddress, ...state.routerIps.filter(ip => modem.cidr.contains(ip))])];
  }

  function lanAddressRow(state) {
      return state?.allAddresses.find(row => row.comment === LAN_DHCP_COMMENT && !isTrue(row.disabled) && String(row.address || '').includes('/')) || null;
  }

  function lanServer(state) {
      return state?.servers.find(row => row.name === LAN_DHCP_NAME || row.comment === LAN_DHCP_COMMENT) || null;
  }

  function lanCidrOf(state) {
      const row = lanAddressRow(state);
      if (!row) return null;
      try { return chrCidr(row.address); }
      catch { return null; }
  }

  function egressModemFor(state, modems, subnet) {
      if (!subnet) return null;
      const rule = (state.routingRules || []).find(row => !isTrue(row.disabled) && (
          row.comment === 'Exitflow DHCP Internet route: ' + subnet
          || (row['src-address'] === subnet && String(row.comment || '').startsWith('Exitflow DHCP Internet'))
      ));
      if (!rule?.table) return null;
      return modems.find(modem => modemTableName(modem.gateway) === rule.table) || null;
  }

  function modemPortName(modem) {
      if (modem.port && modem.port !== CLIENT_BRIDGE && modem.port !== 'ef-dns') return modem.port;
      if (modem.iface && modem.iface !== CLIENT_BRIDGE && modem.iface !== 'ef-dns') return modem.iface;
      return '';
  }

  function sharedClientPort(modems) {
      const ports = [...new Set(modems.map(modemPortName).filter(Boolean))];
      return ports.length === 1 ? ports[0] : '';
  }

  function visibleClientPort(state, modems) {
      const named = sharedClientPort(modems);
      if (named) return named;
      const slaves = (state?.ifaceRows || []).filter(row => row.slave && row.type === 'ether').map(row => row.name);
      return slaves.length === 1 ? slaves[0] : '';
  }

  function routeGatewayIp(route) {
      return String(route.gateway || route['immediate-gw'] || '').split('%')[0].split('@')[0];
  }

  function modemRecord(gateway, iface, address) {
      const cidr = chrCidr(address);
      return { gateway, iface, chrAddress: cidr.host, prefix: cidr.prefix, subnet: cidr.subnet, cidr, seen: true };
  }

  return { readChrDhcp, sameHost, gatewayInArp, probeModemGateways, isMainDefault, modemMissNote, chrIpNumber, chrFormatIp, chrCidr, chrPoolRanges, chrPoolSize, poolInsideCidr, parseRouteGateway, discoverModems, modemServerName, modemNameKey, modemDefaultName, modemDisplayName, readModemNames, writeModemName, modemTableName, serverPool, serverOutsideModem, serverForModem, allocateChrPool, reservedModemIps, lanAddressRow, lanServer, lanCidrOf, egressModemFor, modemPortName, sharedClientPort, visibleClientPort, routeGatewayIp, modemRecord };
}
