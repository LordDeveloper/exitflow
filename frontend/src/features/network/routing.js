import { MODEM_GATEWAY_TAG, MODEM_GATEWAY_TABLE } from './constants.js';

export function createRouting(ctx) {
  const store = ctx.store;
  const { discoverModems, modemDisplayName, modemTableName, lanServer, lanCidrOf, ensureModemInternet, isTrue, isIpv4, ipOnly, apiList, apiFetch, normPrefix, assertId, deleteById, ensureFibTable, matchesGatewayFlow, deleteTrackedConnections, ensureOwnedRouterRow, modemKey, getBaseUrl, setDefaultModemFromCard, asList, asId, summarizePing, showRelayToast, flushClientConnections, ensureClientModemPath, readUplinks, modemByKey, readIfaceModemPolicy, ensureModemEgress, ensureRouterDefaultViaModem, reconcileIfaceModems, confirmPanel, captureNetworkSession } = ctx;

  async function syncModemGatewayAccess(state, enable, gatewayAdded = null) {
      const lan = lanCidrOf(state);
      const server = lanServer(state);
      const activeLan = lan && server && !isTrue(server.disabled) && !isTrue(server.invalid);
      if (enable && !activeLan) throw new Error('ابتدا DHCP مشترک Exitflow را فعال کنید.');
      const modems = activeLan ? discoverModems(state) : [];
      const byGateway = new Map();
      for (const modem of modems) {
          const owners = byGateway.get(modem.gateway) || new Map();
          owners.set(modemKey(modem), modem);
          byGateway.set(modem.gateway, owners);
      }
      const targets = [...byGateway.values()].filter(owners => owners.size === 1)
          .map(owners => owners.values().next().value)
          .filter(modem => (!gatewayAdded || modem.gateway === gatewayAdded)
              && !lan.contains(modem.gateway) && !state.routerIps.includes(modem.gateway));
      if (gatewayAdded && !targets.length) return '';
      if (enable && !targets.length) throw new Error('گیت‌وی قابل‌مسیریابی روی CHR پیدا نشد.');

      const natPath = '/ip/firewall/nat';
      const markPath = '/ip/firewall/mangle';
      const filterPath = '/ip/firewall/filter';
      const routePath = '/ip/route';
      const wanted = new Set();
      const owned = row => String(row.comment || '').startsWith(MODEM_GATEWAY_TAG);
      if (targets.length && state.routes.some(row => row['routing-table'] === MODEM_GATEWAY_TABLE && !owned(row))) {
          throw new Error('جدول گیت‌وی مودم‌ها مسیر خارج از مدیریت Exitflow دارد.');
      }
      const existingNats = state.nat.filter(row => owned(row)
          && (!gatewayAdded || row.comment === MODEM_GATEWAY_TAG + 'nat ' + gatewayAdded));
      const refreshFlows = [];
      const keep = async (path, part, fields, before) => {
          const comment = MODEM_GATEWAY_TAG + part;
          wanted.add(comment);
          return ensureOwnedRouterRow(path, comment, fields, before);
      };
      const beforeForeign = (chain) => row => row.chain === chain && !owned(row);
      if (targets.length && !gatewayAdded) {
          await ensureFibTable(MODEM_GATEWAY_TABLE);
          await keep('/routing/rule', 'lookup', {
              'routing-mark': MODEM_GATEWAY_TABLE, action: 'lookup-only-in-table', table: MODEM_GATEWAY_TABLE
          }, row => !row['routing-mark'] || row['routing-mark'] === MODEM_GATEWAY_TABLE);
      }
      const filters = targets.length ? await apiList(filterPath + '?.proplist=chain,action,disabled') : [];
      const fastTrack = row => row.chain === 'forward' && row.action === 'fasttrack-connection';
      for (const modem of targets) {
          const gateway = modem.gateway;
          const scope = { 'src-address': lan.subnet, 'dst-address': gateway + '/32' };
          const routeChanged = await keep(routePath, 'route ' + gateway, {
              'dst-address': scope['dst-address'], 'routing-table': MODEM_GATEWAY_TABLE, gateway: gateway + '%' + modem.iface
          });
          const natChanged = await keep(natPath, 'nat ' + gateway, {
              ...scope, chain: 'srcnat', action: 'src-nat', 'out-interface': modem.iface, 'to-addresses': modem.chrAddress
          }, beforeForeign('srcnat'));
          if (filters.some(row => fastTrack(row) && !isTrue(row.disabled))) {
              const stateful = { chain: 'forward', action: 'accept', 'connection-state': 'established,related' };
              await keep(filterPath, 'out ' + gateway, {
                  ...stateful, ...scope, 'out-interface': modem.iface
              }, fastTrack);
              await keep(filterPath, 'in ' + gateway, {
                  ...stateful, 'src-address': scope['dst-address'], 'dst-address': scope['src-address'], 'in-interface': modem.iface
              }, fastTrack);
          }
          const markChanged = await keep(markPath, 'mark ' + gateway, {
              ...scope, chain: 'prerouting', action: 'mark-routing', 'dst-address-type': '!local',
              'new-routing-mark': MODEM_GATEWAY_TABLE, passthrough: 'no'
          }, beforeForeign('prerouting'));
          if (routeChanged || natChanged || markChanged) refreshFlows.push(scope);
      }
      for (const path of gatewayAdded ? [] : [markPath, natPath, filterPath, routePath]) {
          const rows = await apiList(path + '?.proplist=.id,comment');
          for (const row of rows) {
              if (row['.id'] && owned(row) && !wanted.has(row.comment)) await deleteById(path, row['.id']);
          }
      }
      refreshFlows.push(...existingNats.filter(row => !wanted.has(row.comment)
          || refreshFlows.some(scope => ipOnly(scope['dst-address']) === ipOnly(row['dst-address'])
              && scope['src-address'] !== row['src-address'])));
      if (refreshFlows.length) {
          const connections = await apiList('/ip/firewall/connection?.proplist=.id,src-address,dst-address');
          await deleteTrackedConnections(connections.filter(row => row['.id'] && refreshFlows.some(scope => matchesGatewayFlow(scope, row))));
      }
      const skipped = gatewayAdded ? 0 : byGateway.size - targets.length;
      return 'دسترسی LAN مشترک به ' + targets.length + ' گیت‌وی تنظیم شد.'
          + (skipped ? ' ' + skipped + ' گیت‌وی به دلیل تداخل آدرس یا اینترفیس کنار گذاشته شد.' : '');
  }

  async function useDefaultModem(state, modem) {
      const current = discoverModems(state).find(item => item.gateway === modem.gateway && item.iface === modem.iface);
      if (!current) throw new Error('این مودم دیگر در فهرست نیست.');
      const failed = await setDefaultModemFromCard(current);
      const cidr = lanCidrOf(state);
      if (cidr && lanServer(state)) {
          try { await ensureModemInternet(cidr.subnet, current); }
          catch (error) { failed.push('به‌روزرسانی خروجی DHCP: ' + error.message); }
      }
      if (failed.length) throw new Error('مودم پیش‌فرض ذخیره شد. ' + failed.join(' | '));
      return 'مودم پیش‌فرض: ' + modemDisplayName(current) + '.';
  }

  async function placeFirstRouterRule(router, resource, matches = () => true) {
      const readRules = async () => asList(await router(resource.path))
          .filter(row => !isTrue(row.disabled) && matches(row));
      let rules = await readRules();
      resource.id ||= rules.find(row => row[resource.key] === resource.value)?.['.id'];
      if (!resource.id || !rules.some(row => row['.id'] === resource.id)) {
          throw new Error('قانون موقت فعال در ' + resource.path + ' پیدا نشد.');
      }
      if (rules[0]?.['.id'] !== resource.id) {
          // RouterOS REST expects the destination item's internal ID, not its printed row number.
          await router(resource.path + '/move', 'POST', {
              numbers: assertId(resource.id), destination: assertId(rules[0]['.id'])
          });
          rules = await readRules();
      }
      if (rules[0]?.['.id'] !== resource.id) {
          throw new Error('اولویت قانون موقت در ' + resource.path + ' تأیید نشد.');
      }
  }

  async function withModemProbe(modem, target, run) {
      if (!ctx.live.monitoring || modem.disabled || !modem.iface || !isIpv4(modem.gateway) || !isIpv4(modem.chrAddress) || !isIpv4(target)) {
          throw new Error('آدرس مقصد، آدرس CHR یا گیت‌وی مودم معتبر نیست.');
      }
      const session = ctx.connection;
      const router = (path, method, body, timeout) => apiFetch(path, method, body, timeout, session);
      const cleanupRouter = captureNetworkSession().cleanup;
      const table = 'ef-ping-' + Array.from(crypto.getRandomValues(new Uint32Array(2)), n => n.toString(16)).join('');
      const source = session.base + ':' + modem.chrAddress;
      if (store.activeModemPingSources.has(source)) {
          throw new Error('تست دیگری با همین آدرس CHR در حال اجراست.');
      }
      store.activeModemPingSources.add(source);
      let tableId;
      let routeId;
      const rule = { path: '/ip/firewall/mangle', key: 'comment', value: table, id: null };
      let routeAttempted = false;
      let ruleAttempted = false;
      let failure;
      let result;
      let cleanupFailed = false;
      let stage = 'ساخت جدول موقت';
      const tableRejected = /unknown routing table|(?:unknown|invalid) (?:argument|parameter).*routing-table|does not match any value of routing-table|routing table.*(?:not found|does not exist)/i;
      try {
          tableId = asId(await router('/routing/table', 'PUT', { name: table, fib: 'yes' }));
          stage = 'ثبت مسیر موقت به مودم';
          const route = {
              'dst-address': target + '/32', gateway: modem.gateway + '%' + modem.iface,
              'routing-table': table, comment: table
          };
          routeAttempted = true;
          // RouterOS can take a moment to accept routes in a new FIB table.
          for (let attempt = 0; ; attempt++) {
              try {
                  routeId = asId(await router('/ip/route', 'PUT', route));
                  break;
              } catch (error) {
                  if (attempt === 4 || !tableRejected.test(error.message)) throw error;
                  await new Promise(resolve => setTimeout(resolve, 300));
              }
          }
          stage = 'تأیید فعال شدن مسیر موقت';
          let active = false;
          for (let attempt = 0; attempt < 5; attempt++) {
              const rows = asList(await router('/ip/route?comment=' + table + '&.proplist=comment,active,immediate-gw'));
              const current = rows.find(row => row.comment === table);
              if (isTrue(current?.active) && (!current['immediate-gw'] || String(current['immediate-gw']).split('@')[0] === modem.gateway + '%' + modem.iface)) {
                  active = true;
                  break;
              }
              await new Promise(resolve => setTimeout(resolve, 200));
          }
          if (!active) throw new Error('گیت‌وی ' + modem.gateway + ' روی ' + modem.iface + ' در FIB فعال نشد.');
          stage = 'اجرای تست از مودم';
          let fallback = false;
          const output = asList(await router('/ip/firewall/mangle?chain=output&.proplist=chain,action,disabled'));
          const needsPriority = output.some(row => row.chain === 'output' && !isTrue(row.disabled)
              && ['mark-routing', 'jump', 'accept', 'return'].includes(row.action));
          const pinOutput = async (protocol) => {
              if (ruleAttempted) return;
              ruleAttempted = true;
              const dst = target + '/32';
              rule.id = asId(await router(rule.path, 'PUT', {
                  'src-address': modem.chrAddress + '/32', 'dst-address': dst, disabled: 'no',
                  chain: 'output', action: 'mark-routing', 'new-routing-mark': table,
                  protocol, passthrough: 'no', comment: table
              }));
              await placeFirstRouterRule(router, rule, row => row.chain === 'output'
                  && (!/^ef-ping-[0-9a-f]+$/.test(row.comment || '') || row['dst-address'] !== dst
                      || ipOnly(row['src-address']) === modem.chrAddress));
          };
          const send = async (path, fields, timeout) => {
              const body = { ...fields, address: target, 'src-address': modem.chrAddress };
              const protocol = fields.protocol || 'icmp';
              if (needsPriority) await pinOutput(protocol);
              if (!fallback) {
                  try {
                      const response = asList(await router(path, 'POST', { ...body, 'routing-table': table }, timeout));
                      if (response.some(row => tableRejected.test(String(row.status || '')))) throw new Error('unknown routing table');
                      return response;
                  } catch (error) {
                      if (!tableRejected.test(error.message) && !/routing-table/i.test(error.message)) throw error;
                  }
                  await pinOutput(protocol);
                  fallback = true;
              }
              return asList(await router(path, 'POST', body, timeout));
          };
          result = await run(send);
      } catch (error) {
          failure = new Error(stage + ': ' + error.message);
      } finally {
          // Use the original router session even if the dashboard has switched routers.
          for (const [path, field, id, attempted] of [
              [rule.path, rule.key, rule.id, ruleAttempted],
              ['/ip/route', 'comment', routeId, routeAttempted],
              ['/routing/table', 'name', tableId, true]
          ]) {
              if (!attempted) continue;
              try {
                   const row = id ? null : asList(await cleanupRouter(path)).find(item => item[field] === table);
                  const ownedId = id || row?.['.id'];
                   if (ownedId) await cleanupRouter(path + '/' + assertId(ownedId), 'DELETE');
              } catch (error) {
                  if (!/404|no such|not found/i.test(error.message)) cleanupFailed = true;
              }
          }
          store.activeModemPingSources.delete(source);
      }
      if (cleanupFailed) throw new Error((failure ? failure.message + ' · ' : '') + 'پاک کردن مسیر موقت روی CHR تأیید نشد.');
      if (failure) throw failure;
      return result;
  }

  async function pingModemInternet(modem, quiet = false) {
      const session = captureNetworkSession();
      let summary;
      let message;
      try {
          summary = await withModemProbe(modem, '8.8.8.8', async send => {
              const first = summarizePing(await send('/ping', { count: '1' }, 10000));
              if (first.received) return { ...first, sent: 1 };
              const retry = summarizePing(await send('/ping', { count: '1' }, 10000));
              return { ...retry, sent: 2 };
          });
          message = '8.8.8.8 · ' + summary.received + ' از ' + summary.sent + ' پاسخ' + (summary.avg ? ' · ' + summary.avg : '');
      } catch (error) {
          summary = { received: 0 };
          message = error.message;
      }
      if (!quiet && session.isCurrent()) showRelayToast('پینگ اینترنت · ' + modemDisplayName(modem), message, !summary.received);
      return { ...summary, message };
  }

  async function runModemDiagnostic(generation, key, options, report, signal) {
      const session = captureNetworkSession();
      if (generation !== ctx.live.clientConnectionGeneration) throw new Error('اتصال به روتر تغییر کرد.');
      if (!store.chrDhcpState) throw new Error('ابتدا وضعیت مودم‌ها را بارگذاری کنید.');
      const modem = modemByKey(discoverModems(store.chrDhcpState), key);
      if (!modem) throw new Error('مودم پیدا نشد.');
      const target = options.target;
      if (!isIpv4(target)) throw new Error('یک IPv4 معتبر وارد کنید.');
      const check = () => { session.assertCurrent(); signal.throwIfAborted(); };
      check();
      const [arp, addresses, routes, nats] = await Promise.all([
          apiList('/ip/arp?.proplist=address,interface,status,mac-address'),
          apiList('/ip/address?.proplist=address,interface,disabled,invalid'),
          apiList('/ip/route?.proplist=dst-address,gateway,immediate-gw,routing-table,active,disabled'),
          apiList('/ip/firewall/nat?.proplist=action,chain,out-interface,routing-mark,to-addresses,disabled')
      ]);
      check();
      const table = modemTableName(modem.gateway);
      report('گیت‌وی ' + modem.gateway + ' · اینترفیس ' + modem.iface + ' · مبدأ ' + modem.chrAddress);
      const address = addresses.find(row => ipOnly(row.address) === modem.chrAddress && row.interface === modem.iface && !isTrue(row.disabled) && !isTrue(row.invalid));
      const route = routes.find(row => row['routing-table'] === table && normPrefix(row['dst-address']) === '0.0.0.0/0' && !isTrue(row.disabled));
      const nat = nats.some(row => row.chain === 'srcnat' && row.action === 'src-nat' && row['routing-mark'] === table
          && row['out-interface'] === modem.iface && row['to-addresses'] === modem.chrAddress && !isTrue(row.disabled));
      report('آدرس CHR: ' + (address ? 'فعال' : 'پیدا نشد یا نامعتبر است'));
      report('ARP گیت‌وی: ' + (arp.find(row => row.address === modem.gateway && row.interface === modem.iface)?.status || 'نامشخص'));
      report('مسیر اختصاصی: ' + (route ? (isTrue(route.active) ? 'فعال' : 'غیرفعال') + ' · ' + (route['immediate-gw'] || route.gateway) : 'پیدا نشد'));
      report('NAT اختصاصی WireGuard: ' + (nat ? 'موجود' : 'پیدا نشد؛ برای مودم بدون Peer ممکن است طبیعی باشد'));
      const gateway = summarizePing(await apiFetch('/ping', 'POST', { address: modem.gateway, interface: modem.iface,
          'src-address': modem.chrAddress, count: '3', interval: '300ms' }, 6000));
      check();
      report('پینگ گیت‌وی: ' + gateway.received + ' از ۳ پاسخ');
      const external = await withModemProbe(modem, target, async send => {
          const measure = async () => summarizePing(await send('/ping', { count: '3', interval: '300ms' }, 6000));
          const initial = await measure();
          check();
          report('پینگ اینترنت: ' + initial.received + ' از ۳ پاسخ');
          if (initial.received === 3) return initial;
          const repeated = await measure();
          check();
          report('پینگ مجدد روی همان مسیر: ' + repeated.received + ' از ۳ پاسخ');
          return { received: initial.received + repeated.received };
      });
      check();
      report(external.received ? 'مسیر ICMP اینترنت روی این مودم پاسخ می‌دهد.'
          : gateway.received ? 'گیت‌وی پاسخ می‌دهد، اما مقصد اینترنت از این مودم پاسخ نداد؛ مسیر WAN یا ICMP مقصد را بررسی کنید.'
              : 'گیت‌وی و مقصد پاسخ ندادند؛ آدرس مبدأ، ARP و اتصال مودم به پورت CHR را بررسی کنید.');
  }

  async function rebuildModemRules(state, { retiredSource } = {}) {
      const modems = discoverModems(state).filter(modem => !modem.disabled);
      if (!modems.length && !retiredSource) throw new Error('مودم فعالی برای بازنویسی پیدا نشد.');
      if (new Set(modems.map(modem => modem.gateway)).size !== modems.length) {
          throw new Error('گیت‌وی تکراری روی چند مسیر مشاهده شد. ابتدا تداخل گیت‌وی را بررسی کنید.');
      }
      const [[interfaces], policy, clients] = await Promise.all([
          readUplinks(), readIfaceModemPolicy(), apiList('/ip/firewall/address-list?.proplist=list,address,disabled')
      ]);
      const cache = {};
      for (const modem of modems) await ensureModemEgress(modem, cache);
      const lan = lanCidrOf(state);
      const egress = lan && lanServer(state) ? ctx.egressModemFor(state, modems, lan.subnet) : null;
      if (egress) await ensureModemInternet(lan.subnet, egress, { ensurePath: false });
      await reconcileIfaceModems(interfaces, { updateDefault: false, modems, policy, egressPrepared: true });
      const used = new Set();
      for (const modem of modems) {
          const list = ctx.live.CLIENT_MODEM_PREFIX + modemKey(modem);
          const ips = clients.filter(row => row.list === list && !isTrue(row.disabled))
              .map(row => ipOnly(row.address)).filter(isIpv4);
          if (!ips.length) continue;
          await ensureClientModemPath(list, modem);
          for (const ip of ips) used.add(ip);
      }
      if (used.size) await flushClientConnections(used, { preserveGateways: true });
      const affected = interfaces.filter(iface => !/^mv-wg-/i.test(iface.name)
          && !isTrue(iface.disabled) && ctx.resolvedIfaceModem(iface.name, modems, policy).modem);
      const failures = await ctx.restartAfterModemChanges(affected.map(iface => retiredSource ? { iface, retiredSource } : { iface }));
      return 'قوانین خروجی ' + modems.length + ' مودم بازنویسی شد.'
          + (failures.length ? ' راه‌اندازی دوبارهٔ بعضی اینترفیس‌ها ناموفق بود: ' + failures.join('، ') : '');
  }

  async function toggleModem(state, requested) {
      const current = modemByKey(discoverModems(state), modemKey(requested));
      if (!current) throw new Error('مودم روی روتر پیدا نشد.');
      const gateway = current.gateway + '%' + current.iface;
      const table = modemTableName(current.gateway);
      const paused = 'Exitflow paused modem: ' + current.gateway;
      const pausedMain = 'Exitflow paused main: ' + gateway;
      const primary = state.routes.filter(row => normPrefix(row['dst-address']) === '0.0.0.0/0'
          && (row['routing-table'] || 'main') === 'main'
          && parseGatewayMatches(row, current));
      const managedMain = primary.find(row => row.comment === (current.disabled ? pausedMain : 'Internet via modem'));
      const dedicated = state.routes.filter(row => row['routing-table'] === table
          && normPrefix(row['dst-address']) === '0.0.0.0/0' && row.gateway === gateway);
      const owned = row => [paused, 'Exitflow iface modem: ' + current.gateway, 'Exitflow DHCP Internet: ' + current.gateway].includes(row.comment);
      const route = dedicated.find(row => row.comment === paused) || dedicated.find(row => owned(row) && !isTrue(row.disabled));
      if (!route || (current.disabled && route.comment !== paused)) throw new Error('مسیر اختصاصی مدیریت‌شدهٔ مودم پیدا نشد.');
      if (!current.disabled && (dedicated.some(row => row !== route && !isTrue(row.disabled)) ||
          primary.some(row => row !== managedMain && !isTrue(row.disabled)))) {
          throw new Error('این مودم مسیر فعال دیگری دارد. ابتدا مسیر تکراری یا خارج از مدیریت ExitFlow را بررسی کنید.');
      }
      if (!current.disabled && managedMain && !isTrue(managedMain.disabled)
          && !await confirmPanel('مسیر پیش‌فرض این مودم غیرفعال می‌شود و ممکن است اینترنت قطع شود. ادامه می‌دهید؟',
              { title: 'غیرفعال کردن مودم پیش‌فرض', acceptLabel: 'غیرفعال کردن', destructive: true })) return '';
      const patchRoute = (row, fields) => apiFetch('/ip/route/' + assertId(row['.id']), 'PATCH', fields);
      const previous = { comment: route.comment, disabled: isTrue(route.disabled) ? 'yes' : 'no' };
      await patchRoute(route, current.disabled
          ? { comment: 'Exitflow iface modem: ' + current.gateway, disabled: 'no' }
          : { comment: paused, disabled: 'yes' });
      try {
          if (managedMain && (current.disabled || !isTrue(managedMain.disabled))) {
              await patchRoute(managedMain, current.disabled
                  ? { comment: 'Internet via modem', disabled: 'no' }
                  : { comment: pausedMain, disabled: 'yes' });
          }
      } catch (error) {
          ctx.captureNetworkSession().assertCurrent();
          await patchRoute(route, previous);
          throw error;
      }
      return modemDisplayName(current) + (current.disabled ? ' فعال شد.' : ' غیرفعال شد.');
  }

  function parseGatewayMatches(row, modem) {
      const parsed = ctx.parseRouteGateway(row);
      return parsed?.gateway === modem.gateway && (!parsed.iface || parsed.iface === modem.iface);
  }

  async function repairModemSetup(state, modem) {
      const modems = discoverModems(state);
      const current = modemByKey(modems, modemKey(modem));
      if (!current) throw new Error('آدرس CHR یا اینترفیس این مودم دیگر در دسترس نیست.');
      if (modems.some(other => other.gateway === current.gateway && other.iface !== current.iface)) {
          throw new Error('این گیت‌وی روی چند اینترفیس دیده می‌شود و مسیر اختصاصی مودم قابل تشخیص نیست.');
      }
      const label = modemDisplayName(current);
      const router = getBaseUrl();
      if (!await confirmPanel(
          'مسیر و قوانین خروجی «' + label + '» روی CHR بازسازی و بعد اینترنت همین مودم بررسی شود؟',
          { title: 'تعمیر مودم', acceptLabel: 'تعمیر' }
      )) return 'تعمیر لغو شد.';
      if (!ctx.live.monitoring || getBaseUrl() !== router) throw new Error('اتصال به روتر تغییر کرد.');

      const table = modemTableName(current.gateway);
      const routes = await apiList('/ip/route?.proplist=.id,dst-address,routing-table,gateway,immediate-gw,pref-src,disabled,dynamic,comment');
      const defaults = routes.filter(row => row['routing-table'] === table && normPrefix(row['dst-address']) === '0.0.0.0/0');
      const ownedComments = ['Exitflow DHCP Internet: ' + current.gateway, 'Exitflow iface modem: ' + current.gateway];
      if (defaults.length > 1 || defaults.some(row => isTrue(row.dynamic) || !ownedComments.includes(row.comment))) {
          throw new Error('جدول مسیر این مودم دارای مسیر تکراری یا خارج از مدیریت Exitflow است.');
      }
      const [[interfaces], policy, clients] = await Promise.all([
          readUplinks(), readIfaceModemPolicy(), apiList('/ip/firewall/address-list?.proplist=list,address,disabled')
      ]);
      await ensureModemEgress(current, { routes });
      if (policy.fallback === modemKey(current)) await ensureRouterDefaultViaModem(current, { repairOnly: true });
      await reconcileIfaceModems(interfaces, { repairModem: current, modems, policy });

      const lan = lanCidrOf(state);
      if (lan && lanServer(state)) {
          const rule = state.routingRules.find(row => row.comment === 'Exitflow DHCP Internet route: ' + lan.subnet);
          const nat = state.nat.find(row => row.comment === 'Exitflow DHCP Internet: ' + lan.subnet);
          if (rule?.table === table || (!rule && nat?.['to-addresses'] === current.chrAddress && nat['out-interface'] === current.iface)) {
              await ensureModemInternet(lan.subnet, current, { ensurePath: false });
          }
      }
      const clientList = ctx.live.CLIENT_MODEM_PREFIX + modemKey(current);
      const assignedIps = new Set(clients.filter(row => row.list === clientList && !isTrue(row.disabled))
          .map(row => String(row.address || '').replace(/\/32$/, '')).filter(isIpv4));
      if (assignedIps.size) {
          await ensureClientModemPath(clientList, current);
          await flushClientConnections(assignedIps, { preserveGateways: true });
      }
      const result = await pingModemInternet(current, true);
      if (!result.received) throw new Error('مسیر و قوانین «' + label + '» بازسازی شد. ' + result.message);
      return 'تنظیمات خروجی «' + label + '» بازسازی شد. پینگ اینترنت: ' + result.received + ' پاسخ.';
  }

  return { syncModemGatewayAccess, useDefaultModem, placeFirstRouterRule, pingModemInternet, runModemDiagnostic, rebuildModemRules, toggleModem, repairModemSetup };
}
