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

  async function pingModemInternet(modem, quiet = false) {
      const viewSession = ctx.live.monitoring ? captureNetworkSession() : null;
      const heading = 'پینگ اینترنت · ' + modemDisplayName(modem);
      const target = '8.8.8.8';
      const count = 1;
      const unavailable = message => {
          if (!quiet) showRelayToast(heading, message, true);
          return { received: 0, message };
      };
      if (!ctx.live.monitoring || !modem.iface || !isIpv4(modem.gateway) || !isIpv4(modem.chrAddress)) {
          return unavailable('برای تست، آدرس CHR و گیت‌وی مودم باید در دسترس باشند.');
      }
       const session = ctx.connection;
       const router = (path, method, body, timeout) => apiFetch(path, method, body, timeout, session);
       const cleanupRouter = captureNetworkSession().cleanup;
      const table = 'ef-ping-' + Array.from(crypto.getRandomValues(new Uint32Array(2)), n => n.toString(16)).join('');
      const source = session.base + ':' + modem.chrAddress;
      if (store.activeModemPingSources.has(source)) {
          return unavailable('تست دیگری با همین آدرس CHR در حال اجراست.');
      }
      store.activeModemPingSources.add(source);
      let tableId;
      let routeId;
      const rule = { path: '/routing/rule', key: 'comment', value: table, id: null };
      let routeAttempted = false;
      let ruleAttempted = false;
      let message;
      let summary;
      let failed;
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
          // Registering the route is the readiness check. Some REST responses omit the FIB flag.
          for (let attempt = 0; ; attempt++) {
              try {
                  routeId = asId(await router('/ip/route', 'PUT', route));
                  break;
              } catch (error) {
                  if (attempt === 4 || !tableRejected.test(error.message)) throw error;
                  await new Promise(resolve => setTimeout(resolve, 300));
              }
          }
          stage = 'پینگ اینترنت مودم';
          const ping = { address: target, 'src-address': modem.chrAddress };
          const measure = async (routing) => {
              const result = await router('/ping', 'POST', { ...ping, ...routing, count: String(count) }, 15000);
              const rejected = asList(result).find(row => tableRejected.test(String(row.status || '')));
              if (rejected) throw new Error(rejected.status);
              return result;
          };
          let response;
          try {
              response = await measure({ 'routing-table': table });
          } catch (error) {
              if (!tableRejected.test(error.message)) throw error;
              // Some RouterOS builds reject custom tables in /ping even when the FIB table exists.
              stage = 'آماده‌سازی قانون موقت پینگ';
              const src = modem.chrAddress + '/32';
              const dst = target + '/32';
              ruleAttempted = true;
              rule.id = asId(await router(rule.path, 'PUT', {
                  'src-address': src, 'dst-address': dst, disabled: 'no',
                  action: 'lookup-only-in-table', table, comment: table
              }));
              await placeFirstRouterRule(router, rule, row => {
                  // Simultaneous tests from other source addresses cannot match these packets.
                  if (!/^ef-ping-[0-9a-f]+$/.test(row.comment || '') || row['dst-address'] !== dst) return true;
                  const from = String(row['src-address'] || '').match(/^(\d+\.\d+\.\d+\.\d+)(?:\/32)?$/);
                  return !from || from[1] === modem.chrAddress;
              });
              stage = 'پینگ اینترنت مودم';
              response = await measure({});
          }
          summary = summarizePing(response);
          failed = summary.received === 0;
          const pingStatus = asList(response).find(row => row.status && !/^timeout$/i.test(row.status))?.status;
          message = failed
              ? `از ${target} پاسخی دریافت نشد (${count} بسته).` + (pingStatus ? ' · ' + pingStatus : '')
              : `${target} · ${summary.received} از ${summary.sent || count} پاسخ` + (summary.avg ? ' · ' + summary.avg : '');
      } catch (error) {
          failed = true;
          message = 'تست اجرا نشد (' + stage + '): ' + error.message;
      } finally {
          // Use the original router session even if the dashboard has switched routers.
          let cleanupFailed = false;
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
          if (cleanupFailed) {
              failed = true;
              message += ' · پاک کردن مسیر موقت روی CHR تأیید نشد.';
          }
          store.activeModemPingSources.delete(source);
          if (!quiet && viewSession?.isCurrent()) showRelayToast(heading, message, failed);
      }
      return failed ? { received: 0, message } : { ...summary, message };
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

  return { syncModemGatewayAccess, useDefaultModem, placeFirstRouterRule, pingModemInternet, repairModemSetup };
}
