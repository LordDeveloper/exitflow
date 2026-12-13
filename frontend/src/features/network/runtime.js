import { defaultIfaceModem } from '../interfaces/modem-selection.js';
import { modemTrafficStatus, stabilizeModemStatus } from './modem-status.js';
import { CHR_DNS_PRESETS, MODEM_GATEWAY_TAG } from './constants.js';

export function createRuntime(ctx) {
  const store = ctx.store;
  const { readChrDhcp, modemMissNote, chrCidr, chrPoolSize, poolInsideCidr, discoverModems, modemDefaultName, modemDisplayName, readModemNames, writeModemName, serverPool, allocateChrPool, lanAddressRow, lanServer, lanCidrOf, egressModemFor, modemPortName, visibleClientPort, resetChrDhcpAccess, pinLanLeasesByMac, ensureDhcpResetScript, syncModemGatewayAccess, pingModemInternet, isTrue, isIpv4, ipOnly, modemKey, showRelayToast, isPrivateLan, modemByKey, formatSpeed, loadInterfacePanel, readIfaceModemPolicy, publishInterfaces, runInterfaceAction, captureNetworkSession } = ctx;

  const modemStatuses = new Map();
  let statusGeneration;

  async function runChrDhcpAction(action, modemAction = false, enableGatewayAccess = false, gatewayAdded = null) {
      if (store.chrDhcpBusy) return;
      if (!ctx.live.monitoring) { setNetworkStatus('ابتدا به CHR متصل شوید.', modemAction); return false; }
      const session = captureNetworkSession();
      store.chrDhcpBusy = true;
      setNetworkStatus(modemAction ? 'در حال خواندن وضعیت مودم‌ها…' : 'در حال خواندن DHCP از CHR…', modemAction);
      const names = action ? null : readModemNames().catch(() => undefined);
      let state;
      try {
          state = await readChrDhcp({ includeLeases: !modemAction || Boolean(action) });
          session.assertCurrent();
          let message = action ? await action(state, ctx) : '';
          session.assertCurrent();
          if (action) state = await readChrDhcp();
          session.assertCurrent();
          store.networkGeneration = ctx.live.clientConnectionGeneration;
          store.chrDhcpState = state;
          if (gatewayAdded) {
              modemStatuses.clear();
              store.modemConnectionSample = null;
              store.modemConnectionRates = new Map();
              store.modemPortRates = new Map();
          }
          let scriptError = '';
          if (enableGatewayAccess || (action && state.routingRules.some(row => row.comment === MODEM_GATEWAY_TAG + 'lookup'))) {
              try {
                  const result = await syncModemGatewayAccess(state, enableGatewayAccess, gatewayAdded);
                  session.assertCurrent();
                  if (enableGatewayAccess) message = result;
              } catch (error) {
                  scriptError = ' دسترسی به گیت‌وی مودم‌ها: ' + error.message;
              }
          }
          try { if (!modemAction) await ensureDhcpResetScript(); }
          catch (error) { scriptError = ' اسکریپت بازنشانی روی روتر ذخیره نشد: ' + error.message; }
          session.assertCurrent();
          if (!modemAction && !scriptError && lanServer(state)) {
              try { await pinLanLeasesByMac(); }
              catch (error) { scriptError = ' ثابت کردن آیپی دستگاه‌ها انجام نشد: ' + error.message; }
          }
          session.assertCurrent();
          const text = ((message || '') + scriptError).trim();
          if (text) showDhcpToast(text, Boolean(scriptError));
          setNetworkStatus(text ? '' : modemAction ? 'وضعیت مودم‌ها دریافت شد.' : 'وضعیت DHCP دریافت شد.', modemAction);
          return true;
      } catch (error) {
          if (!session.isCurrent()) return false;
          const moved = Boolean(error.accessMoved);
          const recovered = !moved && action ? await readChrDhcp().catch(() => store.chrDhcpState) : store.chrDhcpState;
          if (!session.isCurrent()) return false;
          store.chrDhcpState = recovered;
          setNetworkStatus(moved ? error.message : '', modemAction);
          showDhcpToast(error.message, !moved);
          store.networkAddStatus = error.message;
          return false;
      } finally {
          if (session.isCurrent()) await (names ?? readModemNames().catch(() => undefined));
          store.chrDhcpBusy = false;
          if (session.isCurrent()) renderChrDhcp(store.chrDhcpState);
          else publishNetwork();
      }
  }

  function renderChrDhcp(state) {
      publishNetwork(state);
  }

  function networkLanPreview(raw, amount, selected) {
      raw = String(raw || '').trim();
      const modems = store.chrDhcpState ? discoverModems(store.chrDhcpState) : [];
      const egress = modems.find(item => modemKey(item) === selected);
      let cidr = null;
      if (raw) {
          try { cidr = chrCidr(raw.includes('/') ? raw : raw + '/16'); }
          catch { cidr = null; }
      }
      if (!cidr || !Number.isInteger(amount) || amount < 1) {
          return { range: '', hint: 'آدرس را مثل 10.48.0.1/16 وارد کنید. کلاینت به هر مودمی که وصل شود از همین سرور آدرس می‌گیرد.' };
      }
      try {
          return {
              range: 'محدودهٔ کلاینت‌ها: ' + allocateChrPool(cidr, amount, [cidr.host]),
              hint: 'Gateway کلاینت‌ها ' + cidr.host + ' است و از پورت هر مودم همین آدرس را می‌گیرند.'
                  + (egress ? ' اینترنت از مودم ' + modemDisplayName(egress) + ' خارج می‌شود.' : ' با افزودن مودم، خروجی اینترنت را انتخاب کنید.')
          };
      } catch (error) {
          return { range: '', hint: error.message };
      }
  }

  function sampleModemConnections(connections, now) {
      const previous = store.modemConnectionSample;
      if (previous && now <= previous.at) return;
      const seconds = previous ? (now - previous.at) / 1000 : 0;
      const available = !connections.length || connections.some(row => row['reply-dst-address']);
      const comparable = available && previous?.available && seconds <= ctx.live.SPEED_GAP_MAX;
      const counters = new Map();
      const rates = new Map();
      const state = store.chrDhcpState;
      const modems = state ? discoverModems(state) : ctx.live.ifaceModems;
      const routerIps = new Set(state?.routerIps);
      const sources = new Set(modems
          .filter(modem => !modems.some(other => other !== modem && other.chrAddress === modem.chrAddress))
          .map(modem => modem.chrAddress));
      if (comparable) {
          for (const address of sources) {
              if (previous.sources.has(address)) rates.set(address, { rxSpeed: 0, txSpeed: 0 });
          }
      }
      for (const row of connections) {
          const destination = ipOnly(row['dst-address']);
          const source = ipOnly(row['src-address']);
          const outgoingAddress = ipOnly(row['reply-dst-address']);
          const inbound = sources.has(destination);
          const address = inbound ? destination : outgoingAddress;
          const remote = inbound ? source : destination;
          const rx = Number(row[inbound ? 'orig-bytes' : 'repl-bytes']);
          const tx = Number(row[inbound ? 'repl-bytes' : 'orig-bytes']);
          if (!sources.has(address) || !row['.id'] || !isIpv4(remote) || isPrivateLan(remote)
              || routerIps.has(remote) || isTrue(row.dstnat)
              || !Number.isFinite(rx) || !Number.isFinite(tx) || rx < 0 || tx < 0) continue;
          const key = JSON.stringify([row['.id'], row.protocol, row['src-address'], row['dst-address'], row['reply-dst-address']]);
          counters.set(key, { rx, tx });
          const older = previous?.counters.get(key);
          const rate = rates.get(address);
          if (rate && rx >= (older?.rx ?? 0) && tx >= (older?.tx ?? 0)) {
              rate.rxSpeed += (rx - (older?.rx ?? 0)) / seconds;
              rate.txSpeed += (tx - (older?.tx ?? 0)) / seconds;
          }
      }
      store.modemConnectionSample = { at: now, available, counters, sources };
      store.modemConnectionRates = rates;
  }

  function paintModemSpeeds() {
      publishNetwork();
  }

  function showDhcpToast(message, failed = false) {
      const text = String(message || '').trim();
      if (!text) return;
      const split = text.indexOf('. ');
      const heading = split > 0 ? text.slice(0, split + 1) : text;
      const detail = split > 0 ? text.slice(split + 2).trim() : '';
      showRelayToast(heading, detail, failed, 7000);
  }

  function setChrDhcpStatus(text) {
      if (store.networkOperation) store.networkOperation.assertCurrent();
      store.networkAddStatus = text;
      setNetworkStatus(text);
  }

  function setNetworkStatus(text, modem = false) {
      if (modem) store.networkModemStatus = text;
      else store.networkStatus = text;
      publishNetwork();
  }

  function modemTraffic(modem, modems, state = store.chrDhcpState) {
      const port = modemPortName(modem);
      const shared = !port || modems.some(item => modemKey(item) !== modemKey(modem) && (
          (modemPortName(item) || item.iface) === port || (port === modem.iface && item.iface === modem.iface)
      ));
      const portRate = !shared ? store.modemPortRates.get(port) : null;
      const rates = portRate || store.modemConnectionRates.get(modem.chrAddress);
      const down = Boolean(modem.disabled || state?.running.get(modem.port || modem.iface) === false);
      const generation = ctx.live.clientConnectionGeneration;
      if (generation !== statusGeneration) {
          modemStatuses.clear();
          statusGeneration = generation;
      }
      const key = modemKey(modem);
      const now = Date.now();
      const sampleAt = rates?.at ?? store.modemConnectionSample?.at;
      const fresh = sampleAt != null && now - sampleAt <= ctx.live.SPEED_GAP_MAX * 1000;
      const candidate = modemTrafficStatus(fresh ? rates : undefined, down);
      const status = stabilizeModemStatus(modemStatuses.get(key), candidate, down ? now : (sampleAt ?? now));
      modemStatuses.set(key, status);
      return { port, rates: fresh ? rates : undefined, down, shared, trafficStatus: status.status };
  }

  function getNetworkSnapshot(state = store.chrDhcpState) {
      if (!ctx.live.monitoring || store.networkGeneration !== ctx.live.clientConnectionGeneration) state = null;
      const modems = state ? discoverModems(state) : [];
      const cidr = lanCidrOf(state);
      const server = lanServer(state);
      const pool = server ? serverPool(state, server) : null;
      const network = cidr && state ? state.networks.find(row => row.address === cidr.subnet) : null;
      const dns = String(network?.['dns-server'] || '').split(',').map(item => item.trim()).filter(isIpv4)
          .map(ip => ip.split('.').map(Number).join('.'));
      const egress = cidr ? egressModemFor(state, modems, cidr.subnet) : null;
      const preferred = ctx.live.ifaceModemPolicy.fallback;
      const defaultModem = defaultIfaceModem(modems, modemByKey(modems, preferred));
      const attachments = modems.length ? ctx.modemAttachments(modems, defaultModem, egress, cidr) : new Map();
      const lan = {
          iface: visibleClientPort(state, modems),
          address: lanAddressRow(state)?.address || '10.48.0.1/16',
          count: pool && cidr && poolInsideCidr(pool, cidr) ? chrPoolSize(pool) : 200,
          egress: egress ? modemKey(egress) : modems[0] ? modemKey(modems[0]) : '',
          dns: dns.length ? dns : CHR_DNS_PRESETS[0][1].split(','),
          exists: Boolean(server)
      };
      if (JSON.stringify(lan) !== JSON.stringify(store.networkLanSnapshot)) store.networkLanSnapshot = lan;
      return {
          session: ctx.live.clientConnectionGeneration,
          connected: ctx.live.monitoring,
          busy: store.chrDhcpBusy || Boolean(store.networkOperation),
          status: store.networkStatus,
          modemStatus: store.networkModemStatus,
          addStatus: store.networkAddStatus,
          empty: state ? modemMissNote(state) : 'بعد از اتصال به CHR، مودم‌ها اینجا دیده می‌شوند.',
          lan: store.networkLanSnapshot,
          modems: modems.map(modem => {
              const { port, rates, down, shared, trafficStatus } = modemTraffic(modem, modems, state);
              return {
                  ...attachments.get(modemKey(modem)),
                  trafficStatus,
                  key: modemKey(modem), name: modemDisplayName(modem), port: port || modem.iface,
                  gateway: modem.gateway, address: modem.chrAddress, subnet: modem.subnet,
                  seen: Boolean(modem.seen), down, enabled: !modem.disabled,
                  selected: ctx.live.ifaceModemPolicy.fallback === modemKey(modem),
                  dhcpEgress: Boolean(egress && modemKey(egress) === modemKey(modem)),
                  download: Number.isFinite(rates?.rxSpeed) ? formatSpeed(rates.rxSpeed) : '—',
                  upload: Number.isFinite(rates?.txSpeed) ? formatSpeed(rates.txSpeed) : '—',
                  rateNote: rates ? (shared ? 'ترافیک ثبت‌شده برای آدرس CHR روی پورت مشترک' : '') : 'نمونهٔ جداگانهٔ ترافیک در دسترس نیست'
              };
          })
      };
  }

  function publishNetwork(state = store.chrDhcpState) {
      window.dispatchEvent(new CustomEvent('exitflow:network', { detail: getNetworkSnapshot(state) }));
  }

  async function loadModemPanel(action, gatewayAdded = null) {
      const session = captureNetworkSession();
      if (!ctx.live.monitoring) return false;
      const policyRead = action ? null : readIfaceModemPolicy().catch(() => null);
      if (!await runChrDhcpAction(action, true, false, gatewayAdded) || !session.isCurrent()) return false;
      const modems = discoverModems(store.chrDhcpState);
      if (!action) {
          const policy = await policyRead;
          if (!session.isCurrent()) return false;
          ctx.updateModemInventory(modems, policy);
          renderChrDhcp(store.chrDhcpState);
          return true;
      }
      const loaded = await loadInterfacePanel({ modems });
      if (loaded && session.isCurrent()) renderChrDhcp(store.chrDhcpState);
      return loaded && session.isCurrent();
  }

  async function networkAction(action, generation, input) {
      if (store.networkOperation || store.chrDhcpBusy || generation !== ctx.live.clientConnectionGeneration) return false;
      if (!ctx.live.monitoring) { setNetworkStatus('ابتدا به CHR متصل شوید.', action !== 'save' && action !== 'reset' && action !== 'refresh'); return false; }
      const session = captureNetworkSession();
      store.networkOperation = session;
      store.networkAddStatus = '';
      publishNetwork();
      try {
          session.assertCurrent();
          if (action === 'refresh') return Boolean(await runChrDhcpAction());
          if (action === 'modem-refresh') return Boolean(await loadModemPanel());
          if (action === 'reset') return Boolean(await runChrDhcpAction(resetChrDhcpAccess));
          if (action === 'rebuild-rules') {
              if (!await ctx.confirmPanel('قوانین مسیر مودم‌ها، WireGuard و کلاینت‌ها دوباره اعمال می‌شوند. اتصال‌های در حال استفاده ممکن است موقتاً قطع شوند.',
                  { title: 'بازنویسی قوانین همگانی', acceptLabel: 'بازنویسی قوانین' })) return false;
              let rebuilt = false;
              await runInterfaceAction(async () => {
                  rebuilt = Boolean(await loadModemPanel((state, tx) => tx.rebuildModemRules(state)));
                  return rebuilt;
              }, '', { set textContent(text) { if (session.isCurrent()) setNetworkStatus(text, true); } });
              return rebuilt;
          }
          if (action === 'gateway-access') return Boolean(await runChrDhcpAction(null, true, true));
          if (action === 'save') return Boolean(await runChrDhcpAction((state, tx) => { session.assertCurrent(); return tx.saveLanDhcp(state, input); }));
          if (action === 'add') {
              const address = String(input || '').trim();
              const gateway = chrCidr(address.includes('/') ? address : address + '/24').host;
              const added = await loadModemPanel((state, tx) => tx.detectNewModem(state, address), gateway);
              return added && session.isCurrent();
          }
          const key = typeof input === 'string' ? input : input?.key;
          const modem = modemByKey(store.chrDhcpState ? discoverModems(store.chrDhcpState) : [], key);
          if (!modem) throw new Error('آدرس CHR یا اینترفیس این مودم دیگر در دسترس نیست.');
          if (action === 'rename') {
              const next = String(input.name || '').trim() || modemDefaultName(modem);
              if (next !== modemDisplayName(modem)) await writeModemName(modem, next);
              session.assertCurrent();
              renderChrDhcp(store.chrDhcpState);
              if (typeof publishInterfaces === 'function') publishInterfaces();
              showDhcpToast('نام «' + modemDisplayName(modem) + '» ذخیره شد.');
              return true;
          }
          if (action === 'ping') { await pingModemInternet(modem); session.assertCurrent(); return true; }
          if (action === 'toggle') return Boolean(await loadModemPanel((state, tx) => tx.toggleModem(state, modem), modem.gateway));
          if (action === 'remove') return Boolean(await loadModemPanel((state, tx) => { session.assertCurrent(); return tx.deleteModemSetup(state, modem); }));
          if (action === 'route' || action === 'repair') {
              if (modem.disabled) throw new Error('ابتدا مودم را فعال کنید.');
              let result = false;
              const status = { set textContent(text) { if (session.isCurrent()) setNetworkStatus(text, true); } };
              await runInterfaceAction(async () => {
                  session.assertCurrent();
                  result = Boolean(action === 'route'
                      ? await loadModemPanel((state, tx) => tx.useDefaultModem(state, modem))
                      : await runChrDhcpAction((state, tx) => tx.repairModemSetup(state, modem), true));
                  return result;
              }, '', status);
              session.assertCurrent();
              return result;
          }
          throw new Error('Unknown network action.');
      } catch (error) {
          if (session.isCurrent()) {
              store.networkAddStatus = error.message;
              setNetworkStatus(error.message, true);
              showDhcpToast(error.message, true);
          }
          return false;
      } finally {
          if (store.networkOperation === session) store.networkOperation = null;
          publishNetwork();
      }
  }

  return { runChrDhcpAction, renderChrDhcp, networkLanPreview, sampleModemConnections, paintModemSpeeds, showDhcpToast, setChrDhcpStatus, setNetworkStatus, getNetworkSnapshot, modemTraffic, publishNetwork, loadModemPanel, networkAction };
}
