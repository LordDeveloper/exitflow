import { iranIpv4Prefixes } from './iran-prefixes.js';
import { isTrue, isIpv4, normPrefix, asId, asList, assertId } from '../../shared/router/utilities.js';

export const IRAN_DESTINATIONS = 'ef-ir-dest';
const RULE_PREFIX = 'Exitflow client Iran: ';
const MANGLE = '/ip/firewall/mangle';
const FILTER = '/ip/firewall/filter';
const ADDRESS_LIST = '/ip/firewall/address-list';
const SCRIPT = '/system/script';

export function readIranBypassRules(rows) {
  const rules = new Map();
  for (const row of rows) {
    if (row.chain !== 'prerouting' || !row['.id'] || !row.comment?.startsWith(RULE_PREFIX)) continue;
    const ip = row.comment.slice(RULE_PREFIX.length);
    if (isIpv4(ip)) rules.set(ip, row);
  }
  return rules;
}

export function createIranPath(hooks, requests) {
  let repair = null;
  let editing = null;
  const prefixKey = value => normPrefix(value).replace(/\/32$/, '');

  async function prepareDestinations(router) {
    const read = async () => {
      const rows = await router.apiList(ADDRESS_LIST + '?list=' + IRAN_DESTINATIONS + '&.proplist=list,address,disabled');
      return new Set(rows.filter(row => row.list === IRAN_DESTINATIONS && !isTrue(row.disabled)).map(row => prefixKey(row.address)));
    };
    const installed = await read();
    const missing = iranIpv4Prefixes.filter(prefix => !installed.has(prefixKey(prefix)));
    for (let offset = 0; offset < missing.length; offset += 250) {
      // Only bundled, validated IPv4 prefixes are interpolated into RouterOS source.
      const addresses = missing.slice(offset, offset + 250).map(prefix => {
        const [ip, length] = prefix.split('/');
        if (!isIpv4(ip) || !/^([1-9]|[12]\d|3[0-2])$/.test(length)) throw new Error('فهرست شبکه‌های ایران نامعتبر است.');
        return '"' + prefix + '"';
      }).join(';');
      const source = `:foreach prefix in={${addresses}} do={ :if ([:len [/ip firewall address-list find where list="${IRAN_DESTINATIONS}" and address=$prefix and disabled=no]] = 0) do={ /ip firewall address-list add list="${IRAN_DESTINATIONS}" address=$prefix comment="Exitflow Iran IPv4" } }`;
      const name = 'ef-iran-' + Array.from(globalThis.crypto.getRandomValues(new Uint8Array(8)), byte => byte.toString(16).padStart(2, '0')).join('');
      const created = await router.apiFetch(SCRIPT, 'PUT', { name, source, policy: 'read,write' });
      const id = asId(created) || (await router.apiList(SCRIPT + '?name=' + name)).find(row => row.name === name)?.['.id'];
      if (!id) throw new Error('اسکریپت ثبت شبکه‌های ایران روی روتر پیدا نشد.');
      try {
        await router.apiFetch(SCRIPT + '/run', 'POST', { number: assertId(id) }, 30000);
      } finally {
        await router.deleteById(SCRIPT, id);
      }
    }
    if (missing.length) {
      const verified = await read();
      if (missing.some(prefix => !verified.has(prefixKey(prefix)))) throw new Error('ثبت شبکه‌های ایران روی روتر کامل نشد.');
    }

    // RouterOS can also learn .ir IPv4 addresses for clients already using its resolver.
    const statics = await router.apiList('/ip/dns/static?.proplist=name,type,match-subdomain,address-list,disabled');
    if (!statics.some(row => row.name === 'ir' && row.type === 'FWD'
      && row['address-list'] === IRAN_DESTINATIONS && isTrue(row['match-subdomain']) && !isTrue(row.disabled))) {
      try {
        await router.apiFetch('/ip/dns/static', 'PUT', {
          name: 'ir', type: 'FWD', 'match-subdomain': 'yes', 'address-list': IRAN_DESTINATIONS, comment: 'Exitflow Iran DNS'
        });
      } catch {
        router.assertCurrent(); // The allocated IPv4 networks work on older RouterOS versions as well.
      }
    }
  }

  async function applyRule(ip, modem, session) {
    const table = await hooks.ensureModemEgress(modem, {}, session);
    const router = requests.bind(session);
    const fastTrack = row => row.chain === 'forward' && row.action === 'fasttrack-connection';
    const filters = await router.apiList(FILTER + '?.proplist=.id,chain,action,disabled');
    if (filters.some(row => fastTrack(row) && !isTrue(row.disabled))) {
      for (const [source, destination] of [['src', 'dst'], ['dst', 'src']]) {
        await hooks.ensureOwnedRouterRow(FILTER, RULE_PREFIX + ip + ' ' + source, {
          chain: 'forward', action: 'accept', 'connection-state': 'established,related',
          [source + '-address']: ip, [destination + '-address-list']: IRAN_DESTINATIONS
        }, fastTrack, session);
      }
    }
    await hooks.ensureOwnedRouterRow(MANGLE, RULE_PREFIX + ip, {
      chain: 'prerouting', action: 'mark-routing', 'src-address': ip, 'dst-address-list': IRAN_DESTINATIONS,
      'dst-address-type': '!local', 'new-routing-mark': table, passthrough: 'no'
    }, row => row.chain === 'prerouting' && !row.comment?.startsWith(RULE_PREFIX)
      && !row.comment?.startsWith(hooks.gatewayTag), session);
  }

  async function updateRules(ip, enabled, target, session) {
    if (!isIpv4(ip)) throw new Error('آدرس کلاینت نامعتبر است.');
    const router = requests.bind(session);
    if (enabled) {
      const modem = hooks.resolveModem(target);
      if (!modem) throw new Error('مودم خروجی WireGuard این کلاینت در دسترس نیست.');
      await prepareDestinations(router);
      await applyRule(ip, modem, session);
      await hooks.flush(ip, session);
      return hooks.modemName(modem);
    }
    for (const [path, comments] of [[MANGLE, [RULE_PREFIX + ip]],
      [FILTER, [RULE_PREFIX + ip + ' src', RULE_PREFIX + ip + ' dst']]]) {
      const owned = (await router.apiList(path + '?.proplist=.id,comment'))
        .filter(row => row['.id'] && comments.includes(row.comment));
      for (const row of owned) await router.deleteById(path, row['.id']);
    }
    await hooks.flush(ip, session);
    return '';
  }

  async function set(ip, enabled, target, session) {
    const operation = { generation: session.generation };
    editing = operation;
    try {
      if (repair?.generation === session.generation) await repair.promise;
      return await updateRules(ip, enabled, target, session);
    } finally {
      if (editing === operation) editing = null;
    }
  }

  async function reconcile(rules, session) {
    if (!rules.size || editing?.generation === session.generation || repair?.generation === session.generation) return;
    const router = requests.bind(session);
    const task = { generation: session.generation, promise: null };
    repair = task;
    task.promise = (async () => {
      const changed = new Set();
      for (const [ip, rule] of rules) {
        const modem = hooks.resolveModem(hooks.assignedTarget(ip));
        if (!modem) {
          if (!isTrue(rule.disabled)) {
            await router.apiFetch(MANGLE + '/' + assertId(rule['.id']), 'PATCH', { disabled: 'yes' });
            rule.disabled = 'yes';
            changed.add(ip);
          }
          continue;
        }
        const table = hooks.modemTableName(modem.gateway);
        if (!isTrue(rule.disabled) && rule['new-routing-mark'] === table) continue;
        await applyRule(ip, modem, session);
        rule.disabled = 'no';
        rule['new-routing-mark'] = table;
        changed.add(ip);
      }
      if (changed.size) await hooks.flush(changed, session);
    })().catch(error => {
      if (requests.current(session)) hooks.report(error.message);
    });
    try { await task.promise; }
    finally { if (repair === task) repair = null; }
  }

  async function readOtherAddressLists(router) {
    return asList(await router.apiFetch(ADDRESS_LIST + '/print', 'POST', {
      '.proplist': ['.id', 'list', 'address', 'comment', 'disabled'], '.query': ['list=' + IRAN_DESTINATIONS, '#!']
    }));
  }
  return { set, reconcile, readOtherAddressLists };
}
