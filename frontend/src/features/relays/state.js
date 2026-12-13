export const truth = value => value === true || value === 'true' || value === 'yes';
export const ipOnly = value => String(value || '').split(/[/:]/)[0];
export const ipv4 = value => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) && value.split('.').every(part => Number(part) <= 255);
export const exitTable = uplink => 'mvx-' + (String(uplink || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 16) || 'up');
export const endpointTag = 'Exitflow Mullvad endpoint: ';
export const policyList = 'ef-mv-exits';
export const policyTag = 'Exitflow mullvad exit ';

export const smartExit = 'smart:';
export const exitChoice = value => String(value || '').startsWith(smartExit) ? value.slice(smartExit.length) : value || '';
export function resolveExit(value, upstream, uplinks) {
  const chosen = exitChoice(value);
  return value?.startsWith(smartExit) && !uplinks.includes(chosen) ? upstream : chosen || upstream;
}

export function parseExitComment(comment) {
  const text = String(comment || '');
  if (!text.startsWith(policyTag)) return null;
  const rest = text.slice(policyTag.length).trim();
  const split = rest.lastIndexOf(' ');
  return split > 0 ? { name: rest.slice(0, split), uplink: rest.slice(split + 1) } : null;
}

export function readExitPolicy(rows) {
  const mine = rows.filter(row => row.list === policyList);
  const byIface = new Map();
  for (const row of mine) {
    const item = parseExitComment(row.comment);
    if (item) byIface.set(item.name, item.uplink);
  }
  return { mine, byIface };
}

export function createRelayState(hooks) {
  const state = {
    catalog: [], installed: null, uplinks: [], policy: { mine: [], byIface: new Map() },
    signature: '', failedAt: 0, pendingReconcile: null,
  };
  function reset() {
    state.installed = null;
    state.uplinks = [];
    state.policy = { mine: [], byIface: new Map() };
    state.signature = '';
    state.failedAt = 0;
  }
  function sync(rows, peers) {
    const byInterface = new Map();
    for (const peer of peers) byInterface.set(peer.interface, byInterface.has(peer.interface) ? null : peer);
    const next = new Map(rows.filter(hooks.isListed).map(row => [
      row.name.startsWith('mv-wg-') ? row.name.slice(6) : row.name,
      { '.id': row['.id'], name: row.name, disabled: row.disabled, peer: byInterface.get(row.name) },
    ]));
    const changed = !state.installed || next.size !== state.installed.size || [...next].some(([name, item]) => {
      const old = state.installed.get(name);
      return !old || old['.id'] !== item['.id'] || truth(old.disabled) !== truth(item.disabled)
        || old.peer?.['.id'] !== item.peer?.['.id'] || old.peer?.['endpoint-address'] !== item.peer?.['endpoint-address']
        || old.peer?.['public-key'] !== item.peer?.['public-key'];
    });
    if (changed && state.installed) for (const [key, old] of state.installed) {
      const item = next.get(key);
      const same = item && old['.id'] === item['.id'];
      const moved = same && old.peer?.['endpoint-address'] && item.peer?.['endpoint-address']
        && (old.peer['endpoint-address'] !== item.peer['endpoint-address'] || old.peer['public-key'] !== item.peer['public-key']);
      if (moved && item.name.startsWith('mv-wg-')) {
        const end = item.peer['endpoint-address'];
        const relay = state.catalog.find(row => row.ip === end && row.publicKey === item.peer['public-key']);
        hooks.toast(`رلهٔ نود ${item.name} تغییر کرد`, relay ? `${relay.name} · ${end}` : end);
      }
      if (!same || moved) hooks.forget(old.name);
    }
    state.installed = next;
    return changed;
  }
  function resolved(name, upstream) { return resolveExit(state.policy.byIface.get(name), upstream, state.uplinks); }
  function note(name, upstream, label = value => value) {
    const chosen = state.policy.byIface.get(name) || '';
    if (chosen.startsWith(smartExit)) {
      const active = resolved(name, upstream);
      return 'انتخاب هوشمند · ' + (active ? label(active) : 'جدول main');
    }
    if (chosen && !state.uplinks.includes(chosen)) return 'خروجی ذخیره‌شده (' + label(chosen) + ') در دسترس نیست.';
    return chosen ? 'هندشیک این نود از ' + label(resolved(name, upstream)) + ' خارج می‌شود' : 'مسیر پیش‌فرض: ' + (upstream ? label(upstream) : 'جدول main');
  }
  function plan(rows, upstream = '') {
    const names = new Set(rows.filter(row => String(row.name || '').startsWith('mv-wg-')).map(row => row.name));
    const stale = [...state.policy.byIface.keys()].filter(name => !names.has(name));
    const wanted = new Map();
    const used = new Map();
    for (const row of rows) {
      const port = Number(row['listen-port']);
      if (port) used.set(port, (used.get(port) || 0) + 1);
    }
    let portFix = false;
    for (const row of rows) {
      const chosen = resolved(row.name, upstream);
      if (!names.has(row.name) || !chosen || !state.uplinks.includes(chosen)) continue;
      const port = Number(row['listen-port']);
      if (!port || used.get(port) > 1) portFix = true;
      wanted.set(row.name, { id: row['.id'], port, uplink: chosen });
    }
    const signature = [...wanted].map(([name, item]) => name + '=' + item.port + '>' + item.uplink).sort().join('|') + '!' + stale.sort().join(',');
    return { wanted, stale, signature, portFix };
  }
  return { state, reset, sync, resolved, note, plan };
}
