const STABILITY_MS = 5000;

// Confirm transitions against a later complete snapshot from the same router.
export function createClientNotifications(notify) {
  let generation;
  let connected = new Map();
  const candidates = new Map();
  const keyOf = row => row.mac
    ? 'mac:' + row.mac.toLowerCase().replace(/[:-]/g, '') : 'ip:' + row.ip;
  return (rows, sessionGeneration, now = Date.now()) => {
    const current = new Map();
    for (const row of rows) {
      const key = keyOf(row);
      if (!current.has(key) || row.connected) current.set(key, row);
    }
    if (generation !== sessionGeneration) {
      generation = sessionGeneration;
      connected = new Map([...current].filter(([, row]) => row.connected));
      candidates.clear();
      return;
    }
    for (const key of new Set([...connected.keys(), ...current.keys(), ...candidates.keys()])) {
      const row = current.get(key);
      const online = Boolean(row?.connected);
      if (online === connected.has(key)) {
        candidates.delete(key);
        if (online) connected.set(key, row);
        continue;
      }
      if (!candidates.has(key)) candidates.set(key, now);
      if (now - candidates.get(key) < STABILITY_MS) continue;
      const changed = row || connected.get(key);
      if (online) connected.set(key, row);
      else connected.delete(key);
      candidates.delete(key);
      notify(changed, online);
    }
  };
}
