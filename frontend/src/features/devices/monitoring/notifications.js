const CONNECT_MS = 5000;
const DISCONNECT_MS = 60000;

const macOf = row => String(row?.mac || '').toLowerCase().replace(/[:-]/g, '');

// A quiet client can miss multiple 20-second reachability checks without leaving.
export function createClientNotifications(notify) {
  let generation;
  let connected = new Map();
  const candidates = new Map();
  return (rows, sessionGeneration, now = Date.now(), { complete = true } = {}) => {
    if (!complete) {
      candidates.clear();
      return;
    }
    const current = new Map();
    const knownAtIp = new Map();
    if (generation === sessionGeneration) {
      for (const [key, row] of connected) knownAtIp.set(row.ip, key);
    }
    const macAtIp = new Map(rows.filter(macOf).map(row => [row.ip, macOf(row)]));
    for (const row of rows) {
      const mac = macOf(row) || macAtIp.get(row.ip);
      const ipKey = 'ip:' + row.ip;
      const key = mac ? 'mac:' + mac : knownAtIp.get(row.ip) || ipKey;
      if (mac && connected.has(ipKey) && generation === sessionGeneration) {
        const previous = connected.get(ipKey);
        connected.delete(ipKey);
        connected.set(key, previous);
        candidates.delete(ipKey);
      }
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
      if (row?.reachabilityUnknown) {
        candidates.delete(key);
        continue;
      }
      const online = Boolean(row?.connected);
      if (online === connected.has(key)) {
        candidates.delete(key);
        if (online) connected.set(key, row);
        continue;
      }
      if (!candidates.has(key)) candidates.set(key, now);
      if (now - candidates.get(key) < (online ? CONNECT_MS : DISCONNECT_MS)) continue;
      const changed = row || connected.get(key);
      if (online) connected.set(key, row);
      else connected.delete(key);
      candidates.delete(key);
      notify(changed, online);
    }
  };
}
