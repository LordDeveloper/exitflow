export function formatBytes(bytes) {
  const size = Number(bytes) || 0;
  if (size <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const index = Math.min(units.length - 1, Math.floor(Math.log(size) / Math.log(1024)));
  return (size / Math.pow(1024, index)).toFixed(index === 0 ? 0 : 2) + ' ' + units[index];
}

export function formatSpeed(bytesPerSec) {
  const bits = Math.max(0, Number(bytesPerSec) || 0) * 8;
  if (bits <= 0) return '0 Kbps';
  if (bits < 1000000) {
    const kbps = bits / 1000;
    return (kbps < 10 ? kbps.toFixed(1) : kbps.toFixed(0)) + ' Kbps';
  }
  return (bits / 1000000).toFixed(2) + ' Mbps';
}

export function createTrafficSamples({ ipOnly, isIpv4, isPrivateLan, isTrue, gapMax = 15 }) {
  let previousClients = new Map();
  let connectionSample = null;
  const lastUpload = new Map();
  let previousInterfaces = new Map();
  let previousTimestamp = 0;

  function accumulateClients(connections) {
    const map = new Map();
    for (const row of connections) {
      const ip = ipOnly(row['src-address']);
      if (!ip || !isIpv4(ip) || !isPrivateLan(ip)) continue;
      const item = map.get(ip) || { dl: 0, ul: 0, count: 0 };
      item.ul += Number(row['orig-bytes']) || 0;
      item.dl += Number(row['repl-bytes']) || 0;
      item.count += 1;
      map.set(ip, item);
    }
    return map;
  }

  function recentClientUploads(connections, now) {
    const previous = connectionSample;
    if (!previous || now > previous.at) {
      const counters = new Map();
      const comparable = previous && now - previous.at <= gapMax * 1000;
      for (const row of connections) {
        const ip = ipOnly(row['src-address']);
        const bytes = Number(row['orig-bytes']);
        if (!row['.id'] || !isPrivateLan(ip) || !Number.isFinite(bytes) || bytes < 0) continue;
        const id = JSON.stringify([row['.id'], row['src-address'], row['dst-address']]);
        const older = previous?.counters.get(id);
        if (comparable && older !== undefined && bytes > older) lastUpload.set(ip, now);
        counters.set(id, bytes);
      }
      connectionSample = { at: now, counters };
    }
    for (const [ip, at] of lastUpload) if (now - at > 12000) lastUpload.delete(ip);
    return lastUpload;
  }

  function speedsFromDelta(currentMap, now) {
    const speeds = new Map();
    currentMap.forEach((total, ip) => {
      const previous = previousClients.get(ip);
      const dt = previous ? (now - previous.t) / 1000 : 0;
      const usable = dt > 0 && dt <= gapMax;
      speeds.set(ip, { ...total,
        dlSpeed: usable ? Math.max(0, (total.dl - previous.dl) / dt) : 0,
        ulSpeed: usable ? Math.max(0, (total.ul - previous.ul) / dt) : 0 });
    });
    previousClients = new Map([...currentMap].map(([ip, total]) => [ip, { dl: total.dl, ul: total.ul, t: now }]));
    return speeds;
  }

  function interfaces(rows, now) {
    const dt = previousTimestamp ? (now - previousTimestamp) / 1000 : 0;
    const usable = dt > 0 && dt <= gapMax;
    const stats = new Map();
    const next = new Map();
    const portRates = new Map();
    for (const row of rows) {
      if (!row.name || row['rx-byte'] == null || row['tx-byte'] == null) continue;
      const rx = Number(row['rx-byte']);
      const tx = Number(row['tx-byte']);
      if (!Number.isFinite(rx) || !Number.isFinite(tx)) continue;
      const previous = previousInterfaces.get(row.name);
      const rxSpeed = usable && previous ? Math.max(0, (rx - previous.rx) / dt) : 0;
      const txSpeed = usable && previous ? Math.max(0, (tx - previous.tx) / dt) : 0;
      if (usable && previous && rx >= previous.rx && tx >= previous.tx) portRates.set(row.name, { rxSpeed, txSpeed, at: now });
      next.set(row.name, { rx, tx });
      stats.set(row.name, { rx, tx, rxSpeed, txSpeed, running: isTrue(row.running) });
    }
    const advanced = now > previousTimestamp;
    if (advanced) { previousInterfaces = next; previousTimestamp = now; }
    return { stats, portRates, advanced };
  }

  function reset() {
    previousClients = new Map();
    connectionSample = null;
    lastUpload.clear();
    previousInterfaces = new Map();
    previousTimestamp = 0;
  }
  return { accumulateClients, recentClientUploads, speedsFromDelta, interfaces, reset };
}
