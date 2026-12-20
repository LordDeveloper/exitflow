// Compare only complete, current snapshots. A new router session starts silently.
export function createClientNotifications(notify) {
  let generation;
  let previous = null;
  const keyOf = row => row.mac
    ? 'mac:' + row.mac.toLowerCase().replace(/[:-]/g, '') : 'ip:' + row.ip;
  return (rows, sessionGeneration) => {
    const current = new Map();
    for (const row of rows) {
      const key = keyOf(row);
      if (!current.has(key) || row.connected) current.set(key, row);
    }
    if (previous && generation === sessionGeneration) {
      for (const [key, row] of current) {
        if (Boolean(previous.get(key)?.connected) !== Boolean(row.connected)) notify(row, Boolean(row.connected));
      }
      for (const [key, row] of previous) {
        if (row.connected && !current.has(key)) notify(row, false);
      }
    }
    previous = current;
    generation = sessionGeneration;
  };
}
