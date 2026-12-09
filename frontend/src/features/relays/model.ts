import type { Relay, RelayNode, RelaySnapshot } from './types';

export const cityKey = (relay: Relay) => relay.city ? JSON.stringify([relay.country, relay.city]) : relay.name;
export function taken(relay: Relay, nodes: RelayNode[], except?: string) {
  return nodes.some((node) => node.name !== except && ((node.peer && relay.ip && node.peer.endpoint === relay.ip && node.peer.publicKey === relay.publicKey)
    || ([relay.name, 'mv-wg-' + relay.name].includes(node.name) && !node.peer?.endpoint)));
}
export const free = (relay: Relay, nodes: RelayNode[], except?: string) => Boolean(relay.ip && relay.active !== false && !taken(relay, nodes, except));
export interface RelayCity { key: string; city: string; country: string; relays: Relay[]; installed: RelayNode[] }
export interface RelayCard { city: RelayCity; node: RelayNode | null; free: Relay[]; installMore: boolean; extract: boolean }

export function cards(catalog: Relay[], snapshot: RelaySnapshot, country: string, cityFilter: string, query: string, installFilter: string, hide: boolean) {
  const byName = new Map(catalog.map((relay) => [relay.name, relay]));
  const installed = new Map(snapshot.nodes.map((node) => [node.name.startsWith('mv-wg-') ? node.name.slice(6) : node.name, node]));
  for (const key of installed.keys()) if (!byName.has(key)) byName.set(key, { name: key });
  const cities = new Map<string, RelayCity>();
  for (const relay of byName.values()) {
    const key = cityKey(relay);
    if (!cities.has(key)) cities.set(key, { key, city: relay.city || relay.name, country: relay.country || '', relays: [], installed: [] });
    const city = cities.get(key)!;
    city.relays.push(relay);
    const node = installed.get(relay.name);
    if (node) city.installed.push(node);
  }
  const result: RelayCard[] = [];
  for (const city of cities.values()) {
    if (country && city.country !== country || cityFilter && city.key !== cityFilter) continue;
    const available = city.relays.filter((relay) => free(relay, snapshot.nodes));
    if (hide && city.installed.length && city.installed.every((node) => node.disabled) && !available.length) continue;
    if (installFilter === 'installed' && !city.installed.length || installFilter === 'available' && !available.length) continue;
    if (![city.city, city.country, ...city.relays.flatMap((relay) => [relay.name, relay.ip])].join(' ').toLowerCase().includes(query.trim().toLowerCase())) continue;
    const visible = city.installed.filter((node) => !hide || !node.disabled);
    const host = visible.find((node) => city.relays.some((relay) => node.name === 'mv-wg-' + relay.name || node.name === relay.name)) || visible[0] || null;
    const group = installFilter === 'available' ? [host] : visible.length ? visible : installFilter !== 'installed' && available.length ? [null] : [];
    const hostNode = city.installed.find((node) => city.relays.some((relay) => node.name === 'mv-wg-' + relay.name || node.name === relay.name)) || city.installed[0];
    const actionHost = group.find((node) => node?.name === hostNode?.name) || group.find((node) => !node) || group[0];
    for (const node of group) result.push({ city, node, free: available, installMore: snapshot.ready && Boolean(node) && node === actionHost && available.length > 0, extract: snapshot.ready && node === actionHost && available.length > 1 });
  }
  return result.sort((a, b) => {
    if (Boolean(a.node) !== Boolean(b.node)) return a.node ? -1 : 1;
    if (a.node && b.node) {
      const availability = a.node.availability - b.node.availability;
      if (availability) return availability;
      if ((a.node.ping === null) !== (b.node.ping === null)) return a.node.ping === null ? 1 : -1;
      if (a.node.ping !== null && b.node.ping !== null && a.node.ping !== b.node.ping) return a.node.ping - b.node.ping;
    }
    return a.city.city.localeCompare(b.city.city, 'en') || (a.node?.name || a.city.country).localeCompare(b.node?.name || b.city.country, 'en');
  });
}
