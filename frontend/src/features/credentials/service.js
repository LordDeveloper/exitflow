import { ipOnly, ipv4, truth } from '../relays/state.js';

export const credentialComment = (id, name) => 'cred:' + id + (name ? ' ' + name : '');
export function parseCredentialComment(comment) {
  const match = /^cred:(\d+)\b/.exec(String(comment || ''));
  return match ? Number(match[1]) : null;
}
const publicCredential = ({ id, name, address, dns, ipv4: address4, network }) => ({ id, name, address, dns, ipv4: address4, network });
const redact = (error, secret) => secret ? String(error.message || error).split(secret).join('[redacted]') : String(error.message || error);

export function createCredentialService(hooks) {
  let cache = [];
  let peerLimit = 25;
  let revision = 0;
  let saving = false;
  async function loadUsage(session = hooks.startSession(), strict = false) {
    const version = ++revision;
    const payload = await hooks.dashboard('credentials');
    const credentials = (Array.isArray(payload?.credentials) ? payload.credentials : []).map(publicCredential);
    const limit = Number(payload?.peerLimit) || 25;
    const usage = Object.fromEntries(credentials.map(item => [String(item.id), 0]));
    if (session && credentials.length) {
      try {
        const [interfaces, addresses] = await Promise.all([
          session.read('/interface/wireguard?.proplist=.id,name,comment'),
          session.read('/ip/address?.proplist=interface,address,dynamic'),
        ]);
        const byIp = new Map(credentials.map(item => [item.ipv4, String(item.id)]));
        for (const iface of interfaces) {
          if (!String(iface.name || '').startsWith('mv-wg-')) continue;
          const comment = parseCredentialComment(iface.comment);
          const row = addresses.find(item => item.interface === iface.name && !truth(item.dynamic) && ipv4(ipOnly(item.address)));
          const id = comment != null && usage[String(comment)] != null ? String(comment) : row && byIp.get(ipOnly(row.address));
          if (id != null) usage[id]++;
        }
      } catch (error) {
        // Local credentials remain visible when optional router usage lookup fails.
        if (strict || !session.isCurrent()) throw error;
      }
    }
    session?.check();
    if (version === revision) { cache = credentials; peerLimit = limit; }
    return { credentials, usage, peerLimit: limit };
  }
  async function applyToPeers(previous, saved, session = hooks.startSession()) {
    if (!session || !saved.key) return { updated: 0, failures: [] };
    const path = '/ip/address';
    const [wireguard, addresses] = await Promise.all([
      session.read('/interface/wireguard?.proplist=.id,name,comment'),
      session.read(path + '?.proplist=.id,interface,address,network,dynamic,disabled'),
    ]);
    const targets = wireguard.filter(iface => {
      if (!String(iface.name || '').startsWith('mv-wg-')) return false;
      const comment = parseCredentialComment(iface.comment);
      if (comment != null) return comment === Number(saved.id);
      const row = addresses.find(item => item.interface === iface.name && !truth(item.dynamic));
      return row && ipOnly(row.address) === (previous?.ipv4 || saved.ipv4);
    });
    const failures = [];
    let updated = 0;
    for (const iface of targets) {
      session.check();
      try {
        await session.request('/interface/wireguard/' + hooks.id(iface['.id']), 'PATCH', { 'private-key': saved.key, comment: credentialComment(saved.id, saved.name) });
        const rows = addresses.filter(row => row.interface === iface.name && !truth(row.dynamic) && ipv4(ipOnly(row.address)));
        const existing = rows.find(row => row.address === saved.address);
        const old = rows.find(row => previous?.address && row.address === previous.address) || rows[0];
        const fields = { address: saved.address, network: saved.network, disabled: 'no' };
        if (!existing && !old) await session.request(path, 'PUT', { ...fields, interface: iface.name });
        else if (existing) {
          if (existing.address !== saved.address || existing.network !== saved.network || truth(existing.disabled)) await session.request(path + '/' + hooks.id(existing['.id']), 'PATCH', fields);
        } else await session.request(path + '/' + hooks.id(old['.id']), 'PATCH', fields);
        updated++;
      } catch (error) { session.check(); failures.push(iface.name + ': ' + redact(error, saved.key)); }
    }
    return { updated, failures };
  }
  async function save(payload) {
    if (saving) throw new Error('عملیات کلید دیگری در حال اجراست.');
    saving = true;
    const session = hooks.startSession();
    let secret = /^[ \t]*PrivateKey[ \t]*=[ \t]*(\S+)/im.exec(payload.raw || '')?.[1];
    try {
      session?.check();
      if (payload.action === 'update') {
        const previous = cache.find(item => item.id === Number(payload.id));
        const saved = await hooks.dashboard('credentials', { ...payload, includeKey: Boolean(session) });
        secret = saved.key || secret;
        try { session?.check(); return await applyToPeers(previous, saved, session); }
        finally { delete saved.key; }
      }
      if (!['create', 'delete'].includes(payload.action)) throw new Error('Invalid credential action');
      await hooks.dashboard('credentials', payload);
      session?.check();
      return { updated: 0, failures: [] };
    } catch (error) { throw new Error(redact(error, secret)); }
    finally {
      saving = false;
      if (session?.isCurrent()) void hooks.refresh().catch(() => undefined);
    }
  }
  const bridge = {
    getCount: () => cache.length,
    load: async () => {
      const snapshot = await loadUsage();
      return { ...snapshot, credentials: snapshot.credentials.map(({ id, name, address, dns }) => ({ id, name, address, dns })) };
    },
    confirm: hooks.confirm, save,
  };
  return { bridge, loadUsage, applyToPeers, getPeerLimit: () => peerLimit };
}
