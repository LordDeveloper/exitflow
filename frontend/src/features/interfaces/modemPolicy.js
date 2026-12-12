const LIST = 'ef-iface-modems';
const IFACE_PREFIX = 'Exitflow iface modem ';
const DEFAULT_PREFIX = 'Exitflow default modem ';

export function createInterfaceModemPolicy({ requests, parseModemKey, selectedModemKey, ifacePolicyAddress, assertId }) {
  async function read(session) {
    const { apiList } = requests(session);
    const rows = await apiList('/ip/firewall/address-list?.proplist=.id,list,comment,disabled');
    const mine = rows.filter(row => row.list === LIST);
    let fallback = '';
    const byIface = new Map();
    for (const row of mine) {
      const comment = String(row.comment || '');
      if (comment.startsWith(DEFAULT_PREFIX)) fallback = comment.slice(DEFAULT_PREFIX.length).trim();
      else if (comment.startsWith(IFACE_PREFIX)) {
        const rest = comment.slice(IFACE_PREFIX.length).trim();
        const split = rest.lastIndexOf(' ');
        if (split > 0) byIface.set(rest.slice(0, split), rest.slice(split + 1));
      }
    }
    return { mine, fallback, byIface };
  }
  async function write(kind, name, key, session, policy = null) {
    const { apiFetch, deleteById } = requests(session);
    const comment = kind === 'default' ? DEFAULT_PREFIX + key : IFACE_PREFIX + name + ' ' + key;
    policy ??= await read(session);
    const rows = policy.mine.filter(item => {
      const text = String(item.comment || '');
      return kind === 'default' ? text.startsWith(DEFAULT_PREFIX)
        : text.startsWith(IFACE_PREFIX) && text.slice(IFACE_PREFIX.length, text.lastIndexOf(' ')) === name;
    });
    const row = rows.at(-1);
    if (!key) {
      await Promise.all(rows.map(item => deleteById('/ip/firewall/address-list', item['.id'])));
      return;
    }
    const parsed = parseModemKey(kind === 'iface' ? selectedModemKey(key) : key);
    if (!parsed && !(kind === 'iface' && key === 'smart:default')) throw new Error('مودم انتخاب‌شده معتبر نیست.');
    const body = { list: LIST, address: ifacePolicyAddress(kind === 'default' ? '' : name), comment, disabled: 'yes' };
    if (!row) await apiFetch('/ip/firewall/address-list', 'PUT', body);
    else {
      if (row.comment !== comment) await apiFetch('/ip/firewall/address-list/' + assertId(row['.id']), 'PATCH', body);
      await Promise.all(rows.slice(0, -1).map(item => deleteById('/ip/firewall/address-list', item['.id'])));
    }
  }
  return { read, write };
}
