export function createDeviceDnsMembership(hooks, requests) {
  async function syncConsoleDnsClients(existing, session = null) {
    const router = requests.bind(session);
    const { apiFetch, apiList, deleteById } = router;
    const { list, anchor } = hooks.config();
    async function add(body) {
      try { await apiFetch('/ip/firewall/address-list', 'PUT', body); }
      catch (error) { router.assertCurrent(); if (!/already/i.test(error.message)) throw error; }
    }
    const rows = existing || await apiList('/ip/firewall/address-list?.proplist=.id,list,address,comment,disabled');
    const wanted = new Set();
    for (const row of rows) {
      if (hooks.isTrue(row.disabled) || !hooks.isClientAddressList(row.list) || hooks.clientModemKey?.(row.list)) continue;
      const ip = hooks.ipOnly(row.address);
      if (hooks.isIpv4(ip)) wanted.add(ip);
    }
    const mine = rows.filter(row => row.list === list);
    const anchorRow = mine.find(row => row.comment === 'Exitflow console-dns anchor');
    if (!anchorRow) await add({ list, address: anchor, comment: 'Exitflow console-dns anchor', disabled: 'yes' });
    else if (!hooks.isTrue(anchorRow.disabled) && anchorRow['.id']) {
      await apiFetch('/ip/firewall/address-list/' + hooks.assertId(anchorRow['.id']), 'PATCH', { disabled: 'yes' });
    }
    const have = new Map();
    for (const row of mine) {
      if (row.comment === 'Exitflow console-dns anchor') continue;
      const ip = hooks.ipOnly(row.address);
      if (!wanted.has(ip)) {
        if (row['.id']) await deleteById('/ip/firewall/address-list', row['.id']);
      } else have.set(ip, row);
    }
    for (const ip of wanted) {
      const row = have.get(ip);
      if (!row) await add({ list, address: ip, comment: 'Exitflow console-dns client' });
      else if (hooks.isTrue(row.disabled) && row['.id']) {
        await apiFetch('/ip/firewall/address-list/' + hooks.assertId(row['.id']), 'PATCH', { disabled: 'no' });
      }
    }
    router.assertCurrent();
  }
  return { syncConsoleDnsClients };
}
