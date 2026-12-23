import { SSTP_ID } from '../sstp/constants.js';

export function register(runtime) {
runtime.clientModemKey = function clientModemKey(target) {
    const name = String(target || '');
    const key = name.startsWith(runtime.CLIENT_MODEM_PREFIX) ? name.slice(runtime.CLIENT_MODEM_PREFIX.length) : '';
    return runtime.parseModemKey(key) ? key : '';
};

runtime.isClientAddressList = function isClientAddressList(list) {
    return runtime.isClientRouteTarget(list) || SSTP_ID.test(list) || Boolean(runtime.clientModemKey(list));
};

runtime.isGameLabeled = function isGameLabeled(row) {
    const named = runtime.clientDisplayName(row);
    return runtime.GAME_LABEL.test([row?.host, row?.leaseComment, row?.arpComment, named].filter(Boolean).join(' '));
};

runtime.isMainTable = function isMainTable(rule) {
    return (rule.table || rule['routing-table'] || '') === 'main';
};

runtime.endpointOf = function endpointOf(peer, configured = false) {
    if (!peer) return '';
    const current = peer['current-endpoint-address'];
    const active = !configured && current && current !== '0.0.0.0' && current !== '::';
    const addr = String(active ? current : peer['endpoint-address'] || '');
    const port = Number((active && peer['current-endpoint-port']) || 0) || Number(peer['endpoint-port']) || 0;
    if (!addr || addr === '0.0.0.0' || addr === '::') return '';
    if (!port) return addr;
    return addr.includes(':') && !addr.startsWith('[') ? `[${addr}]:${port}` : `${addr}:${port}`;
};

runtime.describePeer = function describePeer(name, comment) {
    const text = String(comment || '').trim();
    if (text) return text;
    const match = String(name || '').match(/^mv-wg-([a-z]{2})-([a-z0-9]+)-(.+)$/i);
    if (!match) return name || '';
    return `${match[1].toUpperCase()} · ${match[2].toUpperCase()} · ${match[3]}`;
};

runtime.peerLabel = function peerLabel(wg) {
    if (wg.sstp) return 'SSTP · ' + (wg.comment || wg.iface);
    if (wg.modem) return wg.comment;
    if (runtime.isExitIfaceName(wg?.name)) return runtime.uplinkDisplayName?.(wg.name) || wg.name;
    const comment = String(wg.comment || '').trim();
    if (!comment) return wg.name;
    return comment;
};
}
