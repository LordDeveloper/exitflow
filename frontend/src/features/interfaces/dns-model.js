import { isTrue, isIpv4 } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.wireguardDnsSlots = function wireguardDnsSlots(iface) {
    try {
        const comment = String(iface.comment || '');
        const tag = runtime.isNewWireguardInterface(iface) ? runtime.newWireguardInterfaceTag : runtime.upstreamInterfaceTag;
        const dns = JSON.parse(comment.slice(tag.length + 1)).dns;
        if (comment.startsWith(tag + ' ') && Array.isArray(dns) && dns.length && dns.every(isIpv4)) {
            return runtime.CONSOLE_DNS_SLOTS.map((slot, index) => ({ ...slot, upstream: dns[index] || dns[0] }));
        }
    } catch { /* Existing interfaces use the default DNS pair. */ }
    return runtime.CONSOLE_DNS_SLOTS;
};

runtime.consoleDnsConfiguration = function consoleDnsConfiguration(iface) {
    const comment = String(iface.comment || '');
    const start = comment.indexOf(' {');
    try { return start < 0 ? null : JSON.parse(comment.slice(start + 1)).localDns || null; }
    catch { return null; }
};

runtime.consoleDnsSettingsComment = function consoleDnsSettingsComment(iface, settings) {
    const comment = String(iface.comment || '');
    const tag = [runtime.newWireguardInterfaceTag, runtime.upstreamInterfaceTag]
        .find(value => value && (comment === value || comment.startsWith(value + ' ')));
    if (!tag) throw new Error('اینترفیس برای تنظیم DNS باید تحت مدیریت ExitFlow باشد.');
    const metadata = comment === tag ? {} : JSON.parse(comment.slice(tag.length + 1));
    return tag + ' ' + JSON.stringify({ ...metadata, localDns: settings });
};

runtime.consoleDnsComment = function consoleDnsComment(name, secondary = false) {
    return 'Exitflow dns ' + name + (secondary ? ' secondary' : '');
};

runtime.consoleDnsComments = function consoleDnsComments(name) {
    return runtime.CONSOLE_DNS_SLOTS.map(slot => runtime.consoleDnsComment(name, slot.secondary));
};

runtime.consoleDnsRecentlyUsed = function consoleDnsRecentlyUsed(ip, now = Date.now()) {
    const seen = runtime.consoleDnsUse.get(ip)?.seenAt;
    return seen != null && now - seen < runtime.CONSOLE_DNS_USE_MS;
};

runtime.noteConsoleDnsUse = function noteConsoleDnsUse(totals, now) {
    for (const ip of runtime.consoleDnsUse.keys()) {
        if (!totals.has(ip)) runtime.consoleDnsUse.delete(ip);
    }
    totals.forEach((bytes, ip) => {
        const previous = runtime.consoleDnsUse.get(ip);
        const seenAt = previous && bytes > previous.bytes ? now
            : previous && bytes === previous.bytes ? previous.seenAt : undefined;
        runtime.consoleDnsUse.set(ip, { bytes, seenAt });
    });
    runtime.publishInterfaces();
};

runtime.consoleDnsMark = function consoleDnsMark(name) {
    const full = 'efd-' + name;
    if (full.length <= 32) return full;
    let hash = 0;
    for (const char of name) hash = (Math.imul(hash, 33) + char.charCodeAt(0)) >>> 0;
    return 'efd-' + hash.toString(16);
};

runtime.prefixContainsIp = function prefixContainsIp(prefix, ip) {
    const [base, bitsRaw] = String(prefix || '').trim().split('/');
    if (!isIpv4(base) || !isIpv4(ip)) return false;
    const bits = bitsRaw == null || bitsRaw === '' ? 32 : Number(bitsRaw);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    if (bits === 0) return true;
    const toInt = value => value.split('.').reduce((acc, part) => ((acc << 8) + Number(part)) >>> 0, 0);
    const mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0;
    return (toInt(base) & mask) === (toInt(ip) & mask);
};

runtime.tunnelAllowsUpstream = function tunnelAllowsUpstream(peers, name, upstream) {
    return peers.some(peer => peer.interface === name && !isTrue(peer.disabled)
        && String(peer['allowed-address'] || '').split(',')
            .some(prefix => runtime.prefixContainsIp(prefix, upstream)));
};

runtime.tunnelDnsWarning = function tunnelDnsWarning(peers, name, slots = runtime.CONSOLE_DNS_SLOTS) {
    const missing = slots.filter(slot => !runtime.tunnelAllowsUpstream(peers, name, slot.upstream));
    if (!missing.length) return '';
    const addresses = missing.map(slot => slot.upstream).join(' و ');
    return 'Peer فعال ' + addresses + ' را در AllowedIPs ندارد؛ تا باز نشود این DNS جواب نمی‌دهد';
};

runtime.addRouterRow = async function addRouterRow(path, body, session = runtime.interfaceToolSession(null)) {
    const { apiFetch } = runtime.interfaceRequests(session);
    try {
        return await apiFetch(path, 'PUT', body);
    } catch (error) {
        runtime.assertInterfaceSession(session);
        if (/already/i.test(error.message)) return null;
        throw error;
    }
};
}
