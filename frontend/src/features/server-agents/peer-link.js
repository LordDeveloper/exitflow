export function matchesAgentPeer(metadata, server, parentId, peerId) {
    const registration = metadata?.serverExit;
    const registeredPeer = metadata?.serverPeerId || registration?.id;
    const registeredParent = metadata?.serverParentExitId || registration?.parent_id;
    if (registeredPeer !== peerId || (registeredParent && registeredParent !== parentId)) return false;
    // Some dedicated WireGuard interfaces only stored the peer ID.
    if (metadata?.serverPeerId && !registration?.serverId && !registration?.host) return true;
    const host = value => String(value || '').toLowerCase().replace(/\.$/, '');
    // An enrollment can change its HTTPS address without changing the installed tunnel.
    return Boolean(registration?.serverId && String(registration.serverId) === String(server.id))
        || Boolean(registration?.host && host(registration.host) === host(server.host)
            && Number(registration.port) === Number(server.port));
}
