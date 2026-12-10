export function isNodeOnlyPeer(iface) {
    const comment = String(iface?.comment || '');
    const start = comment.indexOf(' {');
    if (start === -1) return false;
    try {
        const metadata = JSON.parse(comment.slice(start + 1));
        return Boolean((metadata?.serverPeerId || metadata?.serverExit?.parent_id) && metadata.peerAllowedMode === 'node');
    } catch {
        return false;
    }
}
