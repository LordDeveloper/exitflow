export function interfaceMetadata(iface) {
    const comment = String(iface?.comment || '');
    const start = comment.indexOf(' {');
    if (start === -1) return null;
    try {
        return JSON.parse(comment.slice(start + 1));
    } catch {
        return null;
    }
}

export function isServerNodeInterface(iface) {
    const metadata = interfaceMetadata(iface);
    const parentId = metadata?.serverParentExitId || metadata?.serverExit?.parent_id;
    return Boolean(metadata?.serverExit?.id && !parentId && !metadata.serverPeerId
        && !['peer', 'agent-interface'].includes(metadata.targetKind));
}

export function isNodeOnlyPeer(iface) {
    const metadata = interfaceMetadata(iface);
    const parentId = metadata?.serverParentExitId || metadata?.serverExit?.parent_id;
    return Boolean((metadata?.serverPeerId || parentId) && metadata.peerAllowedMode === 'node');
}
