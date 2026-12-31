import { matchesAgentPeer } from './peer-link.js';

// Older dashboards did not keep a node list. Recover only associations proved
// by this dashboard's peers or a uniquely linked interface on its router.
export function previousDashboardNodes(nodes, cards) {
    const recovered = new Set(nodes.filter(node => node.peers.some(peer => peer.dashboard_owned)));
    for (const card of cards) {
        const peerId = card.serverPeerId || card.serverExitId;
        if (!peerId) continue;
        const metadata = {
            serverPeerId: card.serverPeerId, serverParentExitId: card.serverParentExitId,
            serverExit: { id: card.serverExitId, serverId: card.serverId, host: card.serverHost, port: card.serverPort },
        };
        const matches = nodes.filter(node => {
            const linkedParent = card.serverParentExitId === node.id || (card.serverNode && peerId === node.id);
            if (!linkedParent && !node.peers.some(peer => peer.id === peerId)) return false;
            return matchesAgentPeer(metadata, node.server, node.id, peerId);
        });
        if (matches.length === 1) recovered.add(matches[0]);
    }
    return [...recovered].map(node => ({ serverId: node.server.id, id: node.id }));
}
