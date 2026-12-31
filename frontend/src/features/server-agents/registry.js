import { matchesAgentPeer } from './peer-link.js';

export function defaultPeerName(serverName, address) {
    return [serverName, address].map(value => String(value || '').trim()).filter(Boolean).join(' ');
}

export function createServerRegistry({ localDashboard, requestTimeout = 80000, ownerStorage = globalThis.localStorage }) {
    const ownerKey = 'exitflow.wireguard-owner';
    function dashboardOwner() {
        if (!ownerStorage) return {};
        let owner = ownerStorage.getItem(ownerKey);
        if (!/^[a-f0-9]{32}$/.test(owner || '')) {
            owner = Array.from(crypto.getRandomValues(new Uint8Array(16)),
                byte => byte.toString(16).padStart(2, '0')).join('');
            ownerStorage.setItem(ownerKey, owner);
        }
        return { dashboard_owner: owner };
    }
    const nodesKey = 'exitflow.dashboard-nodes';
    const dismissedNodesKey = 'exitflow.dismissed-dashboard-nodes';
    function dismissedNodes() {
        const value = JSON.parse(ownerStorage.getItem(dismissedNodesKey) || '[]');
        if (!Array.isArray(value)) throw new Error('Invalid dismissed dashboard node list.');
        return value;
    }
    function savedNodes() {
        const value = JSON.parse(ownerStorage.getItem(nodesKey) || '[]');
        if (!Array.isArray(value)) throw new Error('Invalid dashboard node list.');
        return value;
    }
    function hasNode(serverId, id) { return savedNodes().includes(String(serverId) + ':' + id); }
    function saveNode(serverId, id, added) {
        const key = String(serverId) + ':' + id;
        const nodes = savedNodes().filter(value => value !== key);
        if (added) nodes.push(key);
        const dismissed = dismissedNodes().filter(value => value !== key);
        if (!added) dismissed.push(key);
        ownerStorage.setItem(dismissedNodesKey, JSON.stringify(dismissed));
        ownerStorage.setItem(nodesKey, JSON.stringify(nodes));
        window.dispatchEvent(new Event('exitflow:servers-update'));
    }
    function recoverNodes(candidates) {
        if (!candidates.length) return;
        const saved = new Set(savedNodes());
        const dismissed = new Set(dismissedNodes());
        let changed = false;
        for (const { serverId, id } of candidates) {
            const key = String(serverId) + ':' + id;
            if (saved.has(key) || dismissed.has(key)) continue;
            saved.add(key);
            changed = true;
        }
        if (!changed) return;
        ownerStorage.setItem(nodesKey, JSON.stringify([...saved]));
        window.dispatchEvent(new Event('exitflow:servers-update'));
    }
    let servers = [];
    let selected = '';
    let readRequest = 0;
    const peerInventories = new Map();
    function rememberPeerLabels(server, inventory) {
        if (!Array.isArray(inventory?.exits)) return;
        const id = String(server.id);
        const entries = inventory.exits.filter(row => row?.kind === 'peer' && row.protocol === 'wireguard')
            .map(row => [row.id, { parentId: row.parent_id, label: String(row.label || '').trim(), address: row.address }]);
        const next = new Map(entries);
        const previous = peerInventories.get(id);
        if (previous?.size === next.size && entries.every(([key, row]) =>
            previous.get(key)?.parentId === row.parentId && previous.get(key)?.label === row.label && previous.get(key)?.address === row.address)) return;
        peerInventories.set(id, next);
        window.dispatchEvent(new Event('exitflow:peer-labels'));
    }
    function peerName(metadata, publicIp) {
        const address = metadata?.peerAddress || (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(publicIp || '') ? publicIp : '');
        const peerId = metadata?.serverPeerId || metadata?.serverExit?.id;
        if (!peerId) return '';
        const matches = [];
        for (const server of servers) {
            const peer = peerInventories.get(String(server.id))?.get(peerId);
            if (peer && matchesAgentPeer(metadata, server, peer.parentId, peerId)) {
                matches.push(peer.label || defaultPeerName(server.label || server.host, peer.address || address));
            }
        }
        if (matches.length === 1 && matches[0]) return matches[0];
        const server = servers.find(row => String(row.id) === String(metadata?.serverExit?.serverId));
        return String(metadata?.peerLabel || '').trim()
            || defaultPeerName(server?.label || metadata?.peerServerName || metadata?.serverExit?.host, address);
    }
    async function dashboard(data) {
        let timer;
        try {
            return await Promise.race([
                localDashboard('server-agent', data),
                new Promise((_, reject) => {
                    timer = setTimeout(() => reject(new Error('Agent request timed out. Refresh the server state before retrying.')), requestTimeout);
                })
            ]);
        } finally { clearTimeout(timer); }
    }
    const publish = () => {
        if (!servers.some(server => String(server.id) === selected)) selected = String(servers[0]?.id || '');
        window.dispatchEvent(new Event('exitflow:servers-update'));
    };
    async function read() {
        const token = ++readRequest;
        const result = await dashboard();
        if (token !== readRequest) return;
        servers = result.servers;
        publish();
    }
    async function inventory(id) {
        const connection = servers.find(server => String(server.id) === String(id));
        if (!connection) throw new Error('ابتدا سرور را انتخاب کنید.');
        const result = await call({ action: 'list' }, connection);
        if (servers.some(server => String(server.id) === String(connection.id))) rememberPeerLabels(connection, result);
        return result;
    }
    async function call(request, connection = servers.find(server => String(server.id) === selected)) {
        if (!connection) throw new Error('ابتدا سرور را انتخاب کنید.');
        return dashboard({ action: 'request', id: connection.id, request: { ...request, ...dashboardOwner() } });
    }
    function peerServerExit(peer) {
        const comment = String(peer.comment || '');
        const marker = comment.indexOf(' {');
        if (!comment.startsWith('ExitFlow peer ') || marker < 0) return null;
        try { return JSON.parse(comment.slice(marker + 1)).serverExit || null; }
        catch { throw new Error('اطلاعات سرور peer نامعتبر است؛ اینترفیس حفظ شد.'); }
    }
    async function removalPlan({ protocol, name, serverExit = null, peers = [], endpoint, port }) {
        const links = [serverExit, ...peers.map(peerServerExit)].filter(Boolean);
        const { servers: registered } = await dashboard();
        const plan = [];
        const inventories = new Map();
        const inventory = async server => {
            if (!inventories.has(server.id)) inventories.set(server.id, await call({ action: 'list' }, server));
            return inventories.get(server.id);
        };
        for (const link of links) {
            if (!/^ef[0-9a-f]{8}$/.test(link.id || '')) throw new Error('شناسهٔ خروجی سرور نامعتبر است؛ اینترفیس حفظ شد.');
            const server = registered.find(row => String(row.id) === String(link.serverId))
                || registered.find(row => link.host && link.port && row.host === link.host && Number(row.port) === Number(link.port));
            if (!server) throw new Error('سرور این اتصال در پنل ثبت نیست؛ ابتدا همان سرور را دوباره ثبت کنید.');
            const node = (await inventory(server)).exits.find(row => row.id === link.id);
            if (node && node.protocol !== protocol) throw new Error('نوع خروجی سرور با این اتصال مطابقت ندارد.');
            if (node) plan.push({ server, id: node.id });
        }
        // Older interfaces stored only their endpoint and generated exit name.
        const legacyPeers = peers.filter(peer => !peerServerExit(peer));
        if (!serverExit && (protocol === 'sstp' || legacyPeers.length)) {
            for (const server of registered) {
                let info;
                try { info = await inventory(server); }
                catch (error) {
                    const knownPeer = legacyPeers.some(peer => /^ExitFlow peer ef[0-9a-f]{8} /.test(peer.comment || ''));
                    if (server.host === endpoint || legacyPeers.some(peer => peer['endpoint-address'] === server.host) || knownPeer) throw error;
                    continue;
                }
                for (const node of info.exits.filter(row => row.protocol === protocol)) {
                    const matches = protocol === 'sstp'
                        ? node.endpoint === endpoint && Number(node.port) === Number(port)
                        : legacyPeers.some(peer => node.endpoint === peer['endpoint-address'] && Number(node.port) === Number(peer['endpoint-port']));
                    if (matches && (node.label === name || node.id === name
                        || legacyPeers.some(peer => String(peer.comment || '').startsWith('ExitFlow peer ' + node.id + ' ')))) {
                        plan.push({ server, id: node.id });
                    }
                }
            }
        }
        return plan.filter((item, index) => plan.findIndex(other => other.server.id === item.server.id && other.id === item.id) === index);
    }
    async function remove(plan) {
        for (const { server, id } of plan) {
            try { await call({ action: 'remove', id }, server); }
            catch (error) {
                // Resolve uncertain deletion by checking the same server inventory.
                const info = await call({ action: 'list' }, server);
                if (info.exits.some(node => node.id === id)) {
                    throw new Error('حذف خروجی ' + id + ' از سرور ناموفق بود؛ اتصال روتر برای تلاش مجدد حفظ شد. ' + error.message);
                }
            }
        }
    }
    function slots(info) {
        if (Array.isArray(info.slots)) return info.slots;
        const addresses = new Map();
        for (const { address, interface: uplink } of info.interfaces) {
            if (!addresses.has(address)) addresses.set(address, []);
            addresses.get(address).push(uplink);
        }
        return ['wireguard', 'sstp'].flatMap(protocol => [...addresses].map(([address, uplinks]) => ({
            protocol, address, uplinks, available: protocol === 'wireguard' || info.sstp,
            peer_id: info.exits.find(node => node.protocol === protocol && node.address === address)?.id
        })));
    }
    function request(id, payload) {
        const connection = servers.find(server => String(server.id) === String(id));
        if (!connection) throw new Error('Server was not found.');
        return call(payload, connection);
    }
    const bridge = {
        hasNode,
        recoverNodes,
        addNode: (serverId, id) => saveNode(serverId, id, true),
        forgetNode: (serverId, id) => saveNode(serverId, id, false),
        getServers: () => servers.map(({ id, label, host, port }) => ({ id: String(id), label, host, port })),
        getSelected: () => selected,
        select: id => { selected = String(id); }, read,
        async register(label, link) {
            const registration = await dashboard({ action: 'register', label: label.trim(), link: link.trim() });
            await read();
            selected = String(registration.id);
            publish();
            return { host: registration.info.host, count: registration.info.exits.length };
        },
        async update(id, changes) {
            const connection = servers.find(server => String(server.id) === String(id));
            if (!connection) throw new Error('Server was not found.');
            const result = await dashboard({ ...changes, action: 'update', id: connection.id });
            await read();
            return { host: result.info.host, count: result.info.exits.length };
        },
        async refresh(id) {
            const connection = servers.find(server => String(server.id) === String(id));
            if (!connection) throw new Error('ابتدا سرور را انتخاب کنید.');
            const info = await call({ action: 'list' }, connection);
            return { host: info.host, count: info.exits.length };
        },
        inventory,
        async cachedInventory(id) {
            const connection = servers.find(server => String(server.id) === String(id));
            if (!connection) return null;
            const result = await dashboard({ action: 'cached-inventory', id: connection.id });
            rememberPeerLabels(connection, result.inventory);
            return result.inventory;
        },
        request,
        status: id => request(id, { action: 'agent-status' }),
        async updateAgent(id) { await request(id, { action: 'agent-update' }); },
        openPeer(serverId, parent) {
            const connection = servers.find(server => String(server.id) === String(serverId));
            if (!connection) throw new Error('ابتدا سرور را انتخاب کنید.');
            window.dispatchEvent(new CustomEvent('exitflow:agent-peer-open', { detail: { connection, parent } }));
        },
        async forget(id) {
            const connection = servers.find(server => String(server.id) === String(id));
            if (!connection) return;
            await dashboard({ action: 'forget', id: connection.id });
            await read();
        },
    };
    return {
        bridge, read, call, inventory, removalPlan, remove, slots, peerServerExit, peerName,
        getServers: () => servers,
        bind() {
            window.addEventListener('exitflow:factory-reset', () => {
                readRequest += 1;
                servers = [];
                peerInventories.clear();
                ownerStorage?.removeItem?.(nodesKey);
                ownerStorage?.removeItem?.(dismissedNodesKey);
                publish();
            });
        }
    };
}
