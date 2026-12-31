import { matchesAgentPeer } from './peer-link.js';
import { networkOptimization } from './network-optimization.js';
export function createTunnelProvisioning(context) {
    const { live } = context;
    const sstpSession = (...args) => context.sstpSession(...args);
    const sstpSessionCurrent = (...args) => context.sstpSessionCurrent(...args);
    const sstpList = (...args) => context.sstpList(...args);
    const sstpPublicIp = (...args) => context.sstpPublicIp(...args);
    const parseSstpForm = (...args) => context.parseSstpForm(...args);
    const sstpCapabilities = (...args) => context.sstpCapabilities(...args);
    const sstpPathChoices = (...args) => context.sstpPathChoices(...args);
    const refreshSstp = (...args) => context.refreshSstp(...args);
    const connectProvisionedTunnel = (...args) => context.connectProvisionedTunnel(...args);
    const peerDestinationRanges = (...args) => context.peerDestinationRanges(...args);
    const readPeerTarget = (...args) => context.readPeerTarget(...args);
    const isIpv4 = (...args) => context.isIpv4(...args);
    const showTab = (...args) => context.showTab(...args);
    const validateInterfaceName = (...args) => context.validateInterfaceName(...args);
    const loadInterfacePanel = (...args) => context.loadInterfacePanel(...args);
    const showRelayToast = (...args) => context.showRelayToast(...args);
    const agentCall = (...args) => context.agentCall(...args);
    const readAgentServers = (...args) => context.readAgentServers ? context.readAgentServers(...args) : Promise.resolve();
    const agentPeerSlots = (...args) => context.agentPeerSlots ? context.agentPeerSlots(...args) : (args[0]?.slots || []);

    async function loadTunnelAddresses(draft, serverId) {
        const request = ++live.tunnelInventoryRequest;
        if (!sstpSessionCurrent(draft.session) || live.tunnelDraft !== draft || draft.createRequest) throw new Error('اتصال به روتر تغییر کرده است.');
        draft.connection = null;
        const connection = live.agentServers.find(server => String(server.id) === String(serverId));
        if (!connection) throw new Error('ابتدا سرور را انتخاب کنید.');
        const inventory = await agentCall({ action: 'list' }, connection);
        if (request !== live.tunnelInventoryRequest || live.tunnelDraft !== draft || !sstpSessionCurrent(draft.session)) throw new Error('اتصال به روتر تغییر کرده است.');
        if (!inventory.create_options?.includes('request_id')) {
            throw new Error('نسخهٔ ExitFlow سرور از فرم جدید پشتیبانی نمی‌کند؛ ابتدا از منوی Update روی سرور، آن را به‌روزرسانی کنید.');
        }
        if (draft.protocol === 'wireguard' && (draft.serverNode || !draft.target)
            && !inventory.create_options.includes('wg_optimization')) {
            throw new Error('برای بهینه‌سازی شبکهٔ نود جدید، ابتدا ایجنت سرور را به‌روزرسانی کنید.');
        }
        if (draft.customAddress && !inventory.create_options.includes('custom_address')) {
            throw new Error('برای افزودن IP سفارشی و ماندگار، ابتدا ایجنت سرور را به‌روزرسانی کنید.');
        }
        if (draft.targetKind === 'agent-interface') {
            if (draft.protocol === 'wireguard' && !inventory.create_options.includes('dashboard_owner')) {
                throw new Error('برای ساخت Peer اختصاصی این داشبورد، ابتدا ایجنت سرور را به‌روزرسانی کنید.');
            }
            const parent = (inventory.server_interfaces || inventory.exits || []).find(node => node.id === draft.targetId);
            if (!parent || parent.activation_pending) {
                throw new Error('The server node is unavailable or still being provisioned. Refresh before adding a peer.');
            }
        }
        draft.connection = connection;
        draft.inventory = inventory;
        if (draft.protocol === 'sstp' && (draft.serverNode || draft.targetKind === 'agent-interface') &&
            (!inventory.sstp || !inventory.create_options.includes('sstp_nodes'))) {
            throw new Error('برای مدیریت نودهای SSTP، ایجنت را به‌روزرسانی و پشتیبانی SSTP را نصب کنید.');
        }
        if (draft.serverNode || (draft.protocol === 'wireguard' && !draft.target)) {
            draft.addresses = [];
            return { addresses: [], total: 0, available: 0, used: 0,
                hint: 'ساخت اینترفیس فقط روی سرور انجام می‌شود؛ پس از افزودن peer، خروجی روتر ساخته خواهد شد.' };
        }
        if (draft.targetKind === 'agent-interface') {
            draft.parent = (inventory.server_interfaces || inventory.exits || []).find(node => node.id === draft.targetId);
        }
        const allSlots = draft.targetKind === 'agent-interface'
            ? (inventory.peer_slots || []).filter(slot => slot.parent_id === draft.targetId)
            : agentPeerSlots(inventory).filter(slot => slot.protocol === draft.protocol);
        const slots = allSlots.filter(slot => slot.available);
        draft.addresses = slots.filter(slot => !slot.peer_id).map(slot => {
            const interfaces = [...new Set((slot.uplinks || []).filter(Boolean))];
            return { address: slot.address, interface: interfaces[0] || '', interfaces };
        }).filter(row => row.interface);
        const total = allSlots.length;
        const available = draft.addresses.length;
        return { addresses: draft.addresses.map(row => ({ ...row, needsEndpoint: !sstpPublicIp(row.address) })), total,
            available, used: total - available,
            defaults: draft.parent ? { endpoint: draft.parent.endpoint, port: draft.parent.endpoint_port || draft.parent.port,
                keepalive: draft.parent.keepalive ?? 1 } : undefined,
            hint: inventory.sstp === false && draft.protocol === 'sstp'
            ? 'SSTP روی این سرور نصب نشده است؛ نصب سرور را با پشتیبانی SSTP تکمیل کنید.'
            : available ? 'برای هر IP فقط یک peer ساخته می‌شود؛ کارت شبکهٔ پیشنهادی سرور نیز کنار آن نمایش داده می‌شود.'
                : 'آدرس خالی برای این پروتکل وجود ندارد؛ خروجی‌های موجود را از منوی ExitFlow در ترمینال سرور مدیریت کنید.' };
    }

    async function openTunnelCreate(protocol, target = null, serverNode = false) {
        if (protocol !== 'wireguard') throw new Error('فقط ساخت نود و Peer وایرگارد در پنل فعال است.');
        if (!live.monitoring) throw new Error('ابتدا به روتر متصل شوید.');
        const pending = live.tunnelDraft;
        const bulk = protocol === 'wireguard' && Boolean(target?.agentParent && target.bulkPeers);
        if (live.tunnelCreating) throw new Error('عملیات ساخت Peer در حال اجراست.');
        if (pending?.node || pending?.createRequest || pending?.bulkItems?.some(item => item.state !== 'done')) {
            if (pending.protocol !== protocol || Boolean(pending.bulk) !== bulk
                || pending.targetId !== (target?.['.id'] || target?.id || '')
                || String(pending.target?.serverId || '') !== String(target?.serverId || '')
                || Boolean(pending.customAddress) !== Boolean(target?.customAddress)
                || Boolean(pending.serverNode) !== serverNode) {
                throw new Error('ابتدا افزودن Peerهای قبلی را تکمیل کنید یا از ادامهٔ آن صرف‌نظر کنید.');
            }
            window.dispatchEvent(new CustomEvent('exitflow:tunnel-open', { detail: pending.controller }));
            return;
        }
        const session = sstpSession();
        await readAgentServers();
        if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرده است.');
        const draft = live.tunnelDraft = { protocol, session, target, serverNode, bulk, customAddress: Boolean(target?.customAddress),
            targetId: target?.['.id'] || target?.id || '',
            targetKind: target?.agentParent ? 'agent-interface' : target?.kind || (target ? 'interface' : undefined) };
        draft.controller = {
             protocol, serverNode, bulk, customAddress: draft.customAddress, targetName: target?.label || target?.name || '', targetId: target?.['.id'] || target?.id || '',
             targetKind: target?.agentParent ? 'agent-interface' : target?.kind || (target ? 'interface' : undefined),
              servers: context.publicServers ? context.publicServers() : [], selected: String(target?.serverId || live.selectedAgentId || ''),
            isCurrent: () => live.tunnelDraft === draft && sstpSessionCurrent(session),
            getState: () => ({ locked: Boolean(draft.createRequest), nodeId: draft.node?.id || '' }),
            addresses: id => loadTunnelAddresses(draft, id),
            async paths() {
                if (protocol !== 'sstp' || serverNode || draft.targetKind === 'agent-interface') return { uplinks: [], choices: [] };
                const [capabilities, routes, addresses] = await Promise.all([
                    sstpCapabilities(session),
                    sstpList(session, '/ip/route?.proplist=dst-address,gateway,immediate-gw,routing-table,active,disabled,distance'),
                    sstpList(session, '/ip/address?.proplist=address,interface,disabled')
                ]);
                if (live.tunnelDraft !== draft || !sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرده است.');
                draft.capabilities = capabilities;
                const choices = sstpPathChoices(routes, addresses, capabilities.uplinks);
                return { uplinks: capabilities.uplinks.map(row => row.name), choices };
            },
            create: (values, progress) => createTunnel(draft, values, progress),
            bulkStatus: () => bulkStatus(draft),
            createAll: progress => createAllPeers(draft, progress),
            close() {
                live.tunnelInventoryRequest++;
                if (!draft.createRequest && !draft.bulkItems?.some(item => item.state !== 'done')
                    && !live.tunnelCreating && live.tunnelDraft === draft) live.tunnelDraft = null;
            },
            abandon() {
                if (live.tunnelCreating) return;
                live.tunnelInventoryRequest++;
                if (live.tunnelDraft === draft) live.tunnelDraft = null;
                draft.values = draft.createRequest = null;
                showRelayToast('اتصال روتر متوقف شد', 'خروجی احتمالی سرور حفظ شده است و از منوی ExitFlow در ترمینال سرور قابل مدیریت است.');
            }
        };
        window.dispatchEvent(new CustomEvent('exitflow:tunnel-open', { detail: draft.controller }));
    }

    function bulkStatus(draft) {
        return (draft.bulkItems || []).map(({ address, interface: uplink, state, message }) =>
            ({ address, interface: uplink, state, message }));
    }

    async function createAllPeers(draft, progress) {
        if (!draft.bulk || live.tunnelCreating || live.tunnelDraft !== draft || !sstpSessionCurrent(draft.session)) {
            throw new Error('اتصال به روتر تغییر کرده یا عملیات دیگری در حال اجراست.');
        }
        live.tunnelCreating = true;
        try {
            if (!draft.bulkItems) {
                await loadTunnelAddresses(draft, String(draft.target.serverId));
                const unique = new Map(draft.addresses.map(address => [address.address, address]));
                draft.bulkItems = [...unique.values()].map(address => ({
                    address: address.address, interface: address.interface, state: 'pending', message: '',
                    draft: { protocol: draft.protocol, session: draft.session, target: draft.target,
                        targetId: draft.targetId, targetKind: draft.targetKind, connection: draft.connection, bulkPeer: true,
                        inventory: draft.inventory, parent: draft.parent, addresses: [address] }
                }));
            }
            const publish = () => progress(bulkStatus(draft));
            publish();
            const remaining = draft.bulkItems.filter(item => item.state !== 'done');
            let next = 0;
            let routerTail = Promise.resolve();
            const withRouter = task => {
                const result = routerTail.then(task);
                routerTail = result.catch(() => undefined);
                return result;
            };
            async function provision() {
                while (next < remaining.length && sstpSessionCurrent(draft.session)) {
                    const item = remaining[next++];
                    item.state = 'running';
                    item.message = '';
                    publish();
                    try {
                        const created = await createTunnel(item.draft, { address: '0' }, message => {
                            item.message = message;
                            publish();
                        }, draft, withRouter);
                        if (!created) throw new Error('عملیات ساخت Peer کامل نشد.');
                        item.state = 'done';
                        item.message = '';
                    } catch (error) {
                        item.state = 'failed';
                        item.message = error.message;
                    }
                    publish();
                }
            }
            // Prepare the next Agent peer while the previous peer is attached.
            // Router writes remain serialized because peers share ports and routing rules.
            await Promise.all([provision(), provision()]);
            if (!sstpSessionCurrent(draft.session)) throw new Error('اتصال به روتر تغییر کرد. ساخت Peerهای باقی‌مانده متوقف شد.');
            return bulkStatus(draft);
        } finally {
            try {
                if (draft.bulkItems?.length && sstpSessionCurrent(draft.session)) {
                    await readAgentServers();
                    if (sstpSessionCurrent(draft.session)) await loadInterfacePanel();
                }
            } finally {
                live.tunnelCreating = false;
            }
        }
    }

    async function createTunnel(draft, submitted, progress, owner = draft, withRouter = task => task()) {
        const single = owner === draft;
        if ((single && live.tunnelCreating) || live.tunnelDraft !== owner) return false;
        if (single) live.tunnelCreating = true;
        try {
            if (!sstpSessionCurrent(draft.session)) throw new Error('اتصال به روتر تغییر کرده است.');
            if (!draft.node && !draft.createRequest) {
                const values = submitted;
                const serverInterface = draft.serverNode || (draft.protocol === 'wireguard' && !draft.target);
                const customAddress = values.custom_address?.trim();
                if (draft.customAddress || customAddress) {
                    if (draft.protocol !== 'wireguard' || draft.targetKind !== 'agent-interface'
                        || !isIpv4(customAddress)) throw new Error('یک IPv4 معتبر برای Peer وارد کنید.');
                    if (!draft.inventory?.create_options?.includes('custom_address')) {
                        throw new Error('برای افزودن IP سفارشی و ماندگار، ابتدا ایجنت سرور را به‌روزرسانی کنید.');
                    }
                }
                const address = customAddress ? { address: customAddress }
                    : values.address === '' ? null : draft.addresses?.[Number(values.address)];
                if (!draft.connection) throw new Error('سرور را انتخاب کنید.');
                if (!serverInterface && !address) throw new Error('آدرس خروجی peer را انتخاب کنید.');
                const interfaces = serverInterface || draft.targetKind === 'agent-interface' ? [] : await sstpList(draft.session, '/interface?.proplist=name');
                const names = new Set(interfaces.map(row => row.name));
                let suffix = 1;
                while (names.has(draft.protocol + '-' + suffix)) suffix++;
                draft.name = draft.target?.name || validateInterfaceName(values.name?.trim() || draft.protocol + '-' + suffix);
                draft.label = draft.targetKind === 'agent-interface' ? values.peer_label?.trim() || 'Peer ' + address.address
                    : draft.target?.name || values.node_label?.trim() || draft.name;
                if (!draft.target && (!/^[A-Za-z0-9._-]{1,30}$/.test(draft.name) || names.has(draft.name))) {
                    throw new Error('نام اینترفیس معتبر و یکتا نیست.');
                }
                if (draft.protocol === 'wireguard' && values.dns?.trim()) {
                    const dns = values.dns.split(',').map(value => value.trim());
                    if (dns.length > 2 || dns.some(value => !isIpv4(value))) throw new Error('یک یا دو IPv4 معتبر برای DNS وارد کنید.');
                }
                if (draft.protocol === 'sstp' && !serverInterface) {
                    const managed = draft.targetKind === 'agent-interface';
                    if (managed) {
                        Object.assign(values, await context.sstpPeerModem(draft.session, ''), { modem: '' });
                        draft.capabilities = await sstpCapabilities(draft.session);
                    }
                    const validation = new Map(Object.entries({ ...values, name: draft.name, endpoint: values.endpoint || draft.parent?.endpoint || address.address,
                        user: 'generated', password: 'generated', auth: 'mschap2', verify: true, port: values.endpoint_port || values.port || String(draft.parent?.endpoint_port || draft.parent?.port || 443),
                        mtu: values.mtu || '1460', mru: values.mtu || '1460', keepalive: values.keepalive || String(draft.parent?.keepalive ?? 60), dns: values.dns || '1.1.1.1' }));
                    parseSstpForm(validation, null, { ...draft.capabilities, managedPeer: draft.targetKind === 'agent-interface' });
                }
                draft.values = values;
                let clientPublicKey;
                if (draft.target && draft.targetKind !== 'agent-interface') {
                    if (!draft.inventory?.create_options?.includes('client_public_key')) {
                        throw new Error('برای افزودن peer، ExitFlow سرور را به‌روزرسانی کنید.');
                    }
                    const ranges = peerDestinationRanges(values.allowed_address);
                    if (!ranges.length) throw new Error('مقصدهای این peer را وارد کنید.');
                    clientPublicKey = (await readPeerTarget(draft, ranges)).target['public-key'];
                }
                const optional = {};
                if (serverInterface && draft.protocol === 'wireguard') {
                    if (!draft.inventory?.create_options?.includes('wg_optimization')) {
                        throw new Error('برای بهینه‌سازی شبکهٔ نود جدید، ابتدا ایجنت سرور را به‌روزرسانی کنید.');
                    }
                    Object.assign(optional, networkOptimization({ mss_enabled: 'true', mss_value: '1240',
                        block_quic: 'false', ...values }));
                }
                for (const key of ['port', 'mtu', 'dns', 'client_address', ...(draft.protocol === 'sstp' ? ['username', 'password'] : ['listen_port'])]) {
                    if (values[key]?.trim() && !(draft.target && ['mtu', 'listen_port'].includes(key))
                        && !(serverInterface && key === 'listen_port')) optional[key] = values[key].trim();
                }
                const endpoint = values.endpoint?.trim() || (serverInterface || draft.targetKind === 'agent-interface' ? '' : address.address);
                for (const key of ['endpoint_port', 'keepalive', 'allowed_mode']) {
                    if (values[key]?.trim()) {
                        if (!draft.inventory?.create_options?.includes(key)) {
                            throw new Error('برای اعمال تنظیمات جدید WireGuard، ایجنت سرور را به‌روزرسانی کنید.');
                        }
                        optional[key] = values[key].trim();
                    }
                }
                draft.createRequest = { action: 'create', protocol: draft.protocol, label: draft.label,
                    ...(serverInterface ? { server_interface: true } :
                        draft.targetKind === 'agent-interface' ? { parent_id: draft.targetId } :
                            draft.targetKind === 'peer' ? { parent_id: draft.targetId } : {}),
                    ...(!serverInterface ? address : {}),
                    ...(customAddress ? { ensure_address: true } : {}),
                    ...(endpoint ? { endpoint } : {}), ...optional,
                    ...(clientPublicKey ? { client_public_key: clientPublicKey } : {}),
                    request_id: Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('') };
            } else if (draft.values) {
                for (const key of draft.protocol === 'wireguard' ? ['listen_port'] : ['uplink', 'gateway']) {
                    if (Object.hasOwn(submitted, key)) draft.values[key] = submitted[key];
                }
            }
            if (!draft.node) {
                progress('در حال ساخت یا بازیابی اینترفیس روی سرور…');
                const node = await agentCall(draft.createRequest, draft.connection);
                if (!/^ef[0-9a-f]{8}$/.test(node?.id || '') || node.activation_pending
                    || (node.operation && node.operation.state !== 'completed')) {
                    throw new Error('Server provisioning has not completed. Retry the same request before connecting the router.');
                }
                draft.node = node;
            }
            if (!sstpSessionCurrent(draft.session)) throw new Error('اتصال به روتر تغییر کرده است.');
            if (draft.serverNode || (draft.protocol === 'wireguard' && !draft.target)) {
                context.rememberNode(draft.connection.id, draft.node.id);
                live.tunnelDraft = null;
                draft.values = draft.createRequest = null;
                await readAgentServers();
                showTab('nodes');
                showRelayToast('نود ایجاد شد', draft.node.label || draft.node.id);
                return true;
            }
            progress('اینترفیس روی سرور ساخته شد؛ در حال دریافت کانفیگ…');
            const result = await agentCall({ action: 'export', id: draft.node.id }, draft.connection);
            if (!sstpSessionCurrent(draft.session)) throw new Error('اتصال به روتر تغییر کرده است.');
            if (!single) progress('در انتظار پیکربندی اتصال روتر…');
            await withRouter(async () => {
                if (!sstpSessionCurrent(draft.session) || live.tunnelDraft !== owner) throw new Error('اتصال به روتر تغییر کرده است.');
                progress('در حال پیکربندی اتصال روتر…');
                await connectProvisionedTunnel(draft, result);
            });
            if (!sstpSessionCurrent(draft.session)) throw new Error('اتصال به روتر تغییر کرده است.');
            if (!single) return true;
            live.tunnelDraft = null;
            draft.values = draft.createRequest = null;
            await readAgentServers();
            if (draft.protocol === 'wireguard' && draft.target && draft.targetKind !== 'agent-interface') {
                context.showWireguardGroup?.(draft.target.isNew ? 'new' : 'legacy');
                await loadInterfacePanel();
            } else if (draft.protocol === 'wireguard') {
                showTab('nodes');
                await loadInterfacePanel();
            } else {
                showTab('nodes');
                await refreshSstp(true);
            }
            showRelayToast(draft.target ? 'peer اضافه شد' : 'اتصال جدید', draft.target
                ? 'peer با آی‌پی خروجی انتخاب‌شده به ' + draft.name + ' اضافه شد.'
                : 'اینترفیس روی سرور ساخته و اتصال روی روتر پیکربندی شد.');
            return true;
        } catch (error) {
            throw new Error(error.message + (draft.node
                ? ' · خروجی سرور حفظ شده است. پس از رفع خطای گزارش‌شده، همین اتصال را دوباره امتحان کنید. شناسه: ' + draft.node.id
                : draft.createRequest ? ' · تلاش مجدد همان درخواست را بازیابی می‌کند. برای تغییر تنظیمات سرور، از اتصال صرف‌نظر کرده و فرم تازه باز کنید.' : ''));
        } finally {
            if (single) live.tunnelCreating = false;
        }
    }

    async function attachAgentPeer(serverId, parentId, peerId, routerName) {
        const session = sstpSession();
        await readAgentServers();
        if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرده است.');
        const connection = live.agentServers.find(server => String(server.id) === String(serverId));
        if (!connection) throw new Error('سرور ثبت‌شده پیدا نشد.');
        const node = await agentCall({ action: 'get', id: peerId }, connection);
        if (node.protocol !== 'wireguard' || node.kind !== 'peer' || node.parent_id !== parentId || node.activation_pending || !node.active) {
            throw new Error('Peer فعال نیست یا به این نود تعلق ندارد.');
        }
        if (!node.dashboard_owned && !routerName) {
            throw new Error('فقط Peerهای ساخته‌شده در این داشبورد را می‌توان روی روتر نصب کرد.');
        }
        const result = await agentCall({ action: 'export', id: peerId }, connection);
        if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرده است.');
        await connectProvisionedTunnel({ protocol: 'wireguard', targetKind: 'agent-interface',
            target: { id: parentId }, targetId: parentId, node, connection, session, routerName }, result);
    }

    async function manageSstpPeer(server, parentId, peerId, action, path) {
        const session = sstpSession();
        const connection = live.agentServers.find(row => String(row.id) === server.id
            && row.host === server.host && Number(row.port) === server.port);
        if (!connection) throw new Error('ثبت سرور تغییر کرده است.');
        const node = await agentCall({ action: 'get', id: peerId }, connection);
        if (!sstpSessionCurrent(session) || node.protocol !== 'sstp' || node.parent_id !== parentId || node.kind !== 'peer') {
            throw new Error('Peer به این نود SSTP تعلق ندارد یا اتصال CHR تغییر کرده است.');
        }
        const attached = [...(await context.readSstp(session)).values()].find(config => matchesAgentPeer(config, server, parentId, peerId));
        if (action === 'remove') {
            if (attached) await context.sstpAction(attached.id, 'delete', session);
            else await agentCall({ action, id: peerId }, connection);
            return;
        }
        if (action === 'route' && !attached) throw new Error('اینترفیس SSTP روی CHR پیدا نشد.');
        if (attached && action === 'stop') await context.sstpAction(attached.id, 'disconnect', session);
        let current = node;
        if (action !== 'attach' && action !== 'route') {
            const serverAction = action === 'restart' && !node.active ? 'start' : action;
            current = await agentCall({ action: serverAction, id: peerId }, connection);
        }
        if ((attached || action === 'attach') && action !== 'stop') {
            if (!current.active && action !== 'route') throw new Error('ابتدا Peer را روی سرور روشن کنید.');
            const result = await agentCall({ action: 'export', id: peerId }, connection);
            await connectProvisionedTunnel({ protocol: 'sstp', targetKind: 'agent-interface', targetId: parentId,
                node: current, connection, session, keepDisabled: action === 'route', values: path || {} }, result);
        }
    }

    return { loadTunnelAddresses, openTunnelCreate, createTunnel, attachAgentPeer, manageSstpPeer };
}
