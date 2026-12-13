import { matchesAgentPeer } from './peer-link.js';
import { SSTP_OWN } from '../sstp/constants.js';

export function createTunnelConnection(context) {
    const { live } = context;
    const sstpSessionCurrent = (...args) => context.sstpSessionCurrent(...args);
    const sstpApi = (...args) => context.sstpApi(...args);
    const sstpList = (...args) => context.sstpList(...args);
    const sstpRowPath = (...args) => context.sstpRowPath(...args);
    const parseSstpForm = (...args) => context.parseSstpForm(...args);
    const sstpCapabilities = (...args) => context.sstpCapabilities(...args);
    const sstpTransaction = (...args) => context.sstpTransaction(...args);
    const createSstpRouter = (...args) => context.createSstpRouter(...args);
    const readSstp = (...args) => context.readSstp(...args);
    const sstpEnsurePath = (...args) => context.sstpEnsurePath(...args);
    const assertId = (...args) => context.assertId(...args);
    const chrIpNumber = (...args) => context.chrIpNumber(...args);
    const isIpv4 = (...args) => context.isIpv4(...args);
    const isTrue = (...args) => context.isTrue(...args);
    const parseExitConfig = (...args) => context.parseExitConfig(...args);
    const isNewWireguardInterface = (...args) => context.isNewWireguardInterface(...args);
    const applyExitConfig = (...args) => context.applyExitConfig(...args);
    const parseWireGuardAddress = (...args) => context.parseWireGuardAddress(...args);

    function provisionedServerExit(draft) {
        return { serverId: draft.connection.id, host: draft.connection.host, port: draft.connection.port, id: draft.node.id };
    }

    function certificateFingerprint(value) {
        const raw = String(value || '').trim().replace(/^sha-?256(?:\s+fingerprint)?\s*[:=]\s*/i, '');
        return /^(?:[a-f0-9]{64}|(?:[a-f0-9]{2}:){31}[a-f0-9]{2})$/i.test(raw)
            ? raw.replaceAll(':', '').toLowerCase() : '';
    }

    async function pemFingerprint(pem) {
        const match = /^-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----\s*$/.exec(pem);
        if (!match) throw new Error('گواهی CA دریافتی از سرور نامعتبر است.');
        const der = Uint8Array.from(atob(match[1].replace(/\s/g, '')), char => char.charCodeAt(0));
        return [...new Uint8Array(await crypto.subtle.digest('SHA-256', der))]
            .map(byte => byte.toString(16).padStart(2, '0')).join('');
    }

    const certificates = session => sstpList(session, '/certificate?.proplist=.id,name,fingerprint,trusted');
    const findCertificate = (rows, fingerprint) =>
        rows.find(row => row.name && certificateFingerprint(row.fingerprint) === fingerprint);

    function tlsFailure(stage, expected, actual, target) {
        return new Error('اعتبارسنجی گواهی SSTP ناموفق بود'
            + ' · stage=' + stage + ' · SHA-256 expected=' + (expected || '—')
            + ' · actual=' + (actual || '—') + (target ? ' · ' + target : ''));
    }

    async function importTunnelCa(session, pem, fingerprint, target) {
        fingerprint ||= await pemFingerprint(pem);
        const before = await certificates(session);
        let certificate = findCertificate(before, fingerprint);
        if (!certificate) {
            const name = 'exitflow-ca-' + crypto.randomUUID().replaceAll('-', '') + '.pem';
            try {
                await sstpApi(session, '/file', 'PUT', { name, type: 'file' });
                const file = (await sstpList(session, '/file?.proplist=.id,name')).find(row => row.name === name);
                if (!file) throw new Error('ساخت فایل موقت گواهی روی روتر تأیید نشد.');
                await sstpApi(session, sstpRowPath('/file', file), 'PATCH', { contents: pem });
                // Imported certificates are trusted by default on RouterOS.
                await sstpApi(session, '/certificate/import', 'POST', { 'file-name': name, passphrase: '', trusted: 'no' });
                const after = await certificates(session);
                // The RouterOS authority flag describes a local signing authority.
                // Imported public roots need only match the authenticated export byte for byte.
                certificate = findCertificate(after, fingerprint);
                if (!certificate) {
                    const actual = after.filter(row => !before.some(old => old.name === row.name))
                        .map(row => certificateFingerprint(row.fingerprint)).filter(Boolean).join(',');
                    throw tlsFailure('chr-import', fingerprint, actual, target);
                }
            } finally {
                try {
                    await sstpApi(session, '/file/remove', 'POST', { numbers: name });
                } catch {
                    // RouterOS may have already removed the file after importing it.
                }
            }
        }
        if (!isTrue(certificate.trusted)) {
            await sstpApi(session, sstpRowPath('/certificate', certificate), 'PATCH', { trusted: 'yes' });
            const verified = findCertificate(await certificates(session), fingerprint);
            if (!verified || !isTrue(verified.trusted)) {
                throw tlsFailure('chr-trust', fingerprint, verified && certificateFingerprint(verified.fingerprint), target);
            }
            certificate = verified;
        }
        return certificate.name;
    }

    async function connectProvisionedTunnel(draft, result) {
        const session = draft.session;
        if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرده است؛ به روتر قبلی وصل شوید و دوباره تلاش کنید.');
        if ((result.id != null && result.id !== draft.node.id)
            || (result.protocol != null && result.protocol !== draft.protocol)
            || (result.parent_id != null && result.parent_id !== draft.targetId)) {
            throw new Error('کانفیگ خروجی با پروتکل، نود یا Peer درخواستی مطابقت ندارد.');
        }
        if (draft.serverNode || (draft.protocol === 'wireguard' && !draft.target && draft.targetKind !== 'agent-interface')) {
            throw new Error('اینترفیس نود فقط روی سرور ساخته می‌شود و روی CHR قابل provision نیست.');
        }
        if (draft.protocol === 'wireguard') {
            if (draft.targetKind === 'agent-interface') {
                await connectProvisionedAgentPeer(draft, result);
                return;
            }
            if (draft.target) {
                await connectProvisionedPeer(draft, result);
                return;
            }
            const config = parseExitConfig(result.config);
            if (draft.values.listen_port) config.settings['listen-port'] = draft.values.listen_port;
            else delete config.settings['listen-port'];
            const interfaces = await sstpList(session, live.wireguardPath + '?.proplist=.id,name,comment,private-key');
            const target = interfaces.find(row => row.name === draft.name);
            if (target && (!draft.routerStarted || !isNewWireguardInterface(target)
                || target['private-key'] !== config.settings['private-key'])) {
                throw new Error('نام اینترفیس روی روتر استفاده شده است.');
            }
            draft.routerStarted = true;
            const tag = live.newWireguardInterfaceTag + ' ' + JSON.stringify({ dns: config.dns || ['1.1.1.1', '1.0.0.1'],
                serverExit: provisionedServerExit(draft) });
            await applyExitConfig(config, draft.name, target || null, !target, tag, session);
        } else {
            const profile = JSON.parse(result.config);
            const managed = draft.targetKind === 'agent-interface';
            const target = `agent=${draft.connection.host}:${draft.connection.port} (HTTPS direct) · SSTP=${profile.endpoint}:${profile.port} (CHR via ${draft.values?.uplink || 'saved uplink'}) · node=${draft.targetId || '—'} · exit/peer=${draft.node.id}`;
            if ((draft.node.endpoint && profile.endpoint !== draft.node.endpoint)
                || (draft.node.endpoint_port && Number(profile.port) !== Number(draft.node.endpoint_port))) {
                throw tlsFailure('export-endpoint', '', '', target);
            }
            const previous = managed ? [...(await readSstp(session)).values()]
                .find(row => matchesAgentPeer(row, draft.connection, draft.targetId, draft.node.id)) : null;
            const fingerprint = result.ca ? await pemFingerprint(result.ca) : '';
            if (result.ca_sha256 != null && (!fingerprint || certificateFingerprint(result.ca_sha256) !== fingerprint)) {
                throw tlsFailure('agent-export', certificateFingerprint(result.ca_sha256), fingerprint, target);
            }
            const oldFingerprint = previous?.caSha256 || (previous?.ca
                ? certificateFingerprint((await certificates(session)).find(row => row.name === previous.ca)?.fingerprint) : '');
            if ((oldFingerprint || previous?.ca) && fingerprint !== oldFingerprint) {
                if (!fingerprint || !await context.confirmCertificateRotation?.(
                    tlsFailure('ca-rotation', oldFingerprint, fingerprint, target).message)) {
                    throw tlsFailure('ca-rotation', oldFingerprint, fingerprint, target);
                }
                if (!sstpSessionCurrent(session)) throw new Error('اتصال به روتر تغییر کرد.');
            }
            const capabilities = await sstpCapabilities(session, previous);
            const ca = result.ca ? await importTunnelCa(session, result.ca, fingerprint, target) : '';
            if (ca && !capabilities.cas.some(row => row.name === ca)) capabilities.cas.push({ name: ca });
            const modem = draft.values?.modem ?? previous?.modem;
            const path = managed && (modem !== undefined || (!previous && !draft.values?.uplink))
                ? await context.sstpPeerModem(session, modem || '') : null;
            const data = new Map(Object.entries({
                name: previous?.row.name || (managed ? 'sstp-' + draft.node.id : draft.name),
                alias: draft.values?.name || draft.node.label, endpoint: profile.endpoint,
                port: String(profile.port), user: profile.user, password: profile.password,
                auth: 'mschap2', ca, verify: true, mtu: String(profile.mtu || draft.values?.mtu || 1460),
                mru: String(profile.mtu || draft.values?.mtu || 1460), keepalive: String(profile.keepalive ?? 60),
                dns: draft.values?.dns || previous?.dns || '1.1.1.1',
                gateway: path?.gateway || draft.values?.gateway || previous?.gateway,
                uplink: path?.uplink || draft.values?.uplink || previous?.uplink,
                lan: previous?.lan.join(', ') || '', notes: previous?.notes || ''
            }));
            if (previous?.fallback) data.set('fallback', true);
            const { config, fields, password } = parseSstpForm(data, previous, { ...capabilities, managedPeer: managed });
            config.id = previous?.id || (draft.sstpId ||= config.id);
            config.serverExit = { ...provisionedServerExit(draft), ...(managed ? { parent_id: draft.targetId } : {}) };
            if (path) config.modem = modem || '';
            if (fingerprint) config.caSha256 = fingerprint;
            fields.comment = SSTP_OWN + JSON.stringify(config);
            await sstpTransaction(async undo => {
                if (!previous) return createSstpRouter(session, config, fields, password, undo);
                const path = sstpRowPath('/interface/sstp-client', previous.row);
                undo.push(() => sstpApi(session, path, 'PATCH', { disabled: isTrue(previous.row.disabled) ? 'yes' : 'no' }));
                await sstpApi(session, path, 'PATCH', { disabled: 'yes' });
                await sstpEnsurePath(session, config, undo, false, fields.name);
                await sstpApi(session, path, 'PATCH', { ...fields, password, disabled: draft.keepDisabled && isTrue(previous.row.disabled) ? 'yes' : 'no' });
            });
        }
    }

    function peerDestinationRanges(value) {
        return value.split(/[\s,]+/).filter(Boolean).map(value => {
            const parsed = parseWireGuardAddress(value, false);
            if (parsed.path !== '/ip/address') throw new Error('برای خروجی سرور، مقصد IPv4 وارد کنید.');
            const [ip, prefix] = parsed.address.split('/');
            const size = 2 ** (32 - Number(prefix));
            const start = Math.floor(chrIpNumber(ip) / size) * size;
            return { address: parsed.address, start, end: start + size - 1 };
        });
    }

    async function readPeerTarget(draft, allowed) {
        const interfaces = await sstpList(draft.session, live.wireguardPath + '?.proplist=.id,name,public-key');
        const target = interfaces.find(row => row['.id'] === draft.target['.id'] && row.name === draft.target.name);
        if (!target || !/^[A-Za-z0-9+/]{43}=$/.test(target['public-key'] || '')) {
            throw new Error('اینترفیس یا کلید عمومی آن تغییر کرده است؛ فرم peer را دوباره باز کنید.');
        }
        if (draft.createRequest && target['public-key'] !== draft.createRequest.client_public_key) {
            throw new Error('کلید اینترفیس پس از ساخت peer تغییر کرده است.');
        }
        const peers = await sstpList(draft.session, live.wireguardPeersPath + '?.proplist=.id,interface,allowed-address,comment,public-key');
        for (const peer of peers.filter(row => row.interface === target.name
            && (!draft.node || !String(row.comment || '').startsWith('ExitFlow peer ' + draft.node.id + ' ')))) {
            const ranges = String(peer['allowed-address'] || '').split(',').filter(value => !value.includes(':'));
            if (ranges.flatMap(value => peerDestinationRanges(value)).some(other =>
                allowed.some(range => range.start <= other.end && other.start <= range.end))) {
                throw new Error('مقصدهای این peer با Allowed IPs یکی از peerهای فعلی هم‌پوشانی دارد.');
            }
        }
        return { target, peers };
    }

    async function connectProvisionedLegacyPeer(draft, result) {
        const ranges = peerDestinationRanges(draft.values.allowed_address);
        const { target, peers } = await readPeerTarget(draft, ranges);
        const config = parseExitConfig(result.config, false);
        const comment = 'ExitFlow peer ' + draft.node.id + ' SNAT ' + draft.node.address
            + ' ' + JSON.stringify({ serverExit: provisionedServerExit(draft), label: draft.node.label });
        const existing = peers.find(row => row.interface === target.name && row.comment === comment);
        if (existing && existing['public-key'] !== config.peer['public-key']) throw new Error('peer ذخیره‌شده تغییر کرده است.');
        const addresses = await sstpList(draft.session, '/ip/address?.proplist=.id,interface,address');
        for (const row of config.addresses) {
            if (!addresses.some(item => item.interface === target.name && item.address === row.address)) {
                await sstpApi(draft.session, row.path, 'PUT', { address: row.address, interface: target.name, comment });
            }
        }
        const nats = await sstpList(draft.session, '/ip/firewall/nat?.proplist=.id,comment,dst-address,to-addresses,out-interface,action,chain,disabled');
        const source = config.addresses[0].address.split('/')[0];
        for (const range of ranges) {
            if (!nats.some(row => row.comment === comment && row['dst-address'] === range.address
                && row['to-addresses'] === source && row['out-interface'] === target.name
                && row.action === 'src-nat' && row.chain === 'srcnat' && !isTrue(row.disabled))) {
                await sstpApi(draft.session, '/ip/firewall/nat', 'PUT', { chain: 'srcnat', action: 'src-nat',
                    'out-interface': target.name, 'dst-address': range.address, 'to-addresses': source, comment,
                    ...(nats.length ? { 'place-before': '0' } : {}) });
            }
        }
        const fields = { ...config.peer, 'allowed-address': ranges.map(row => row.address).join(','), comment };
        if (existing) await sstpApi(draft.session, live.wireguardPeersPath + '/' + assertId(existing['.id']), 'PATCH', fields);
        else await sstpApi(draft.session, live.wireguardPeersPath, 'PUT', { ...fields, interface: target.name });
    }

    async function connectProvisionedAgentPeer(draft, result) {
        const config = parseExitConfig(result.config);
        if (!applyExitConfig) throw new Error('RouterOS interface provisioning is unavailable.');
        const address = draft.node.remote ? draft.node.remote + '/32' : '';
        if (address && (!isIpv4(draft.node.remote)
            || !config.addresses.some(row => row.path === '/ip/address' && row.address === address))) {
            throw new Error('آدرس تونلی Peer در کانفیگ دریافتی با آدرس سرور مطابقت ندارد.');
        }
        const name = draft.routerName || 'ef' + draft.node.id.slice(-8);
        draft.name = name;
        const interfaces = await sstpList(draft.session,
            live.wireguardPath + '?.proplist=.id,name,comment,private-key,listen-port,disabled,mtu');
        const candidate = interfaces.find(row => row.name === name);
        if (!candidate && draft.routerName) throw new Error('اینترفیس ثبت‌شده روی CHR پیدا نشد.');
        let target = null;
        let savedDns;
        if (candidate) {
            const [existingPeers, existingAddresses] = await Promise.all([
                sstpList(draft.session, live.wireguardPeersPath + '?.proplist=.id,interface,public-key'),
                sstpList(draft.session, '/ip/address?.proplist=.id,interface,address')
            ]);
            let metadata;
            try {
                const prefix = live.newWireguardInterfaceTag + ' ';
                if (!String(candidate.comment || '').startsWith(prefix)) throw new Error();
                metadata = JSON.parse(String(candidate.comment).slice(prefix.length));
            } catch {
                throw new Error('نام اینترفیس خروجی peer روی روتر استفاده شده است؛ هیچ اینترفیس موجودی تغییر نکرد.');
            }
            if (!matchesAgentPeer(metadata, draft.connection, draft.targetId, draft.node.id)
                || candidate['private-key'] !== config.settings['private-key']) {
                throw new Error('اینترفیس موجود با خروجی peer مطابقت ندارد؛ هیچ اینترفیس موجودی تغییر نکرد.');
            }
            const peers = existingPeers.filter(row => row.interface === name);
            const addresses = existingAddresses.filter(row => row.interface === name);
            if (peers.length > 1 || peers.some(row => row['public-key'] !== config.peer['public-key'])
                || addresses.some(row => !config.addresses.some(address => address.address === row.address))) {
                throw new Error('منابع اینترفیس موجود با درخواست peer مطابقت ندارد؛ هیچ منبعی تغییر نکرد.');
            }
            if (Array.isArray(metadata.dns) && metadata.dns.length && metadata.dns.every(isIpv4)) savedDns = metadata.dns;
            target = candidate;
        }
        const tag = live.newWireguardInterfaceTag + ' ' + JSON.stringify({
            serverExit: { ...provisionedServerExit(draft), parent_id: draft.targetId },
            peerLabel: String(draft.node.label || '').trim(),
            peerAddress: draft.node.address || '',
            peerServerName: draft.connection.label || draft.connection.host,
            ...(draft.node.allowed_mode === 'node' ? { peerAllowedMode: 'node' } : {})
        });
        const dns = savedDns || (config.dns?.length ? config.dns : ['1.1.1.1', '1.0.0.1']);
        if (draft.bulkPeer && !target) draft.routerPendingEnable = true;
        const settings = { ...config.settings, ...(target?.mtu ? { mtu: String(target.mtu) } : {}),
            ...(draft.routerPendingEnable ? { disabled: 'yes' } : {}) };
        const id = await applyExitConfig({ ...config, settings, dns, interfaceComment: tag },
            name, target, !target, tag, draft.session, interfaces);
        if (address) {
            const assigned = await sstpList(draft.session, '/ip/address?.proplist=interface,address,disabled');
            if (!assigned.some(row => row.interface === name && row.address === address
                && row.disabled !== 'true' && row.disabled !== true)) {
                throw new Error('ثبت آدرس تونلی Peer در IP → Addresses روتر تأیید نشد.');
            }
        }
        await context.applyProvisionedPeerModem?.(name, draft.session);
        if (draft.routerPendingEnable) {
            const interfaceId = /^\*[0-9a-f]+$/i.test(id || '') ? id
                : (await sstpList(draft.session, live.wireguardPath + '?name=' + encodeURIComponent(name))).find(row => row.name === name)?.['.id'];
            await sstpApi(draft.session, live.wireguardPath + '/' + assertId(interfaceId), 'PATCH', { disabled: 'no' });
            draft.routerPendingEnable = false;
        }
        if (draft.node.allowed_mode !== 'node') {
            await context.ensurePeerDataPath(name, draft.session);
        }
    }

    async function connectProvisionedPeer(draft, result) {
        return draft.targetKind === 'agent-interface'
            ? connectProvisionedAgentPeer(draft, result)
            : connectProvisionedLegacyPeer(draft, result);
    }

    return { importTunnelCa, connectProvisionedTunnel, peerDestinationRanges, readPeerTarget,
        connectProvisionedPeer, connectProvisionedLegacyPeer, connectProvisionedAgentPeer };
}
