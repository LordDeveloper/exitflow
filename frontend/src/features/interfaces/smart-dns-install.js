import { asId, asList, assertId, ipOnly, isIpv4, isPrivateLan, isTrue } from '../../shared/router/utilities.js';
import { smartDnsRules } from './smart-dns-rules.js';
import { LAN_DHCP_COMMENT, LAN_DHCP_NAME } from '../network/constants.js';

const imageBase = 'https://github.com/LordDeveloper/exitflow/releases/latest/download/';
const firewall = ['raw', 'mangle', 'filter', 'nat'].map(kind => '/ip/firewall/' + kind);
const containerPath = '/container';
const vethPath = '/interface/veth';
const envPath = '/container/envs';
const bridgePath = '/interface/bridge';
const portPath = '/interface/bridge/port';
const stopped = row => /^(stopped)$/i.test(String(row.status));
const ipPath = '/ip/address';
const listPath = '/ip/firewall/address-list';

function identity(iface) {
    const id = assertId(iface['.id']).slice(1).toLowerCase();
    const name = 'efsd-' + id;
    return { name, tag: 'Exitflow smart DNS ' + name };
}

function running(row) {
    return isTrue(row.running) || String(row.status || '').toLowerCase() === 'running';
}

async function waitForContainer(apiList, id, ready) {
    for (let attempt = 0; attempt < 120; attempt++) {
        const row = (await apiList(containerPath)).find(item => item['.id'] === id);
        if (row && ready(row)) return row;
        if (row && /error/i.test(String(row.status))) throw new Error('استخراج یا اجرای کانتینر DNS روی CHR ناموفق بود.');
        await new Promise(resolve => setTimeout(resolve, 750));
    }
    throw new Error('کانتینر DNS روی CHR به وضعیت آماده نرسید.');
}

export function register(runtime) {
    runtime.checkSmartDnsContainer = async function checkSmartDnsContainer(session) {
        const { apiList } = runtime.interfaceRequests(session);
        try { await apiList(containerPath + '?.proplist=.id'); }
        catch (error) {
            runtime.assertInterfaceSession(session);
            throw new Error('بستهٔ Container روی CHR در دسترس نیست یا دسترسی به آن رد شد. ' + error.message);
        }
    };
    runtime.smartDnsContainerRunning = (iface, rows) => rows.some(row => row.comment === identity(iface).tag && running(row));

    runtime.removeSmartDns = async function removeSmartDns(iface, session) {
        const { name, tag } = identity(iface);
        const { apiList, apiFetch, deleteById } = runtime.interfaceRequests(session);
        const rows = await apiList(containerPath);
        const container = rows.find(row => row.comment === tag && row.interface === name);
        if (container) {
            const id = assertId(container['.id']);
            if (running(container)) {
                await apiFetch(containerPath + '/stop', 'POST', { numbers: id });
                await waitForContainer(apiList, id, stopped);
            }
            await deleteById(containerPath, id);
        }
        // Remove the forwarding path before returning its addresses to the pool.
        for (const path of [...firewall.slice(1), firewall[0], listPath, ipPath, portPath, bridgePath, vethPath]) {
            for (const row of await apiList(path)) {
                if (row.comment === tag || String(row.comment || '').startsWith(tag + ' ')) {
                    await deleteById(path, row['.id']);
                }
            }
        }
        for (const row of await apiList(envPath)) {
            if (row.list === name && /^EXITFLOW_(LISTEN_IP|ROUTER_IP|PROXY_IP|DNS_UPSTREAM)$/.test(row.key || '')) {
                await deleteById(envPath, row['.id']);
            }
        }
    };

    runtime.reconcileSmartDns = async function reconcileSmartDns(iface, slots, enabled, session, { removeLegacy }) {
        const { name, tag } = identity(iface);
        const bridge = name + '-br';
        const { apiList, apiFetch, deleteById } = runtime.interfaceRequests(session);
        const find = (rows, comment) => rows.find(row => row.comment === comment);
        async function add(path, fields) {
            const id = asId(await apiFetch(path, 'PUT', fields));
            if (id) return id;
            const row = find(await apiList(path), fields.comment);
            return assertId(row?.['.id']);
        }
        async function update(path, row, fields) {
            const patch = Object.fromEntries(Object.entries(fields).filter(([key, value]) => String(row[key] ?? '') !== String(value)));
            if (Object.keys(patch).length) await apiFetch(path + '/' + assertId(row['.id']), 'PATCH', patch);
            return row['.id'];
        }

        const [resources, raw, ...remaining] = await Promise.all([
            apiList(containerPath + '?.proplist=.id,comment,interface,root-dir,status,running,start-on-boot'),
            ...firewall.map(path => apiList(path)),
        ]);
        const ownRules = [raw, ...remaining];
        let installed = find(resources, tag);
        const ips = slots.map(slot => slot.ip);

        // Place the complete new rule set first for a path, then remove its previous rules.
        async function replaceRules(specs, paths = firewall) {
            for (const [index, path] of firewall.entries()) {
                if (!paths.includes(path)) continue;
                const current = ownRules[index];
                const planned = specs.filter(spec => spec.path === path);
                const same = (row, fields) => !isTrue(row.disabled) && Object.entries(fields).every(
                    ([key, value]) => key === 'passthrough' ? isTrue(row[key]) === isTrue(value) : String(row[key] ?? '') === value);
                const keep = new Set();
                for (const { rule } of planned.slice().reverse()) {
                    const row = current.find(item => same(item, rule) && !keep.has(item['.id']));
                    const id = row?.['.id'] || await add(path, rule);
                    await runtime.moveItem(path, id, session);
                    keep.add(id);
                }
                for (const row of current) {
                    if (String(row.comment || '').startsWith(tag + ' ') && !keep.has(row['.id'])) await deleteById(path, row['.id']);
                }
            }
        }

        const guards = ips.flatMap((ip, index) => ['udp', 'tcp'].map(protocol => ({
            path: firewall[0], rule: { chain: 'prerouting', action: 'drop', protocol,
                'dst-address': ip, 'dst-port': '53,443', comment: tag + ' guard ' + index + ' ' + protocol }
        })));
        if (!enabled) {
            await replaceRules(guards);
            if (installed) {
                if (isTrue(installed['start-on-boot'])) await update(containerPath, installed, { 'start-on-boot': 'no' });
                if (running(installed)) {
                    await apiFetch(containerPath + '/stop', 'POST', { numbers: assertId(installed['.id']) });
                    await waitForContainer(apiList, installed['.id'], stopped);
                }
            }
            await removeLegacy();
            return;
        }

        const [servers, addresses, veths, envs, routes, lists, bridges, ports] = await Promise.all([
            apiList('/ip/dhcp-server?.proplist=name,comment,disabled,interface'), apiList(ipPath), apiList(vethPath),
            apiList(envPath), apiList('/ip/route?.proplist=dst-address,routing-table'), apiList(listPath), apiList(bridgePath), apiList(portPath)
        ]);
        const activeServers = servers.filter(row => !isTrue(row.disabled) && row.interface);
        const lans = [...new Set(activeServers.map(row => row.interface))];
        const lan = activeServers.find(row => row.name === LAN_DHCP_NAME || row.comment === LAN_DHCP_COMMENT)
            || (lans.length === 1 ? activeServers[0] : null);
        const lanAddress = addresses.find(row => row.interface === lan?.interface && !isTrue(row.disabled)
            && String(row.address).endsWith('/32') === false && isPrivateLan(ipOnly(row.address)));
        if (!lan?.interface || !lanAddress) throw new Error('رابط LAN به‌طور یکتا پیدا نشد. DHCP فعال و آدرس IPv4 خصوصی LAN را روی CHR بررسی کنید.');
        const existingVeth = veths.find(row => row.name === name);
        if (existingVeth && existingVeth.comment !== tag) throw new Error('نام رابط کانتینر روی CHR تکراری است.');
        if (installed && installed.interface !== name) throw new Error('رابط کانتینر DNS با پروفایل مطابقت ندارد.');
        const bridgeRow = bridges.find(row => row.name === bridge);
        const portRow = ports.find(row => row.interface === name);
        if (resources.some(row => row.interface === name && row.comment !== tag)
            || (bridgeRow && bridgeRow.comment !== tag)
            || (portRow && (portRow.comment !== tag || portRow.bridge !== bridge))
            || (!existingVeth && envs.some(row => row.list === name))) {
            throw new Error('منابع انتخاب‌شدهٔ کانتینر قبلاً استفاده شده‌اند.');
        }

        const gatewayRow = find(addresses, tag);
        if (gatewayRow && gatewayRow.interface !== bridge) throw new Error('رابط آدرس کانتینر DNS تغییر کرده است.');
        let gateway = existingVeth?.gateway;
        let container = ipOnly(existingVeth?.address);
        if (existingVeth && (!isPrivateLan(gateway) || !isPrivateLan(container))) {
            throw new Error('آدرس‌های رابط کانتینر DNS معتبر نیستند.');
        }
        if (!existingVeth) {
            const networks = [...addresses.map(row => row.address), ...routes.map(row => row['dst-address']),
                ...veths.map(row => row.address)].filter(cidr => cidr && cidr !== '0.0.0.0/0');
            for (let subnet = 0; subnet < 256 && !gateway; subnet++) {
                const first = '172.30.' + subnet + '.1';
                const second = '172.30.' + subnet + '.2';
                if (![first, second].some(ip => ips.includes(ip) || networks.some(cidr => runtime.prefixContainsIp(cidr, ip)))) {
                    gateway = first;
                    container = second;
                }
            }
            if (!gateway) throw new Error('شبکهٔ آزاد برای رابط کانتینر پیدا نشد.');
            await runtime.validateConsoleDnsAddresses(iface, [gateway, container], session);
        }
        const [resource] = installed ? [] : await apiList('/system/resource?.proplist=architecture-name');
        const architecture = new Map([['x86_64', 'amd64'], ['arm64', 'arm64']]).get(resource?.['architecture-name']);
        if (!installed && !architecture) throw new Error('ایمیج Smart DNS برای معماری این CHR در دسترس نیست.');
        const upstream = slots[0].upstream;
        if (!isIpv4(upstream) || ips.includes(upstream) || [gateway, container].includes(upstream)) {
            throw new Error('DNS بالادستی کانتینر معتبر نیست.');
        }

        // Import before switching the existing DNS addresses to the proxy.
        const vars = { EXITFLOW_LISTEN_IP: container, EXITFLOW_ROUTER_IP: gateway, EXITFLOW_PROXY_IP: ips[0], EXITFLOW_DNS_UPSTREAM: upstream };
        const dnsEnv = Object.entries(vars).map(([key, value]) => ({ list: name, key, value }));
        const existingEnv = fields => envs.find(row => row.list === name && row.key === fields.key);
        const environmentChanged = dnsEnv.some(fields => existingEnv(fields)?.value !== fields.value);
        if (installed && running(installed) && environmentChanged) {
            await apiFetch(containerPath + '/stop', 'POST', { numbers: assertId(installed['.id']) });
            await waitForContainer(apiList, installed['.id'], stopped);
        }
        if (!existingVeth) await add(vethPath, { name, address: container + '/30', gateway, comment: tag });
        if (!bridgeRow) await add(bridgePath, { name: bridge, 'protocol-mode': 'none', comment: tag });
        if (!portRow) await add(portPath, { bridge, interface: name, comment: tag });
        if (!gatewayRow) await add(ipPath, { address: gateway + '/30', interface: bridge, comment: tag });
        for (const fields of dnsEnv) {
            const row = existingEnv(fields);
            if (row) await update(envPath, row, fields);
            else await apiFetch(envPath, 'PUT', fields);
        }
        if (!installed) {
            const archive = name + '-' + Date.now().toString(36) + '.tar';
            try {
                await apiFetch('/tool/fetch', 'POST', { url: imageBase + 'exitflow-smart-dns-' + architecture + '.tar', 'dst-path': archive,
                    'check-certificate': 'yes-without-crl', 'http-max-redirect-count': '5' }, 180000);
            } catch (error) {
                runtime.assertInterfaceSession(session);
                throw new Error('دانلود ایمیج Smart DNS روی CHR انجام نشد. دسترسی HTTPS روتر به GitHub و فضای ذخیره‌سازی را بررسی کنید. ' + error.message);
            }
            const options = { file: archive, interface: name, 'root-dir': name + '-root',
                dns: upstream, 'start-on-boot': 'no', comment: tag };
            let id;
            try { id = await add(containerPath, { ...options, envlists: name }); }
            catch (error) {
                if (!/envlists/i.test(error.message)) throw error;
                id = await add(containerPath, { ...options, envlist: name });
            }
            installed = await waitForContainer(apiList, id, row => stopped(row) || running(row));
            const files = await apiList('/file?.proplist=.id,name');
            const archiveRow = files.find(row => row.name === archive);
            if (archiveRow) await deleteById('/file', archiveRow['.id']);
        }

        const eligible = find(lists, tag);
        // Keep the LAN identity list private to this profile.
        if (eligible) await update(listPath, eligible, { list: name, address: lanAddress.address, comment: tag });
        else await add(listPath, { list: name, address: lanAddress.address, comment: tag });
        const specs = smartDnsRules({ peer: iface.name, veth: bridge, owner: name, container, gateway, addresses: ips,
            eligible: name, lan: lan.interface, blocked: runtime.CONSOLE_DNS_VPN_LIST, upstream });
        await replaceRules(specs, firewall.slice(0, 3));
        if (!isTrue(installed['start-on-boot'])) await update(containerPath, installed, { 'start-on-boot': 'yes' });
        const status = (await apiList(containerPath)).find(row => row['.id'] === installed['.id']);
        if (!running(status || {})) {
            await apiFetch(containerPath + '/start', 'POST', { numbers: assertId(installed['.id']) });
            await waitForContainer(apiList, installed['.id'], running);
        }
        for (let attempt = 0; ; attempt++) {
            try {
                const response = await apiFetch('/tool/fetch', 'POST', { url: 'http://' + container + ':8080/health',
                    'src-address': gateway, output: 'user', duration: '3s', 'http-max-redirect-count': '0' }, 5000);
                if (asList(response).some(row => row.data === 'exitflow-smart-dns-ready')) break;
                throw new Error('پاسخ سلامت کانتینر معتبر نیست.');
            } catch (error) {
                runtime.assertInterfaceSession(session);
                if (attempt === 5) throw new Error('سرویس DNS و پروکسی داخل کانتینر آماده نیستند. ' + error.message);
                await new Promise(resolve => setTimeout(resolve, 750));
            }
        }
        await replaceRules(specs, ['/ip/firewall/nat']);
        await removeLegacy();
        if (environmentChanged || !existingVeth) {
            const connections = await apiList('/ip/firewall/connection?.proplist=.id,dst-address,dst-port');
            for (const row of connections) {
                const [ip, port] = String(row['dst-address'] || '').split(':');
                if (ips.includes(ip) && ['53', '443'].includes(String(row['dst-port'] || port))) {
                    await deleteById('/ip/firewall/connection', row['.id']);
                }
            }
        }

    };
}
