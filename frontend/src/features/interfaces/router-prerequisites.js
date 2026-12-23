import { asList, isTrue } from '../../shared/router/utilities.js';

const entries = value => String(value ?? '').split(',').map(entry => entry.trim()).filter(Boolean);

export function createRouterPreparation(runtime) {
    let last;

    return function prepareRouterChecks({ retry = false } = {}) {
        if (!runtime.monitoring) return Promise.resolve();
        const base = runtime.getBaseUrl();
        const generation = runtime.clientConnectionGeneration;
        const headers = runtime.getAuthHeaders(false);
        if (last && last.generation === generation && last.base === base
            && (!last.completed || (!retry && Date.now() - last.completed < 60_000))) return last.promise;

        const session = { base, generation, headers };
        const current = () => runtime.monitoring && runtime.clientConnectionGeneration === generation
            && runtime.getBaseUrl() === base;
        const request = async (path, method, fields) => {
            if (!current()) throw new Error('اتصال به روتر تغییر کرد.');
            const result = await runtime.apiFetch(path, method, fields, 3500, session);
            if (!current()) throw new Error('اتصال به روتر تغییر کرد.');
            return result;
        };
        async function configure(path, fields) {
            try {
                await request(path, 'PATCH', fields);
            } catch (error) {
                if (!/HTTP (?:404|405):|no such command|bad command name|no such item|not implemented|method not allowed/i.test(error.message)) throw error;
                await request(path + '/set', 'POST', fields);
            }
        }

        const run = { base, generation };
        last = run;
        run.promise = Promise.allSettled([
            (async () => {
                const [dns] = asList(await request('/ip/dns'));
                if (dns && !entries(dns.servers).length && !entries(dns['dynamic-servers']).length
                    && !String(dns['use-doh-server'] || '').trim()) {
                    await configure('/ip/dns', { servers: '1.1.1.1,8.8.8.8' });
                }
            })(),
            (async () => {
                const [certificates] = asList(await request('/certificate/settings'));
                const trust = entries(certificates?.['builtin-trust-store']);
                if (!trust.length || trust.includes('all') || trust.includes('fetch')) return;
                const defaults = entries(certificates['current-defaults']);
                if (trust.includes('default') && (!defaults.length || defaults.includes('fetch'))) return;
                const services = trust.includes('default') ? defaults : trust.filter(entry => entry !== 'untrusted');
                await configure('/certificate/settings', { 'builtin-trust-store': [...services, 'fetch'].join(',') });
            })(),
            (async () => {
                const [clock] = asList(await request('/system/clock'));
                const date = Date.parse(clock?.date);
                // The router supplies a local calendar date, so allow a timezone-sized difference.
                if (!Number.isFinite(date) || Math.abs(Date.now() - date) < 2 * 86_400_000) return;
                const [ntp] = asList(await request('/system/ntp/client'));
                if (!ntp) return;
                const servers = asList(await request('/system/ntp/client/servers'));
                if (!servers.length) await request('/system/ntp/client/servers', 'PUT', { address: 'time.cloudflare.com' });
                if (!isTrue(ntp.enabled)) await configure('/system/ntp/client', { enabled: 'yes' });
            })(),
        ]).finally(() => { run.completed = Date.now(); });
        return run.promise;
    };
}
