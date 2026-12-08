import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const path = '/interface/sstp-client';
const config = { id: 'ef-sstp-123456abcdef' };
const fields = { name: 'sstp-test', comment: 'Exitflow SSTP ' + JSON.stringify(config) };
const pem = '-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n';
const fingerprint = Buffer.from(await webcrypto.subtle.digest('SHA-256', Uint8Array.of(1, 2, 3))).toString('hex');
const routerFingerprint = 'SHA256 Fingerprint=' + fingerprint.match(/../g).join(':').toUpperCase();

function production(name) {
    const match = html.match(new RegExp(`^    (?:async )?function ${name}\\([^]*?^    }`, 'm'));
    assert.ok(match, `Production helper ${name} exists`);
    return match[0];
}

function fixture({ shape = row => ({ '.id': row['.id'] }), rowId = '*A', existing = [], fail = () => false,
    named = false, fileId, certificateId, trusted = false } = {}) {
    const rows = new Map([[path, structuredClone(existing)]]);
    const calls = [];
    let ensureCount = 0;
    let ensureFailure = false;
    const get = resource => {
        if (!rows.has(resource)) rows.set(resource, []);
        return rows.get(resource);
    };
    const ctx = vm.createContext({
        crypto: webcrypto, atob, interfaceToolConnected: () => true,
        sstpEnsurePath: async () => {
            ensureCount++;
            if (ensureFailure) throw new Error('path setup failed');
        },
        apiFetch: async (url, method, body) => {
            calls.push({ url, method, body });
            const resource = url.split('?')[0];
            if (resource === '/file/remove') {
                assert.equal(method, 'POST');
                if (fail(method, resource)) throw new Error('HTTP 400: secret detail');
                const files = get('/file');
                const index = files.findIndex(row => row.name === body.numbers);
                if (index < 0) throw new Error('HTTP 400: file not found');
                files.splice(index, 1);
                return null;
            }
            if (resource === '/certificate/import') {
                get('/certificate').push({ ...(certificateId === undefined ? {} : { '.id': certificateId }),
                    name: 'CA / #?% تست', fingerprint: routerFingerprint, authority: 'yes', trusted: 'no' });
                if (fail(method, resource)) throw new Error('HTTP 500: secret detail');
                return null;
            }
            const base = [...new Set([path, '/file', '/certificate', '/routing/table', '/ip/route'])]
                .find(value => resource === value || resource.startsWith(value + '/'));
            assert.ok(base, `Unexpected resource ${resource}`);
            const items = get(base);
            if (method === 'GET') return structuredClone(items);
            if (method === 'PUT') {
                const id = base === '/file' ? fileId : rowId;
                const row = { ...body, ...(id == null ? {} : { '.id': id }) };
                items.push(row);
                if (fail(method, resource)) throw new Error('HTTP 500: secret detail');
                return shape(row);
            }
            if (fail(method, resource)) throw new Error('HTTP 500: secret detail');
            const selector = decodeURIComponent(resource.slice(base.length + 1));
            const index = items.findIndex(row => row['.id'] === selector || (named && row.name === selector));
            assert.ok(index >= 0, `Unknown selector ${resource}`);
            if (method === 'PATCH') Object.assign(items[index], body);
            else if (method === 'DELETE') items.splice(index, 1);
            else assert.fail(`Unexpected method ${method}`);
            return null;
        }
    });
    vm.runInContext(`const SSTP_PATH = '${path}'; const SSTP_ID = /^ef-sstp-[a-f0-9]{12}$/;
        const SSTP_OWN = 'Exitflow SSTP '; const SSTP_PROPS = '.id,name,comment';\n`
        + ['assertId', 'isInternalId', 'asId', 'asList', 'isTrue', 'sstpApi', 'sstpList', 'sstpRowPath',
            'sstpConfig', 'readSstp', 'sstpAddRow', 'sstpTransaction', 'createSstpRouter', 'importTunnelCa']
            .map(production).join('\n'), ctx);
    if (trusted) get('/certificate').push({ name: 'existing CA', fingerprint: routerFingerprint,
        authority: 'yes', trusted: 'yes' });
    return { ctx, calls, get, ensureCount: () => ensureCount, failEnsure: value => { ensureFailure = value; } };
}

test('production asId handles RouterOS string, object, array and empty response shapes', () => {
    const { ctx } = fixture();
    for (const value of ['*aF', { '.id': '*aF' }, { ret: '*aF' }, [{ '.id': '*aF' }], ['*aF'], [{ ret: '*aF' }]]) {
        assert.equal(ctx.asId(value), '*aF');
    }
    for (const value of [null, undefined, false, '', [], {}]) assert.equal(ctx.asId(value), null);
    for (const value of ['name', '*GG', '1', '../*A']) assert.throws(() => ctx.assertId(value));
});

test('only named resources accept encoded name selectors; internal IDs retain priority', () => {
    const { ctx } = fixture();
    for (const resource of ['/file', '/certificate', '/routing/table']) {
        const name = 'CA / #?% تست';
        for (const id of [undefined, 'file-name', '*not-hex', 123]) {
            assert.equal(ctx.sstpRowPath(resource, { '.id': id, name }), resource + '/' + encodeURIComponent(name));
        }
        assert.equal(ctx.sstpRowPath(resource, { '.id': '*aF', name }), resource + '/*aF');
        for (const name of [undefined, '', ' ', '.', '..', '\nsecret', '\u0000', '\ud800']) {
            assert.throws(() => ctx.sstpRowPath(resource, { name }), error =>
                error.message === 'Invalid RouterOS row selector: ' + resource);
        }
    }
    for (const resource of [path, '/ip/route', '/ip/firewall/filter', '/file/other']) {
        for (const row of [null, {}, { '.id': 'password-secret', name: 'usable' }]) {
            assert.throws(() => ctx.sstpRowPath(resource, row), error =>
                error.message === 'Invalid RouterOS row selector: ' + resource);
        }
    }
});

test('add/create accept real ID response shapes without fetching rows again', async () => {
    for (const shape of [row => row['.id'], row => ({ '.id': row['.id'] }), row => ({ ret: row['.id'] }),
        row => [row], row => [row['.id']]]) {
        const { ctx, calls } = fixture({ shape });
        await ctx.sstpTransaction(undo => ctx.createSstpRouter({}, config, fields, 'secret', undo));
        assert.equal(calls.filter(call => call.method === 'GET').length, 1);
        assert.equal(calls.at(-1).url, path + '/*A');
        assert.equal(calls.at(-1).body.disabled, 'no');
    }
});

test('add validates fetched IDs immediately, even without an undo list', async () => {
    for (const rowId of [null, 'not-internal', '*GG']) {
        const { ctx, calls } = fixture({ shape: () => null, rowId });
        await assert.rejects(ctx.sstpAddRow({}, '/ip/route', { name: 'route' }, row => row.name === 'route'),
            /Invalid RouterOS row selector: \/ip\/route/);
        assert.equal(calls.filter(call => call.method === 'PATCH' || call.method === 'DELETE').length, 0);
    }
    const { ctx } = fixture({ shape: () => null });
    assert.equal((await ctx.sstpAddRow({}, '/ip/route', { name: 'route' }, row => row.name === 'route'))['.id'], '*A');
});

test('create validates fetched and preexisting IDs before path setup', async () => {
    for (const existing of [[], [{ ...fields, '.id': 'bad' }], [{ ...fields }]]) {
        for (const rowId of [null, 'bad']) {
            const { ctx, ensureCount, calls } = fixture({ existing, rowId, shape: () => null });
            await assert.rejects(ctx.sstpTransaction(undo => ctx.createSstpRouter({}, config, fields, 'secret', undo)),
                error => error.message === 'Invalid RouterOS row selector: ' + path);
            assert.equal(ensureCount(), 0);
            assert.equal(calls.filter(call => ['PATCH', 'DELETE'].includes(call.method)).length, 0);
        }
    }
});

test('named table fallback registers an encoded rollback selector', async () => {
    for (const rowId of [null, 'table-name']) {
        const { ctx, get } = fixture({ rowId, shape: () => null, named: true });
        await assert.rejects(ctx.sstpTransaction(async undo => {
            await ctx.sstpAddRow({}, '/routing/table', { name: 'table / ?%' }, row => row.name === 'table / ?%', undo);
            throw new Error('later failure');
        }), /later failure/);
        assert.equal(get('/routing/table').length, 0);
    }
});

test('create rolls back setup failures and uncertain PUT success, then permits retry', async () => {
    for (const uncertain of [false, true]) {
        let failPut = uncertain;
        const { ctx, get, failEnsure } = fixture({ shape: () => null,
            fail: (method, resource) => failPut && method === 'PUT' && resource === path });
        failEnsure(!uncertain);
        await assert.rejects(ctx.sstpTransaction(undo => ctx.createSstpRouter({}, config, fields, 'secret', undo)),
            error => !error.message.includes('secret'));
        assert.equal(get(path).length, 0);
        failPut = false;
        failEnsure(false);
        await ctx.sstpTransaction(undo => ctx.createSstpRouter({}, config, fields, 'secret', undo));
        await ctx.sstpTransaction(undo => ctx.createSstpRouter({}, config, fields, 'secret', undo));
        assert.equal(get(path).length, 1);
        assert.equal(get(path)[0].disabled, 'no');
    }
});

test('real CA import helpers support missing and non-internal IDs, clean up and trust the matching CA', async () => {
    for (const fileId of [undefined, 'file.pem', '*F']) {
        for (const certificateId of [undefined, 'certificate-name', '*C']) {
            const { ctx, get, calls } = fixture({ named: true, fileId, certificateId });
            assert.equal(await ctx.importTunnelCa({}, pem), 'CA / #?% تست');
            assert.equal(get('/file').length, 0);
            assert.equal(get('/certificate')[0].trusted, 'yes');
            const writes = calls.filter(call => call.method === 'PATCH');
            assert.equal(writes[0].body.contents, pem);
            assert.equal(writes[1].url, '/certificate/' + (certificateId === '*C' ? '*C' : encodeURIComponent('CA / #?% تست')));
            await ctx.importTunnelCa({}, pem);
            assert.equal(calls.filter(call => call.url === '/certificate/import').length, 1);
        }
    }
});

test('CA import cleans temporary files after a lost import response and retries using the matching CA', async () => {
    let failed = true;
    const { ctx, get, calls } = fixture({ named: true,
        fail: (method, resource) => failed && resource === '/certificate/import' });
    await assert.rejects(ctx.importTunnelCa({}, pem), error =>
        error.message.includes('/certificate/import') && !error.message.includes('secret'));
    assert.equal(get('/file').length, 0);
    failed = false;
    assert.equal(await ctx.importTunnelCa({}, pem), 'CA / #?% تست');
    assert.equal(get('/certificate').length, 1);
    assert.equal(get('/certificate')[0].trusted, 'yes');
    assert.equal(calls.filter(call => call.url === '/certificate/import').length, 1);
});

test('already trusted matching CA needs no row mutation or temporary file', async () => {
    const { ctx, calls } = fixture({ trusted: true });
    assert.equal(await ctx.importTunnelCa({}, pem), 'existing CA');
    assert.ok(calls.every(call => call.method === 'GET'));
});

test('CA cleanup uses the remove command with the exact temporary filename', async () => {
    const { ctx, calls, get } = fixture({ named: true });
    await ctx.importTunnelCa({}, pem);
    const upload = calls.find(call => call.method === 'PUT' && call.url === '/file');
    const cleanup = calls.find(call => call.url === '/file/remove');
    assert.equal(cleanup.method, 'POST');
    assert.equal(cleanup.body.numbers, upload.body.name);
    assert.ok(!calls.some(call => call.method === 'DELETE'));
    assert.equal(get('/file').length, 0);
});

test('CA cleanup failure does not block a verified import or reuse on retry', async () => {
    const { ctx, get, calls } = fixture({ named: true,
        fail: (method, resource) => resource === '/file/remove' });
    assert.equal(await ctx.importTunnelCa({}, pem), 'CA / #?% تست');
    assert.equal(get('/certificate')[0].trusted, 'yes');
    assert.equal(get('/file').length, 1);
    assert.equal(await ctx.importTunnelCa({}, pem), 'CA / #?% تست');
    assert.equal(calls.filter(call => call.url === '/certificate/import').length, 1);
});

test('CA cleanup failure preserves the original upload or import error', async () => {
    for (const stage of ['PATCH', 'IMPORT']) {
        const { ctx, calls } = fixture({ named: true, fail: (method, resource) =>
            resource === '/file/remove' || (stage === 'PATCH'
                ? method === 'PATCH' && resource.startsWith('/file/')
                : resource === '/certificate/import') });
        await assert.rejects(ctx.importTunnelCa({}, pem), error =>
            error.message.startsWith(stage === 'PATCH' ? 'RouterOS PATCH /file/' : 'RouterOS POST /certificate/import')
                && !error.message.includes('secret'));
        assert.ok(calls.some(call => call.url === '/file/remove'));
        assert.ok(!calls.some(call => call.method === 'PATCH' && call.url.startsWith('/certificate/')));
    }
});

test('CA cleanup runs even when the upload succeeds but file lookup fails', async () => {
    const { ctx, get } = fixture({ named: true });
    ctx.sstpList = async (session, resource) => {
        if (resource.startsWith('/file?')) throw new Error('file lookup failed');
        return [];
    };
    await assert.rejects(ctx.importTunnelCa({}, pem), /file lookup failed/);
    assert.equal(get('/file').length, 0);
});

test('CA upload and trust failures clean temporary files and allow a safe retry', async () => {
    for (const resource of ['/file/', '/certificate/']) {
        let failed = true;
        const { ctx, get } = fixture({ named: true,
            fail: (method, url) => failed && method === 'PATCH' && url.startsWith(resource) });
        await assert.rejects(ctx.importTunnelCa({}, pem), error => !error.message.includes('secret'));
        assert.equal(get('/file').length, 0);
        failed = false;
        assert.equal(await ctx.importTunnelCa({}, pem), 'CA / #?% تست');
        assert.equal(get('/certificate').length, 1);
        assert.equal(get('/file').length, 0);
    }
});
