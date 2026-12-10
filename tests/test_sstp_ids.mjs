import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { test } from 'node:test';
import { createSstpFixture } from './sstp-fixture.mjs';

const path = '/interface/sstp-client';
const config = { id: 'ef-sstp-123456abcdef', endpoint: '203.0.113.8', port: '443', gateway: '192.168.1.1',
    uplink: 'ether1', dns: '1.1.1.1', lan: [], fallback: false };
const fields = { name: 'sstp-test', comment: 'Exitflow SSTP ' + JSON.stringify(config) };
const pem = '-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n';
const fingerprint = Buffer.from(await webcrypto.subtle.digest('SHA-256', Uint8Array.of(1, 2, 3))).toString('hex');
const routerFingerprint = 'SHA256 Fingerprint=' + fingerprint.match(/../g).join(':').toUpperCase();

function fixture(options = {}) {
    return createSstpFixture({ rowId: '*A', named: true, fingerprint: routerFingerprint, ...options });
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
        for (const name of [undefined, '', ' ', '.', '..', '\nsecret', '\u0000', '\u001f', '\u007f', '\ud800']) {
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
        await ctx.sstpTransaction(undo => ctx.createSstpRouter(ctx.sstpSession(), config, fields, 'secret', undo));
        assert.equal(calls.filter(call => call[0] === 'GET' && call[1].startsWith(path)).length, 2);
        assert.equal(calls.at(-1)[1], path + '/*A');
        assert.equal(calls.at(-1)[2].disabled, 'no');
    }
});

test('add validates fetched IDs immediately, even without an undo list', async () => {
    for (const rowId of [null, 'not-internal', '*GG']) {
        const { ctx, calls } = fixture({ shape: () => null, rowId });
        await assert.rejects(ctx.sstpAddRow(ctx.sstpSession(), '/ip/route', { name: 'route' }, row => row.name === 'route'),
            /Invalid RouterOS row selector: \/ip\/route/);
        assert.equal(calls.filter(call => call[0] === 'PATCH' || call[0] === 'DELETE').length, 0);
    }
    const { ctx } = fixture({ shape: () => null });
    assert.equal((await ctx.sstpAddRow(ctx.sstpSession(), '/ip/route', { name: 'route' }, row => row.name === 'route'))['.id'], '*A');
});

test('create validates fetched and preexisting IDs before path setup', async () => {
    for (const existing of [[], [{ ...fields, '.id': 'bad' }], [{ ...fields }]]) {
        for (const rowId of [null, 'bad']) {
            const { ctx, calls } = fixture({ existing, rowId, shape: () => null });
            await assert.rejects(ctx.sstpTransaction(undo => ctx.createSstpRouter(ctx.sstpSession(), config, fields, 'secret', undo)),
                error => error.message === 'Invalid RouterOS row selector: ' + path);
            assert.equal(calls.filter(call => ['PATCH', 'DELETE'].includes(call[0])).length, 0);
            assert.ok(!calls.some(call => call[1] === '/routing/table'));
        }
    }
});

test('named table fallback registers an encoded rollback selector', async () => {
    for (const rowId of [null, 'table-name']) {
        const { ctx, get } = fixture({ rowId, shape: () => null });
        const before = structuredClone(get('/routing/table'));
        await assert.rejects(ctx.sstpTransaction(async undo => {
            await ctx.sstpAddRow(ctx.sstpSession(), '/routing/table', { name: 'table / ?%' }, row => row.name === 'table / ?%', undo);
            throw new Error('later failure');
        }), /later failure/);
        assert.deepEqual(get('/routing/table'), before);
    }
});

test('create rolls back setup failures and uncertain PUT success, then permits retry', async () => {
    for (const uncertain of [false, true]) {
        let failPut = uncertain;
        let failRoute = !uncertain;
        const { ctx, get } = fixture({ shape: () => null, fail: (method, resource) => method === 'PUT'
            && ((resource === path && failPut) || (resource === '/ip/route' && failRoute)) });
        await assert.rejects(ctx.sstpTransaction(undo => ctx.createSstpRouter(ctx.sstpSession(), config, fields, 'secret', undo)),
            error => !error.message.includes('sensitive'));
        assert.equal(get(path).length, 0);
        failPut = false;
        failRoute = false;
        await ctx.sstpTransaction(undo => ctx.createSstpRouter(ctx.sstpSession(), config, fields, 'secret', undo));
        await ctx.sstpTransaction(undo => ctx.createSstpRouter(ctx.sstpSession(), config, fields, 'secret', undo));
        assert.equal(get(path).length, 1);
        assert.equal(get(path)[0].disabled, 'no');
    }
});

test('real CA import helpers clean up temporary files and trust the matching CA', async () => {
    for (const fileId of [undefined, 'file.pem', '*F']) {
    for (const certificateId of [undefined, 'certificate-name', '*C']) {
    const { ctx, get, calls } = fixture({ fileId, certificateId });
    assert.equal(await ctx.importTunnelCa(ctx.sstpSession(), pem), 'CA / #?%');
    assert.equal(get('/file').length, 0);
    assert.equal(get('/certificate')[0].trusted, 'yes');
    assert.ok(calls.some(call => call[1] === '/file/remove' && call[0] === 'POST'));
    const writes = calls.filter(call => call[0] === 'PATCH');
    assert.equal(writes[0][2].contents, pem);
    assert.equal(writes[1][1], '/certificate/' + (certificateId === '*C' ? '*C' : encodeURIComponent('CA / #?%')));
    await ctx.importTunnelCa(ctx.sstpSession(), pem);
    assert.equal(calls.filter(call => call[1] === '/certificate/import').length, 1);
    }
    }
});

test('CA import cleans temporary files after a lost import response and reuses the matching CA', async () => {
    let failed = true;
    const { ctx, get, calls } = fixture({ fail: (method, resource) => failed && resource === '/certificate/import' });
    await assert.rejects(ctx.importTunnelCa(ctx.sstpSession(), pem), error => !error.message.includes('sensitive'));
    assert.equal(get('/file').length, 0);
    failed = false;
    assert.equal(await ctx.importTunnelCa(ctx.sstpSession(), pem), 'CA / #?%');
    assert.equal(get('/certificate').length, 1);
    assert.equal(get('/certificate')[0].trusted, 'yes');
    assert.equal(calls.filter(call => call[1] === '/certificate/import').length, 1);
});

test('already trusted matching CA needs no row mutation or temporary file', async () => {
    const { ctx, calls } = fixture({ trusted: true });
    assert.equal(await ctx.importTunnelCa(ctx.sstpSession(), pem), 'existing CA');
    assert.ok(calls.every(call => call[0] === 'GET'));
});

test('CA cleanup uses the remove command with the exact temporary filename', async () => {
    const { ctx, calls } = fixture();
    await ctx.importTunnelCa(ctx.sstpSession(), pem);
    const upload = calls.find(call => call[0] === 'PUT' && call[1] === '/file');
    const cleanup = calls.find(call => call[1] === '/file/remove');
    assert.equal(cleanup[2].numbers, upload[2].name);
    assert.equal(cleanup[0], 'POST');
    assert.ok(!calls.some(call => call[0] === 'DELETE'));
});

test('CA cleanup failure does not block a verified import or reuse on retry', async () => {
    const { ctx, get, calls } = fixture({ fail: (method, resource) => resource === '/file/remove' });
    assert.equal(await ctx.importTunnelCa(ctx.sstpSession(), pem), 'CA / #?%');
    assert.equal(get('/certificate')[0].trusted, 'yes');
    assert.equal(get('/file').length, 1);
    assert.equal(await ctx.importTunnelCa(ctx.sstpSession(), pem), 'CA / #?%');
    assert.equal(calls.filter(call => call[1] === '/certificate/import').length, 1);
});

test('CA cleanup failure preserves the original upload or import error', async () => {
    for (const stage of ['PATCH', 'IMPORT']) {
        const { ctx, calls } = fixture({ fail: (method, resource) => resource === '/file/remove'
            || (stage === 'PATCH' ? method === 'PATCH' && resource.startsWith('/file/') : resource === '/certificate/import') });
        await assert.rejects(ctx.importTunnelCa(ctx.sstpSession(), pem), error =>
            error.message.startsWith(stage === 'PATCH' ? 'RouterOS PATCH /file/' : 'RouterOS POST /certificate/import')
                && !error.message.includes('sensitive'));
        assert.ok(calls.some(call => call[1] === '/file/remove'));
        assert.ok(!calls.some(call => call[0] === 'PATCH' && call[1].startsWith('/certificate/')));
    }
});

test('CA cleanup runs even when upload succeeds but file lookup fails', async () => {
    const { ctx, get } = fixture({ fail: (method, resource) => method === 'GET' && resource === '/file' });
    await assert.rejects(ctx.importTunnelCa(ctx.sstpSession(), pem), /RouterOS GET \/file/);
    assert.equal(get('/file').length, 0);
});

test('CA upload and trust failures clean temporary files and allow a safe retry', async () => {
    for (const resource of ['/file/', '/certificate/']) {
        let failed = true;
        const { ctx, get } = fixture({ fail: (method, url) => failed && method === 'PATCH' && url.startsWith(resource) });
        await assert.rejects(ctx.importTunnelCa(ctx.sstpSession(), pem), error => !error.message.includes('sensitive'));
        assert.equal(get('/file').length, 0);
        failed = false;
        assert.equal(await ctx.importTunnelCa(ctx.sstpSession(), pem), 'CA / #?%');
        assert.equal(get('/certificate').length, 1);
        assert.equal(get('/file').length, 0);
    }
});

test('CA import rejects a different fingerprint and always removes its temporary file', async () => {
    const { ctx, get, calls } = fixture({ importedFingerprint: 'a'.repeat(64) });
    await assert.rejects(ctx.importTunnelCa(ctx.sstpSession(), pem),
        error => error.message.includes('stage=chr-import') && error.message.includes(fingerprint)
            && error.message.includes('a'.repeat(64)));
    assert.equal(get('/certificate')[0].trusted, 'no');
    assert.equal(get('/file').length, 0);
    assert.ok(!calls.some(call => call[0] === 'PATCH' && call[1].startsWith('/certificate/')));
});
