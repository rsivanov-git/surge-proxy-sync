const assert = require('node:assert/strict');

const { seal, unseal, validate, digest, parseVersion, withVersion, publicationDecision } = require('./sync.js');

(async () => {
    const c = { key: Buffer.alloc(32, 7).toString('base64'), gist: 'a'.repeat(32), channel: 'test-channel' };

    const s = '# family-sync:test-channel\nDemo = direct';
    const a = await seal(s, c, 1),
        b = await seal(s, c, 1);
    assert.notEqual(a, b);
    assert.deepEqual(await unseal(a, c), { seq: 1, content: s, hash: await digest(s) });
    await assert.rejects(unseal(a, { ...c, key: Buffer.alloc(32, 8).toString('base64') }));
    await assert.rejects(unseal(a, { ...c, gist: 'b'.repeat(32) }));

    const e = JSON.parse(a);
    let bytes = Buffer.from(e.data, 'base64');
    bytes[0] ^= 1;
    e.data = bytes.toString('base64');
    await assert.rejects(unseal(JSON.stringify(e), c));

    assert.throws(() => validate('Demo = direct', c));

    assert.throws(() => validate(s + '\n[Rule]', c));
    const hash = await digest(s);
    const remote = { seq: 42, hash };
    assert.deepEqual(parseVersion(withVersion(s, 42)), { version: 42, content: s });
    assert.throws(() => parseVersion(s), /missing-or-duplicate-version/);
    assert.throws(() => parseVersion(withVersion(withVersion(s, 42), 43)), /missing-or-duplicate-version/);
    assert.throws(() => parseVersion('# family-sync-version:01\n' + s), /invalid-version/);
    assert.equal(publicationDecision({ version: 42, hash }, remote), 'reconcile');
    assert.equal(publicationDecision({ version: 41, hash }, remote), 'reconcile');
    assert.equal(publicationDecision({ version: 42, hash: 'new' }, remote), 'publish');
    assert.throws(() => publicationDecision({ version: 41, hash: 'new' }, remote), /stale-local-version/);
    assert.throws(() => publicationDecision({ version: 43, hash: 'new' }, remote), /local-version-ahead/);
    assert.equal(publicationDecision({ version: 0, hash }, null), 'publish');
    assert.throws(() => publicationDecision({ version: 1, hash }, null), /remote-reset/);
    console.log('18 checks passed');
})().catch(e => {
    console.error(e);
    process.exitCode = 1;
});
