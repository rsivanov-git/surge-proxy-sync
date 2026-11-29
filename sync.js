// Install locally; never distribute a copy containing real credentials.
// Edit this private local copy on each device. Never publish real credentials.
const CONFIG = Object.freeze({
    role: 'subscriber', // 'publisher' or 'subscriber'
    gist: 'REPLACE_GIST_ID',
    channel: 'REPLACE_RANDOM_CHANNEL',
    key: 'REPLACE_BASE64_KEY',
    token: '', // GitHub token: publisher only; leave empty on subscribers
});

const enc = new TextEncoder();

const b64 = a => btoa(Array.from(new Uint8Array(a), x => String.fromCharCode(x)).join(''));

const un64 = s => Uint8Array.from(atob(s), x => x.charCodeAt(0));

function check(ok, code) {
    if (!ok) {
        throw new Error(code);
    }
}

function validate(s, c) {
    check(typeof s === 'string' && enc.encode(s).length < 400000, 'invalid-size');
    check(s.split(/\r?\n/).includes('# family-sync:' + c.channel), 'wrong-profile-marker');
    check(!/^\s*\[.+\]\s*$/m.test(s) && !/^\s*#!include\b/m.test(s), 'unexpected-directive');
    check(!/<masked>/.test(s), 'masked-content');
    check(s.split(/\r?\n/).some(x => /^\s*[^#;\s][^=]*=/.test(x)), 'empty-proxy-section');
}

const VERSION_PREFIX = '# family-sync-version:';

function parseVersion(content) {
    const lines = content.split(/\r?\n/);
    const markers = lines.filter(line => line.startsWith(VERSION_PREFIX));
    check(markers.length === 1, 'missing-or-duplicate-version');

    const value = markers[0].slice(VERSION_PREFIX.length);
    const version = Number(value);
    check(/^(0|[1-9][0-9]*)$/.test(value) && Number.isSafeInteger(version), 'invalid-version');

    return {
        version,
        content: lines.filter(line => !line.startsWith(VERSION_PREFIX)).join('\n')
    };
}

function withVersion(content, version) {
    check(Number.isSafeInteger(version) && version >= 0, 'invalid-version');
    return VERSION_PREFIX + version + '\n' + content;
}

function publicationDecision(local, remote) {
    if (!remote) {
        check(local.version === 0, 'remote-reset-or-invalid-bootstrap');
        return 'publish';
    }

    if (local.hash === remote.hash) {
        check(local.version <= remote.seq, 'local-version-ahead');
        return 'reconcile';
    }

    check(local.version === remote.seq, local.version < remote.seq ? 'stale-local-version' : 'local-version-ahead');
    return 'publish';
}

async function key(c) {
    const raw = un64(c.key);
    check(raw.length === 32, 'invalid-key');
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

function aad(c) {
    return enc.encode('surge-family-sync/v1/' + c.gist + '/' + c.channel);
}

async function seal(s, c, seq) {
    validate(s, c);

    const iv = crypto.getRandomValues(new Uint8Array(12));

    const bytes = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(c) }, await key(c), enc.encode(JSON.stringify({ seq, content: s, hash: await digest(s) })));
    return JSON.stringify({ v: 1, iv: b64(iv), data: b64(bytes) });
}

async function unseal(raw, c) {
    check(typeof raw === 'string' && raw.length < 800000, 'invalid-envelope');

    const e = JSON.parse(raw);
    check(e.v === 1 && un64(e.iv).length === 12, 'invalid-envelope');

    const bytes = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un64(e.iv), additionalData: aad(c) }, await key(c), un64(e.data));

    const p = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    check(Number.isSafeInteger(p.seq) && p.seq > 0, 'invalid-sequence');
    validate(p.content, c);
    check(typeof p.hash === 'string', 'legacy-payload-migration-required');
    check(p.hash === await digest(p.content), 'invalid-content-hash');
    check(!p.content.split(/\r?\n/).some(line => line.startsWith(VERSION_PREFIX)), 'unexpected-version-marker');
    return p;
}

async function digest(s) {
    return b64(await crypto.subtle.digest('SHA-256', enc.encode(s)));
}

function api(method, body) {
    return new Promise((resolve, reject) => $httpAPI(method, '/v1/profiles/section', body, r => r && !r.error ? resolve(r) : reject(new Error('surge-api-failed'))));
}

async function section(c) {
    const r = await api('GET', { name: 'Proxy' });
    check(typeof r.revision === 'string' && r.revision, 'missing-revision');
    validate(r.content, c);
    return r;
}

function store(k, v) {
    check($persistentStore.write(JSON.stringify(v), k), 'storage-failed');
}

function read(k) {
    return JSON.parse($persistentStore.read(k) || 'null');
}

function http(method, c, body) {
    return new Promise((resolve, reject) => {
        const headers = {
            'Accept': 'application/vnd.github+json',
            'User-Agent': 'Surge-Family-Sync',
            'X-GitHub-Api-Version': '2022-11-28',
            'Cache-Control': 'no-cache'
        };

        if (c.role === 'publisher')
            headers.Authorization = 'Bearer ' + c.token;
        if (body)
            headers['Content-Type'] = 'application/json';
        $httpClient[method]({
            url: 'https://api.github.com/gists/' + c.gist,
            headers,
            body: body ? JSON.stringify(body) : undefined,
            timeout: 20,
            'auto-redirect': false
        }, (err, r, data) => {
            if (err || !r || r.status !== 200)
                return reject(new Error('github-request-failed'));
            try {
                resolve(JSON.parse(data));
            }
            catch {
                reject(new Error('github-invalid-json'));
            }
        });
    });
}

async function remote(c) {
    const g = await http('get', c);
    const f = g.files?.['proxies.enc.json'];
    check(f && !f.truncated && typeof f.content === 'string', 'gist-file-unavailable');
    return f.content.trim() === 'UNINITIALIZED' ? null : await unseal(f.content, c);
}

async function assertLocalUnchanged(c, original) {
    const latest = await section(c);
    check(latest.revision === original.revision && latest.content === original.content, 'local-changed');
    return latest;
}

async function applyVersion(c, original, content, version) {
    const parsed = parseVersion(original.content);
    if (parsed.version === version && parsed.content === content) {
        return;
    }

    const latest = await assertLocalUnchanged(c, original);
    await api('POST', {
        name: 'Proxy',
        content: withVersion(content, version),
        revision: latest.revision
    });

    const applied = parseVersion((await section(c)).content);
    check(applied.version === version && applied.content === content, 'apply-not-verified');
}

function sameRemote(a, b) {
    return (!a && !b) || (!!a && !!b && a.seq === b.seq && a.hash === b.hash);
}

async function sync(c) {
    check(c && ['publisher', 'subscriber'].includes(c.role) && /^[a-f0-9]{20,64}$/i.test(c.gist) && /^[a-zA-Z0-9_-]{8,80}$/.test(c.channel), 'invalid-config');
    check(!c.channel.startsWith('REPLACE') && un64(c.key).length === 32, 'invalid-key-or-channel');
    check(c.role !== 'publisher' || typeof c.token === 'string' && c.token.length > 0 && !c.token.startsWith('REPLACE'), 'missing-token');

    // New namespace: v0.4 hashes included the entire section.
    const stateKey = 'family-sync.v05.state.' + c.gist + '.' + c.channel + '.' + c.role;
    const state = read(stateKey) || { seq: 0 };
    const original = await section(c);
    const local = parseVersion(original.content);
    local.hash = await digest(local.content);
    const r = await remote(c);

    if (r) {
        check(r.seq >= state.seq, 'rollback-detected');
        if (r.seq === state.seq && state.hash) {
            check(r.hash === state.hash, 'sequence-conflict');
        }
    } else {
        check(!state.seq, 'remote-reset');
    }

    if (c.role === 'publisher') {
        const decision = publicationDecision(local, r);
        if (decision === 'reconcile') {
            await applyVersion(c, original, local.content, r.seq);
            store(stateKey, { seq: r.seq, hash: r.hash });
            return local.version === r.seq ? 'unchanged' : 'version-reconciled';
        }

        const seq = (r?.seq || 0) + 1;
        check(Number.isSafeInteger(seq), 'sequence-overflow');
        const payload = await seal(local.content, c, seq);

        // Best effort only: Gist PATCH does not provide documented CAS.
        check(sameRemote(r, await remote(c)), 'remote-changed');
        await assertLocalUnchanged(c, original);
        await http('patch', c, { files: { 'proxies.enc.json': { content: payload } } });

        const published = await remote(c);
        check(sameRemote(published, { seq, hash: local.hash }), 'publication-conflict');
        store(stateKey, { seq, hash: local.hash });
        await applyVersion(c, original, local.content, seq);
        return 'published';
    }

    check(r, 'not-initialized');
    check(r.seq >= local.version, 'rollback-detected');
    if (r.seq === local.version && local.version > 0) {
        check(r.hash === local.hash, 'sequence-conflict');
    }

    await applyVersion(c, original, r.content, r.seq);
    store(stateKey, { seq: r.seq, hash: r.hash });
    return local.version === r.seq && local.hash === r.hash ? 'unchanged' : 'applied';
}

async function main() {
    let lock, owner;
    try {
        const c = CONFIG;
        lock = 'family-sync.lock';
        owner = b64(crypto.getRandomValues(new Uint8Array(16)));

        const old = read(lock);
        if (old && old.until > Date.now())
            return;
        store(lock, { owner, until: Date.now() + 90000 });
        if (read(lock)?.owner !== owner)
            return;
        console.log('Family Sync: ' + await sync(c));
    }
    catch (error) {
        const codes = ['stale-local-version', 'local-version-ahead', 'remote-changed',
            'publication-conflict', 'missing-or-duplicate-version', 'invalid-version',
            'legacy-payload-migration-required', 'local-changed', 'sequence-conflict',
            'rollback-detected', 'remote-reset-or-invalid-bootstrap'];
        const code = codes.includes(error?.message) ? error.message : 'sync-error';
        const message = code + ': Check configuration, iCloud and Gist; retry manually.';

        console.log('Family Sync failed; ' + message);
        $notification.post('Family Sync', 'Synchronization failed', message);
    }
    finally {
        if (lock && owner && read(lock)?.owner === owner)
            $persistentStore.write(null, lock);
        $done();
    }
}

if (typeof module !== 'undefined' && module.exports)
    module.exports = { seal, unseal, validate, digest, sync, parseVersion, withVersion, publicationDecision };
else
    main();
