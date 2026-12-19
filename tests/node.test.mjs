// Storage-node policies: registration, quotas, who may change membership, erasure, request freshness.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import net from 'node:net';
import { format } from 'node:util';
import { createServer } from '../node/server.mjs';
import { createAccount } from '../web/src/core/account.mjs';
import { newMembership } from '../web/src/core/membership.mjs';
import { Vault } from '../web/src/core/vault.mjs';
import { signedString, StorageNode, MemoryKV } from '../web/src/node/core.mjs';
import { FsKV } from '../node/fs-kv.mjs';
import { fetchShare } from '../web/src/core/sync.mjs';
import { sealShare, openShare, pinProof, pinProofHash } from '../web/src/share/package.mjs';
import { sign } from '../web/src/lib/crypto.mjs';
import { b64url, utf8, randomId } from '../web/src/lib/bytes.mjs';

const FAST = { alg: 'argon2id', m: 256, t: 1, p: 1 };
const cleanup = [];
after(async () => { for (const fn of cleanup) await fn(); });

async function node(config = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'eh-node-'));
  const server = createServer({ dataDir: dir, ...config });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  cleanup.push(async () => { server.closeAllConnections(); server.close(); await rm(dir, { recursive: true, force: true }); });
  return { url: `http://127.0.0.1:${server.address().port}`, dir, server };
}

async function person(name) {
  const v = await Vault.open({ memory: true });
  await v.create({ name, passphrase: `${name} long enough passphrase here`, kdf: FAST });
  cleanup.push(() => v.lock());
  return v;
}

test('registration codes gate new accounts', async () => {
  const { url } = await node({ registration: 'code', registrationCodes: ['let-me-in'] });
  const v = await person('Gil');
  await assert.rejects(v.addNode(url).then(() => v.syncAccount(url)), /registration code/);
  const res = await v.client(url).request('PUT', `/v1/accounts/${v.session.acct}`, {
    session: v.session, headers: { 'eh-node-code': 'let-me-in' },
    body: { signPub: v.session.signPub, boxPub: v.session.boxPub, kdf: v.session.record.kdf, header: v.session.record.header, authHash: 'x'.repeat(43) },
  });
  assert.equal(res.ok, true);
});

test('quota is enforced per owner', async () => {
  const { url } = await node({ quotaBytes: 64 * 1024 });
  const v = await person('Hal');
  await v.addNode(url);
  const space = await v.createProfile({ kind: 'person', name: 'Hal' });
  await space.saveFile(new Uint8Array(200000), { name: 'big.bin' });
  await v.syncAll();
  assert.match(v.nodeStatus.get(url).error, /quota/i);
});

test('one bad operation in a batch is skipped; the rest are stored', async () => {
  const { url } = await node();
  const v = await person('Ned');
  await v.addNode(url);
  const space = await v.createProfile({ kind: 'person', name: 'Ned' });
  await v.syncAll();
  await space.put('note', { title: 'fresh' });
  const { lseq, ...env } = (await v.db.getOps(space.id)).at(-1);
  const forged = { ...env, id: 'AAAAAAAAAAAAAAAAAAAAAA', sig: (env.sig[0] === 'A' ? 'B' : 'A') + env.sig.slice(1) };
  const res = await v.client(url).request('POST', `/v1/spaces/${space.id}/ops`, { session: v.session, body: { ops: [forged, null, { ...env, id: 7 }, env] } });
  assert.deepEqual([res.added, res.rejected], [1, 3]);
});

test('a sync asked for while one is running returns after a run that includes what was saved before', async () => {
  const { url } = await node();
  const v = await person('Ora');
  await v.addNode(url);
  // Hold every run at its last step, after it has read which profiles there are.
  let reached, release;
  const atInbox = new Promise((r) => { reached = r; });
  const gate = new Promise((r) => { release = r; });
  const processInbox = v.processInbox.bind(v);
  v.processInbox = async (u) => { reached(); await gate; return processInbox(u); };
  const first = v.syncAll();
  await atInbox;
  const space = await v.createProfile({ kind: 'person', name: 'Ora' });
  const joined = v.syncAll();
  release();
  await joined;
  const onNode = await v.client(url).request('GET', `/v1/spaces/${space.id}`, { session: v.session }); // 404 if the profile is not there
  assert.equal(onNode.seq, (await v.db.getOps(space.id)).length, 'with all its operations');
  await first;
});

test('hosted shares with a PIN: the node checks the PIN and deletes the share after 5 wrong tries', async () => {
  const { url } = await node();
  const v = await person('Pia');
  await v.addNode(url);
  const sealed = await sealShare({ v: 1, kind: 'evolve-health-share', id: 'x', records: [], files: {} }, { pin: '123456' });
  const right = await pinProof(sealed.secret, '123 456');
  const wrong = await pinProof(sealed.secret, '000000');
  const until = Date.now() + 60000;
  await assert.rejects(v.publishShare(url, sealed.bytes, until), /PIN/, 'a PIN share must come with its check');
  const id = await v.publishShare(url, sealed.bytes, until, await pinProofHash(right));
  const status = (code, text = '') => (err) => err.status === code && err.message.includes(text);
  await assert.rejects(fetchShare(url, id), status(401, 'PIN'));
  for (const left of [4, 3, 2, 1]) await assert.rejects(fetchShare(url, id, wrong), status(403, `${left}`));
  const got = await fetchShare(url, id, right);
  assert.equal((await openShare(got.bytes, sealed.secret, '123456')).id, 'x');
  for (let i = 0; i < 4; i++) await assert.rejects(fetchShare(url, id, wrong), status(403), 'the right PIN reset the count');
  await assert.rejects(fetchShare(url, id, wrong), status(410, 'deleted'));
  await assert.rejects(fetchShare(url, id, right), status(404));
  assert.equal((await v.shareLog(url, await v.publishShare(url, (await sealShare({ id: 'y' })).bytes, until))).opens.length, 0);
});

test('PIN shares stored by an older node fail closed with a clear message', async () => {
  const n = new StorageNode({ kv: new MemoryKV() });
  const store = async (id, bytes) => {
    await n.kv.putBytes(`sharedata/${id}`, bytes);
    await n.kv.putJSON(`share/${id}`, { id, creator: 'c', size: bytes.length, createdAt: Date.now(), expiresAt: Date.now() + 60000, opens: [] });
  };
  await store('legacyPinShare0001', (await sealShare({ id: 'p' }, { pin: '111111' })).bytes);
  await store('legacyOpenShare001', (await sealShare({ id: 'o' })).bytes);
  const pinned = await n.handle({ method: 'GET', path: '/v1/shares/legacyPinShare0001' });
  assert.equal(pinned.status, 410);
  assert.match(pinned.json.error, /older version/);
  assert.equal((await n.handle({ method: 'GET', path: '/v1/shares/legacyOpenShare001' })).status, 200);
});

test('quota counts account records and membership documents, and delete does not reset it', async () => {
  const n = new StorageNode({ kv: new MemoryKV(), config: { quotaBytes: 64 * 1024 } });
  const { session: s, record } = await createAccount({ passphrase: 'p', kdf: FAST });
  const call = async (method, path, body) => {
    const bytes = body === undefined ? new Uint8Array() : utf8(JSON.stringify(body));
    const t = Date.now();
    const sig = b64url(await sign(s.signer, await signedString(method, path, t, bytes)));
    return n.handle({ method, path, headers: { authorization: `EH1 acct=${s.acct},t=${t},sig=${sig}` }, body: bytes });
  };
  const account = (extra) => ({ signPub: s.signPub, boxPub: s.boxPub, authHash: 'A'.repeat(43), kdf: record.kdf, header: record.header, ...extra });
  assert.equal((await call('PUT', `/v1/accounts/${s.acct}`, account({ kdf: { junk: 'A'.repeat(1000000) } }))).status, 400);
  assert.equal((await call('PUT', `/v1/accounts/${s.acct}`, account({ boxPub: 'B'.repeat(5000) }))).status, 400);
  assert.equal((await call('PUT', `/v1/accounts/${s.acct}`, account())).status, 201);
  const usage = async () => (await n.kv.getJSON(`account/${s.acct}`)).usage;
  const registered = await usage();
  assert.ok(registered >= record.header.c.length, 'the sealed keyring counts');
  const id = randomId(16);
  assert.equal((await call('PUT', `/v1/spaces/${id}`, await newMembership(s, id, 'person', []))).status, 201);
  assert.ok(await usage() >= registered + 16 * 1024, 'a profile counts its membership, with room to remove people later');
  const op = async () => {
    const env = { v: 1, space: id, id: randomId(16), epoch: 1, author: s.acct, c: 'B'.repeat(20000) };
    env.sig = b64url(await sign(s.signer, `EHop1|${id}|${env.id}|1|${s.acct}|${env.c}`));
    return (await call('POST', `/v1/spaces/${id}/ops`, { ops: [env] })).status;
  };
  assert.deepEqual([await op(), await op(), await op()], [200, 200, 507]);
  const full = await usage();
  assert.equal((await call('DELETE', `/v1/accounts/${s.acct}`)).status, 409, 'profiles must be deleted first');
  assert.equal(await usage(), full);
  assert.ok(full <= 64 * 1024);
});

test('a node refuses a signed change it has already seen; reads may repeat', async () => {
  const n = new StorageNode({ kv: new MemoryKV() });
  const { session: s, record } = await createAccount({ passphrase: 'p', kdf: FAST });
  const signed = async (method, path, body) => {
    const bytes = body === undefined ? new Uint8Array() : utf8(JSON.stringify(body));
    const t = Date.now();
    const sig = b64url(await sign(s.signer, await signedString(method, path, t, bytes)));
    return { method, path, headers: { authorization: `EH1 acct=${s.acct},t=${t},sig=${sig}` }, body: bytes };
  };
  const put = await signed('PUT', `/v1/accounts/${s.acct}`, { signPub: s.signPub, boxPub: s.boxPub, authHash: 'A'.repeat(43), kdf: record.kdf, header: record.header });
  assert.equal((await n.handle(put)).status, 201);
  const again = await n.handle(put);
  assert.equal(again.status, 401);
  assert.match(again.json.error, /already used/);
  const read = await signed('GET', `/v1/accounts/${s.acct}/inbox`);
  assert.deepEqual([(await n.handle(read)).status, (await n.handle(read)).status], [200, 200]);
});

test('nodes advertise the share PIN check, and PIN shares are published only to nodes that do', async () => {
  const { url } = await node();
  const info = await (await fetch(`${url}/v1/info`)).json();
  assert.ok(info.features.includes('share-pin'));
  const v = await person('Hal');
  await v.addNode(url);
  await v.syncAll();
  const { secret, bytes } = await sealShare({ kind: 'evolve-health-share', records: [] }, { pin: '123456' });
  const pinHash = await pinProofHash(await pinProof(secret, '123456'));
  assert.ok(await v.publishShare(url, bytes, Date.now() + 3600000, pinHash));
  const real = v.client.bind(v);
  v.client = (u) => ({ request: (m, p, o) => (m === 'GET' && p === '/v1/info' ? Promise.resolve({ ...info, version: '0.1.0', features: undefined }) : real(u).request(m, p, o)) });
  await assert.rejects(v.publishShare(url, bytes, Date.now() + 3600000, pinHash), /PIN/);
  assert.ok(await v.publishShare(url, (await sealShare({ kind: 'evolve-health-share', records: [] })).bytes, Date.now() + 3600000), 'shares without a PIN still work');
});

/** A StorageNode with one registered account, called directly with signed requests. */
async function direct(config = {}, kv = new MemoryKV()) {
  const n = new StorageNode({ kv, config });
  const { session: s, record } = await createAccount({ passphrase: 'p', kdf: FAST });
  const request = async (method, path, body, headers = {}) => {
    const bytes = body === undefined ? new Uint8Array() : body instanceof Uint8Array ? body : utf8(JSON.stringify(body));
    const t = Date.now();
    const sig = b64url(await sign(s.signer, await signedString(method, path, t, bytes)));
    return { method, path, headers: { authorization: `EH1 acct=${s.acct},t=${t},sig=${sig}`, ...headers }, body: bytes };
  };
  const call = async (...args) => n.handle(await request(...args));
  assert.equal((await call('PUT', `/v1/accounts/${s.acct}`, { signPub: s.signPub, boxPub: s.boxPub, authHash: 'A'.repeat(43), kdf: record.kdf, header: record.header })).status, 201);
  return { n, s, call, request };
}

test('operations are charged for everything stored, and only well-formed envelopes are stored', async () => {
  const { n, s, call } = await direct({ quotaBytes: 64 * 1024 });
  const id = randomId(16);
  assert.equal((await call('PUT', `/v1/spaces/${id}`, await newMembership(s, id, 'person', []))).status, 201);
  const op = async (fields = {}) => {
    const env = { v: 1, space: id, id: randomId(16), epoch: 1, author: s.acct, c: '', ...fields };
    env.sig = b64url(await sign(s.signer, `EHop1|${id}|${env.id}|${env.epoch}|${env.author}|${env.c}`));
    return env;
  };
  const bad = [await op({ v: 'x'.repeat(100000) }), await op({ epoch: 'x'.repeat(100000) }), await op({ epoch: 0 }), await op({ c: '\uffff'.repeat(1000) })];
  assert.deepEqual((await call('POST', `/v1/spaces/${id}/ops`, { ops: bad })).json, { added: 0, rejected: 4, seq: 0 });
  const usage = async () => (await n.kv.getJSON(`account/${s.acct}`)).usage;
  const before = await usage();
  const first = await op({ c: 'AbC-_9' });
  assert.equal((await call('POST', `/v1/spaces/${id}/ops`, { ops: [first] })).status, 200);
  const one = await usage() - before;
  assert.equal(one, utf8(JSON.stringify(first)).length + 128, 'the bytes stored, plus the index');
  assert.ok(one >= 300, `an empty operation still costs what it stores (${one})`);
  const many = await Promise.all(Array.from({ length: 200 }, () => op()));
  assert.equal((await call('POST', `/v1/spaces/${id}/ops`, { ops: many })).status, 507);
});

test('a signature counts once however it is spelled', async () => {
  const { call, request, n } = await direct();
  const id = randomId(16);
  const req = await request('PUT', `/v1/shares/${id}`, (await sealShare({ kind: 'evolve-health-share', records: [] })).bytes, { 'eh-expires': String(Date.now() + 3600000) });
  assert.equal((await n.handle(req)).status, 201);
  assert.equal((await call('DELETE', `/v1/shares/${id}`)).status, 200);
  const sig = /sig=([A-Za-z0-9_-]+)/.exec(req.headers.authorization)[1];
  const ABC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const i = ABC.indexOf(sig.at(-1)), other = ABC[(i & 0b110000) | ((i + 1) & 0b001111)]; // same 64 bytes
  const respelled = { ...req, headers: { ...req.headers, authorization: req.headers.authorization.replace(sig, sig.slice(0, -1) + other) } };
  assert.equal((await n.handle(respelled)).status, 401);
  assert.equal((await call('GET', '/v1/info')).status, 200);
});

test('per-key locks hold however many keys a node has used: quota counters and PIN tries', async () => {
  const { n, s, call } = await direct({}, new FsKV(await mkdtemp(join(tmpdir(), 'eh-locks-'))));
  for (let i = 0; i < 1001; i++) await n.locked(`fill/${i}`, async () => {});
  assert.equal(n.locks.size, 0, 'finished work leaves no lock behind');
  const usage = async () => (await n.kv.getJSON(`account/${s.acct}`)).usage;
  const before = await usage();
  await Promise.all(Array.from({ length: 50 }, () => n.charge(s.acct, 10)));
  assert.equal(await usage(), before + 500, 'no charge is lost');
  const { secret, bytes } = await sealShare({ kind: 'evolve-health-share', records: [] }, { pin: '123456' });
  const id = randomId(16);
  const headers = { 'eh-expires': String(Date.now() + 3600000), 'eh-pin-hash': await pinProofHash(await pinProof(secret, '123456')) };
  assert.equal((await call('PUT', `/v1/shares/${id}`, bytes, headers)).status, 201);
  const pending = [];
  for (let i = 0; i < 200; i++) { // guesses keep arriving while earlier ones are being checked
    pending.push(n.handle({ method: 'GET', path: `/v1/shares/${id}`, headers: { 'eh-share-pin': b64url(crypto.getRandomValues(new Uint8Array(32))) } }));
    if (i % 3 === 2) await new Promise((r) => setTimeout(r, 0));
  }
  const count = {};
  for (const r of await Promise.all(pending)) count[r.status] = (count[r.status] || 0) + 1;
  assert.deepEqual([count[403], count[410]], [4, 1], JSON.stringify(count));
  assert.equal(n.locks.size, 0);
});

test('a malformed signature is refused as unauthenticated, not as a node error', async () => {
  let logged = 0;
  const { n, request } = await direct({ onError: () => { logged++; } });
  const req = await request('DELETE', `/v1/shares/${randomId(16)}`);
  const sig = /sig=([A-Za-z0-9_-]+)/.exec(req.headers.authorization)[1];
  for (const bad of [sig.slice(0, 85), sig.slice(0, 84), `${sig}A`]) {
    const res = await n.handle({ ...req, headers: { authorization: req.headers.authorization.replace(sig, bad) } });
    assert.equal(res.status, 401, `${bad.length} characters`);
  }
  assert.equal(logged, 0);
});

/** Send the headers of a request with a body that never arrives; resolves with the status, or 'waiting'. */
function partialRequest(url, method, path, headers) {
  return new Promise((resolve, reject) => {
    const req = http.request(url + path, { method, headers }, (res) => { res.resume(); resolve(res.statusCode); req.destroy(); });
    req.on('error', (err) => (err.code === 'ECONNRESET' ? null : reject(err)));
    req.write('x');
    setTimeout(() => { resolve('waiting'); req.destroy(); }, 1500);
  });
}

test('request bodies are limited per route before any of it is read', async () => {
  const { url } = await node();
  const mb = (n) => String(n * 1024 * 1024);
  assert.equal(await partialRequest(url, 'PUT', '/v1/shares/abcdefghijklmnop', { 'content-length': mb(100) }), 413);
  assert.equal(await partialRequest(url, 'POST', '/v1/accounts/abcdefghijklmnopqrstuv/inbox', { 'content-length': mb(1) }), 413);
  assert.equal(await partialRequest(url, 'PUT', '/v1/spaces/abcdefghijklmnop/blobs/abc', { 'content-length': mb(2) }), 413);
  assert.equal(await partialRequest(url, 'PUT', '/v1/shares/abcdefghijklmnop', { 'content-length': mb(10) }), 401, 'large uploads need a known account first');
});

/** Send raw bytes on a socket; resolves with the status line of the answer, or 'no answer'. */
function rawRequest(url, bytes) {
  return new Promise((resolve) => {
    const socket = net.connect(Number(new URL(url).port), '127.0.0.1');
    let got = '';
    const done = () => { resolve(got.split('\r\n')[0] || 'no answer'); socket.destroy(); };
    socket.on('data', (d) => { got += d; if (got.includes('\r\n')) done(); });
    socket.on('error', done);
    socket.on('close', done);
    setTimeout(done, 1500);
    socket.write(bytes);
  });
}

test('a request whose URL does not parse gets 400, and the node keeps answering', async () => {
  const { url } = await node({ app: 'web' });
  assert.equal(await rawRequest(url, 'GET //[ HTTP/1.1\r\nHost: node\r\n\r\n'), 'HTTP/1.1 400 Bad Request');
  assert.equal(await rawRequest(url, 'GET /%E0 HTTP/1.1\r\nHost: node\r\n\r\n'), 'HTTP/1.1 400 Bad Request', 'an app path that does not decode');
  assert.equal((await fetch(`${url}/v1/info`)).status, 200);
  assert.equal((await fetch(`${url}/`)).status, 200);
});

test('an upload the client aborts is logged as one line, not as a node error', async () => {
  const { url } = await node();
  const logged = [];
  const original = console.error;
  console.error = (...args) => logged.push(format(...args));
  try {
    assert.equal(await partialRequest(url, 'PUT', '/v1/accounts/abcdefghijklmnopqrstuv', { 'content-length': '1000' }), 'waiting');
    for (let i = 0; i < 100 && !logged.length; i++) await new Promise((r) => setTimeout(r, 20));
  } finally {
    console.error = original;
  }
  assert.deepEqual(logged, ['PUT /v1/accounts aborted by the client']);
});

/** A PUT of `size` bytes (chunked when null) that sends its first byte; `rest(n)` sends n more and ends it, `abort` drops it. */
function upload(url, path, size) {
  const req = http.request(url + path, { method: 'PUT', headers: size === null ? {} : { 'content-length': String(size) } });
  const res = new Promise((resolve, reject) => {
    req.on('response', (r) => { r.resume(); resolve(r); });
    req.on('error', (err) => (['ECONNRESET', 'EPIPE'].includes(err.code) ? resolve(null) : reject(err)));
  });
  req.write('x');
  return { res, rest: (n = size - 1) => req.end('x'.repeat(n)), abort: () => req.destroy() };
}

test('request bodies in flight are limited across uploads; finished, failed and aborted ones free their share', { timeout: 20000 }, async () => {
  const KiB = 1024;
  const { url, server } = await node({ inflightBytes: 300 * KiB });
  const path = '/v1/accounts/abcdefghijklmnopqrstuv'; // registration: read without a known account, up to the limit
  /** Resolves when the node receives its next request, with `done`: resolved once the node is through with it, however it ended. */
  const next = () => new Promise((resolve) => server.once('request', (req, res) => resolve({ done: new Promise((done) => res.once('close', () => setImmediate(done))) })));
  /** Whether an upload of the whole limit is let in, which it is only when nothing else holds a share. */
  const fits = async () => { const u = upload(url, path, 300 * KiB); u.rest(); return (await u.res).statusCode !== 503; };

  const arrived = next();
  const held = upload(url, path, 200 * KiB);
  const a = await arrived;
  const busy = upload(url, path, 200 * KiB);
  const res = await busy.res;
  assert.equal(res.statusCode, 503, 'answered with one byte of its body sent');
  assert.ok(Number(res.headers['retry-after']) > 0);
  busy.abort();
  assert.equal((await fetch(`${url}/v1/info`)).status, 200, 'requests without a body are not held back');
  held.abort();
  await a.done;
  assert.ok(await fits(), 'an aborted upload frees its share');
  assert.ok(await fits(), 'and so does a finished one');

  const arrivedC = next();
  const chunked = upload(url, path, null);
  const c = await arrivedC;
  const small = upload(url, path, 1);
  assert.equal((await small.res).statusCode, 503, 'a body of unknown length counts at its route limit');
  small.abort();
  chunked.rest(300 * KiB); // over the limit: refused while it is read
  await c.done;
  assert.ok(await fits(), 'a failed upload frees its share');
  const big = upload(url, path, 301 * KiB);
  assert.equal((await big.res).statusCode, 413, 'a body over the whole limit could never fit');
  big.abort();
});

test('behind a trusted proxy, rate limits key on the client address it reports', async () => {
  const statuses = async (base, ips) => {
    const out = [];
    for (const ip of ips) out.push((await fetch(`${base}/v1/info`, { headers: { 'x-forwarded-for': `198.51.100.9, ${ip}` } })).status);
    return out;
  };
  const a = '203.0.113.1', b = '203.0.113.2';
  assert.deepEqual(await statuses((await node({ rateLimit: 2, trustProxy: true })).url, [a, a, a, b]), [200, 200, 429, 200]);
  assert.deepEqual(await statuses((await node({ rateLimit: 2 })).url, [a, a, b]), [200, 200, 429], 'off by default: the header is ignored');
});

test('managers can add helpers but not other managers; owners can', async () => {
  const { url } = await node();
  const owner = await person('Ida');
  await owner.addNode(url);
  const profile = await owner.createProfile({ kind: 'person', name: 'Ida' });
  await owner.syncAll();
  const join = async (who, role) => {
    const { code } = await owner.createInvite(profile, { role, label: who.keyring.name });
    await who.acceptInvite(code);
    await owner.syncAll();
    const req = owner.requests().find((r) => r.acct === who.session.acct);
    await owner.approveRequest(req.id);
    await owner.syncAll(); await who.syncAll(); await who.syncAll();
    return who.space(profile.id);
  };
  const mgr = await person('Jo');
  const asManager = await join(mgr, 'manager');
  assert.equal(asManager.role, 'manager');
  await assert.rejects(mgr.createInvite(asManager, { role: 'manager', label: 'x' }), /Only the owner can add managers/);
  const helper = await person('Kai');
  const { code } = await mgr.createInvite(asManager, { role: 'contributor', label: 'Kai' });
  await helper.acceptInvite(code);
  await mgr.syncAll();
  const req = mgr.requests().find((r) => r.acct === helper.session.acct);
  await mgr.approveRequest(req.id);
  await mgr.syncAll(); await helper.syncAll(); await helper.syncAll(); await owner.syncAll();
  assert.equal(helper.space(profile.id)?.role, 'contributor');
  assert.equal(owner.space(profile.id).membership.members.length, 3);
  // A manager forging a manager promotion is rejected by the node.
  const doc = structuredClone(asManager.membership);
  doc.members.find((m) => m.acct === helper.session.acct).role = 'manager';
  await assert.rejects(mgr.updateMembership(asManager, () => doc), /not allowed/);
});

test('owners can erase a profile from the node', async () => {
  const { url, dir } = await node();
  const v = await person('Lu');
  await v.addNode(url);
  const space = await v.createProfile({ kind: 'pet', name: 'Mochi', species: 'Cat' });
  await space.put('note', { title: 'x' });
  await space.saveFile(new Uint8Array([1, 2, 3]));
  await v.syncAll();
  assert.ok((await readdir(join(dir, 'ops'))).includes(space.id));
  await v.removeProfile(space.id);
  for (const area of ['ops', 'opid', 'blob']) assert.deepEqual(await readdir(join(dir, area, space.id)).catch(() => []), []);
  await assert.rejects(v.client(url).request('GET', `/v1/spaces/${space.id}`, { session: v.session }), /Unknown profile/);
});

test('signed requests expire and cannot be moved to another path', async () => {
  const { url } = await node();
  const v = await person('Mo');
  await v.addNode(url);
  const signedAt = async (method, path, t) => `EH1 acct=${v.session.acct},t=${t},sig=${b64url(await sign(v.session.signer, await signedString(method, path, t)))}`;
  const old = Date.now() - 10 * 60000;
  let res = await fetch(`${url}/v1/accounts/${v.session.acct}/inbox`, { headers: { authorization: await signedAt('GET', `/v1/accounts/${v.session.acct}/inbox`, old) } });
  assert.equal(res.status, 401);
  const t = Date.now();
  res = await fetch(`${url}/v1/accounts/${v.session.acct}/header`, { headers: { authorization: await signedAt('GET', `/v1/accounts/${v.session.acct}/inbox`, t) } });
  assert.equal(res.status, 401);
  res = await fetch(`${url}/v1/accounts/${v.session.acct}/inbox`, { headers: { authorization: await signedAt('GET', `/v1/accounts/${v.session.acct}/inbox`, t) } });
  assert.equal(res.status, 200);
  const pre = await fetch(`${url}/v1/info`, { method: 'OPTIONS', headers: { 'access-control-request-private-network': 'true', origin: 'https://www.evolvetech.dev' } });
  assert.equal(pre.headers.get('access-control-allow-private-network'), 'true');
});
