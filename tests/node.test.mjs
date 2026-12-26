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
import { b64url, fromB64url, utf8, randomId } from '../web/src/lib/bytes.mjs';
import { ACCOUNT_KDF } from '../web/src/lib/kdf.mjs';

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

test('a change sent again within the same millisecond is answered, while a resent request is still refused', async (t) => {
  const { url } = await node({ registration: 'code', registrationCodes: ['let-me-in'] });
  const v = await person('Ivy');
  const sent = [];
  const send = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', (...args) => { sent.push(args); return send(...args); });
  const now = Date.now();
  t.mock.method(Date, 'now', () => now); // the client and the node read one stopped clock
  for (const n of [1, 2, 3]) await assert.rejects(v.syncAccount(url), /registration code/, `try ${n}`);
  const resent = await send(...sent.at(-1));
  assert.equal(resent.status, 401);
  assert.match((await resent.json()).error, /already used/);
});

test('request times count up within a second of the clock, and follow it when it is set back further', async (t) => {
  const v = await person('Jo');
  const times = [];
  t.mock.method(globalThis, 'fetch', async (u, init) => {
    const [, acct, time] = /acct=([\w-]+),t=(\d+),/.exec(init.headers.authorization);
    if (acct === v.session.acct) times.push(Number(time)); // not other tests' vaults syncing meanwhile
    return new Response('{}', { headers: { 'content-type': 'application/json' } });
  });
  let clock = Date.now();
  t.mock.method(Date, 'now', () => clock);
  const del = () => v.client('http://localhost:1').request('DELETE', `/v1/shares/${'a'.repeat(16)}`, { session: v.session });
  await del();
  await del();
  assert.ok(times[1] > times[0], 'the same request twice in one millisecond is signed with two times');
  clock -= 10 * 60000;
  await del();
  assert.equal(times[2], clock, 'not stamped ahead of a clock that was set back');
  clock -= 500;
  await del();
  assert.equal(times[3], times[2] + 1, 'a step back of a second or less keeps counting up');
  times.length = 0;
  for (let i = 0; i < 1100; i++) await del();
  assert.equal(Math.max(...times) - clock, 1001, 'never more than about a second ahead of the clock');
});

test('another account\u2019s requests do not move the times this account stamps its own with', async (t) => {
  const [v, w] = [await person('Ky'), await person('Lu')];
  const times = new Map([[v.session.acct, []], [w.session.acct, []]]);
  t.mock.method(globalThis, 'fetch', async (u, init) => {
    const [, acct, time] = /acct=([\w-]+),t=(\d+),/.exec(init.headers.authorization);
    times.get(acct)?.push(Number(time)); // not other tests' vaults syncing meanwhile
    return new Response('{}', { headers: { 'content-type': 'application/json' } });
  });
  const clock = Date.now();
  t.mock.method(Date, 'now', () => clock);
  const del = (x) => x.client('http://localhost:1').request('DELETE', `/v1/shares/${'a'.repeat(16)}`, { session: x.session });
  for (let i = 0; i < 20; i++) { await del(v); await del(w); }
  for (const [acct, list] of times) {
    assert.deepEqual(list.slice(1).map((time, i) => time - list[i]), Array(19).fill(1), `${acct === v.session.acct ? 'Ky' : 'Lu'} counts up by one`);
  }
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

test('nodes keep accounts\' signed ML-KEM keys and hybrid inbox messages, and say so in /v1/info', async () => {
  const { url } = await node();
  const info = await (await fetch(`${url}/v1/info`)).json();
  assert.equal(info.version, '0.3.0');
  assert.ok(info.features.includes('hybrid-box'));
  const v = await person('Lia');
  await v.addNode(url);
  await v.syncAll();
  const { acct } = v.session;
  const pub = await (await fetch(`${url}/v1/accounts/${acct}/public`)).json();
  assert.equal(pub.kemPub, v.session.kemPub);
  assert.equal(pub.kemSig, v.session.kemSig);
  const rec = v.session.record;
  const put = (body) => v.client(url).request('PUT', `/v1/accounts/${acct}`, { session: v.session, body: { header: { ...rec.header, version: rec.header.version + 1 }, ...body } });
  await assert.rejects(put({ kemPub: 'A'.repeat(43), kemSig: rec.kemSig }), /Bad ML-KEM key/);
  await assert.rejects(put({ kemPub: rec.kemPub }), /Bad ML-KEM key/, 'a key comes with its signature');
  await assert.rejects(put({ kemPub: [rec.kemPub], kemSig: rec.kemSig }), /Bad ML-KEM key/, 'text only: a list of one passes a pattern test');
  await assert.rejects(put({ kemPub: rec.kemPub, kemSig: [rec.kemSig] }), /Bad ML-KEM key/);
  const overQ = fromB64url(rec.kemPub);
  overQ[0] = 0xff; overQ[1] |= 0x0f; // the first coefficient is 4095, not below q = 3329
  await assert.rejects(put({ kemPub: b64url(overQ), kemSig: rec.kemSig }), /Bad ML-KEM key/, 'the FIPS 203 encapsulation key check');
  assert.equal((await (await fetch(`${url}/v1/accounts/${acct}/public`)).json()).kemPub, v.session.kemPub, 'the key is unchanged');
  const header = await v.client(url).request('GET', `/v1/accounts/${acct}/header`, { session: v.session });
  assert.deepEqual([header.kemPub, header.kemSig], [rec.kemPub, rec.kemSig], 'with the sealed keyring, so a new device notices a keyring that lost it');

  // Lia's own background syncs (one is still due from unlocking) read her inbox and drop what they cannot open: held
  // off, so none can take these messages before they are listed.
  v.processInbox = async () => {};
  const post = (body) => fetch(`${url}/v1/accounts/${acct}/inbox`, { method: 'POST', body: JSON.stringify(body) });
  const k = b64url(new Uint8Array(1568));
  const e = b64url(new Uint8Array(32));
  assert.equal((await post({ v: 2, e, k, c: 'c' })).status, 201);
  assert.equal((await post({ e: 'e', c: 'c' })).status, 201, 'X25519 alone, from apps before hybrid wrapping');
  for (const bad of [{ v: 2, e, c: 'c' }, { v: 2, e, k: 'short', c: 'c' }, { v: 3, e, k, c: 'c' }, { e, k, c: 'c' }, { v: 2, e: 'e', k, c: 'c' }, { v: 2, e: [e], k, c: 'c' }]) {
    assert.equal((await post(bad)).status, 400, JSON.stringify(bad).slice(0, 40));
  }
  const { messages } = await v.client(url).request('GET', `/v1/accounts/${acct}/inbox`, { session: v.session });
  assert.deepEqual(messages.map((m) => [m.v, m.k?.length]).sort((a, b) => (a[0] ?? 0) - (b[0] ?? 0)), [[undefined, undefined], [2, 2091]]); // in no set order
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
  return { n, s, record, call, request };
}

test('a node takes key-stretching settings only within the bounds an app opens an account with', async () => {
  const { s, record, call } = await direct();
  const put = (kdf, version) => call('PUT', `/v1/accounts/${s.acct}`, { kdf, header: { ...record.header, version } });
  for (const bad of [{ t: 11 }, { t: 0 }, { t: 1.5 }, { p: 5 }, { p: 0 }, { m: 262145 }, { m: 7 }, { m: 31, p: 4 }, { alg: 'argon2i' }, { salt: 'short' }]) {
    assert.equal((await put({ ...record.kdf, ...bad }, 2)).status, 400, JSON.stringify(bad));
  }
  let version = 1;
  for (const good of [ACCOUNT_KDF, FAST, { alg: 'argon2id', m: 262144, t: 10, p: 4 }, { alg: 'argon2id', m: 32, t: 1, p: 4 }]) {
    assert.equal((await put({ ...good, salt: record.kdf.salt }, ++version)).status, 200, JSON.stringify(good));
  }
});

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

const KiB = 1024, MiB = 1024 * KiB;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** Waits until `fn()` is true. */
async function until(fn, what = 'condition') {
  for (const end = Date.now() + 5000; !fn(); await sleep(5)) if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
}

/**
 * A PUT of `size` bytes (chunked when null) from client address `from` (seen behind a trusted proxy), naming `acct`
 * if given, that sends `first` bytes now; `send(n)` sends more, `end(n)` sends n and ends it, `abort` drops it.
 */
function upload(url, path, size, { from = '203.0.113.1', acct, first = 1 } = {}) {
  const headers = { 'x-forwarded-for': from, ...(size !== null && { 'content-length': String(size) }), ...(acct && { authorization: `EH1 acct=${acct},t=0,sig=x` }) };
  const req = http.request(url + path, { method: 'PUT', headers, agent: false });
  const res = new Promise((resolve, reject) => {
    req.on('response', (r) => { r.resume(); resolve(r); });
    req.on('error', (err) => (['ECONNRESET', 'EPIPE'].includes(err.code) ? resolve(null) : reject(err)));
  });
  req.flushHeaders();
  if (first) req.write('x'.repeat(first));
  return { res, status: async () => (await res)?.statusCode ?? 'reset', send: (n) => req.write('x'.repeat(n)), end: (n) => req.end('x'.repeat(n)), abort: () => req.destroy() };
}

test('body bytes count as they arrive, in total and per client address; finished, failed and aborted uploads free theirs', { timeout: 20000 }, async () => {
  const { url, server } = await node({ inflightBytes: 400 * KiB, trustProxy: true }); // a quarter, 100 KiB, per address
  const path = '/v1/accounts/abcdefghijklmnopqrstuv'; // registration: read without a known account
  const total = () => server.inflight()[''] || 0;
  const ip = (n) => `203.0.113.${n}`;
  const original = console.error;
  console.error = () => {}; // aborted uploads are logged

  try {
    const a = upload(url, path, 60 * KiB, { from: ip(1), first: 50 * KiB });
    await until(() => total() === 50 * KiB, 'the first 50 KiB');
    const a2 = upload(url, path, 60 * KiB, { from: ip(1), first: 0 });
    assert.equal(await a2.status(), 503, 'one address over its quarter: refused before its body is read');
    assert.ok(Number((await a2.res).headers['retry-after']) > 0);
    a2.abort();
    const b = upload(url, path, 60 * KiB, { from: ip(2), first: 0 });
    b.end(60 * KiB);
    assert.equal(await b.status(), 400, 'another address is read and handled (the body is not a keyring)');

    const c = upload(url, path, 90 * KiB, { from: ip(3), acct: 'AAAAAAAAAAAAAAAAAAAAAA', first: 80 * KiB });
    await until(() => total() === 130 * KiB, 'the account upload');
    const d = upload(url, path, 30 * KiB, { from: ip(4), acct: 'AAAAAAAAAAAAAAAAAAAAAA', first: 0 });
    d.end(30 * KiB);
    assert.equal(await d.status(), 400, 'the account another address names is not charged for its bytes');

    const f = upload(url, path, 100 * KiB, { from: ip(5), first: 100 * KiB - 1 });
    const g = upload(url, path, 100 * KiB, { from: ip(6), first: 100 * KiB - 1 });
    await until(() => total() === 330 * KiB - 2, 'two more addresses');
    const h = upload(url, path, 80 * KiB, { from: ip(7), first: 0 });
    assert.equal(await h.status(), 503, 'the total stays within the limit');
    h.abort();
    const i = upload(url, path, null, { from: ip(7), first: 60 * KiB });
    await until(() => total() === 390 * KiB - 2, 'a body of unknown length');
    i.send(20 * KiB);
    assert.equal(await i.status(), 503, 'refused while it is read, once the total would go over');
    await until(() => total() === 330 * KiB - 2, 'the refused upload to free its bytes');
    assert.ok(total() <= 400 * KiB);

    a.abort();
    await until(() => total() === 280 * KiB - 2, 'an aborted upload to free its bytes');
    c.end(10 * KiB);
    assert.equal(await c.status(), 400);
    f.end(1);
    assert.equal(await f.status(), 400);
    assert.equal(total(), 100 * KiB - 1, 'finished uploads free theirs');
    const j = upload(url, path, null, { from: ip(8), first: 50 * KiB });
    await until(() => total() === 150 * KiB - 1, 'a body that will grow too large');
    j.send(60 * KiB);
    assert.equal(await j.status(), 413);
    await until(() => total() === 100 * KiB - 1, 'a failed upload to free its bytes');
    g.abort();
    await until(() => total() === 0, 'the last upload to free its bytes');
    assert.deepEqual(server.inflight(), {});
    const big = upload(url, path, 100 * KiB + 1, { from: ip(9), first: 0 });
    assert.equal(await big.status(), 413, 'a body larger than one client may hold could never fit');
    big.abort();
  } finally {
    console.error = original;
  }
});

test('stalled uploads without a valid signature hold only the bytes they sent; others still upload', { timeout: 30000 }, async () => {
  const { url, server } = await node({ rateLimit: 100000, trustProxy: true }); // 256 MiB in all, 64 MiB per address or account
  const v = await person('Uma');
  await v.addNode(url);
  await v.syncAll();
  const port = Number(new URL(url).port);
  const sockets = [];
  const open = (bytes) => new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1', () => { s.write(bytes); resolve(); });
    s.on('error', () => {});
    sockets.push(s);
  });
  // The three ways a review found to hold the old limit, each sending one byte of its body and then nothing:
  // registrations declaring 3 MiB and a hash list declaring 1 MiB, from no account;
  const stranger = 'Host: x\r\nX-Forwarded-For: 203.0.113.9';
  for (let i = 0; i < 85; i++) await open(`PUT /v1/accounts/AAAAAAAAAAAAAAAAAAAA${String(i).padStart(2, '0')} HTTP/1.1\r\n${stranger}\r\nContent-Length: 3145728\r\n\r\nx`);
  await open(`POST /v1/spaces/x/blobs HTTP/1.1\r\n${stranger}\r\nContent-Length: 1048576\r\n\r\nx`);
  // bodies of unknown length on the 1 MiB route, from no account;
  for (let i = 0; i < 256; i++) await open(`POST /v1/spaces/x/blobs HTTP/1.1\r\n${stranger}\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n`);
  // and 64 MiB shares naming a known account with a bogus signature, from four more addresses.
  for (let i = 0; i < 4; i++) await open(`PUT /v1/shares/AAAAAAAAAAAAAAAAAAAAA${i} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 198.51.100.${i}\r\nAuthorization: EH1 acct=${v.session.acct},t=0,sig=x\r\nContent-Length: 67108864\r\n\r\nx`);
  await until(() => server.inflight()[''] === 85 + 1 + 256 + 4, 'every stalled body to be counted');

  const space = await v.createProfile({ kind: 'person', name: 'Uma' });
  await space.put('note', { title: 'still syncing' });
  await v.syncAll();
  assert.equal(v.nodeStatus.get(url).ok, true, v.nodeStatus.get(url).error);
  assert.ok(await v.publishShare(url, new Uint8Array(8 * MiB), Date.now() + 60000), 'a large upload from the account they name');
  assert.equal(server.inflight()[''], 346, 'what they hold is what they sent');

  const original = console.error;
  console.error = () => {}; // each dropped upload is logged
  try {
    for (const s of sockets) s.destroy();
    await until(() => !server.inflight()[''], 'closed connections to free their bytes');
  } finally {
    console.error = original;
  }
});

test('an upload that names someone else\'s account, with no valid signature, does not hold up that account\'s uploads', { timeout: 20000 }, async () => {
  const { url, server } = await node({ inflightBytes: 8 * MiB, trustProxy: true }); // a quarter is 2 MiB
  const v = await person('Vic');
  await v.addNode(url);
  const space = await v.createProfile({ kind: 'person', name: 'Vic' });
  await v.syncAll();
  assert.equal(v.nodeStatus.get(url).ok, true);
  // From another address: a 2 MiB share naming Vic's account, all but 40 bytes sent, then nothing.
  const s = net.connect(Number(new URL(url).port), '127.0.0.1');
  s.on('error', () => {});
  let answer = '';
  s.on('data', (d) => { answer += d; });
  s.write(`PUT /v1/shares/AAAAAAAAAAAAAAAAAAAAAA HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.66\r\nAuthorization: EH1 acct=${v.session.acct},ts=0,sig=x\r\nContent-Length: ${2 * MiB}\r\n\r\n`);
  s.write(Buffer.alloc(2 * MiB - 40, 97));
  await until(() => server.inflight()[''] === 2 * MiB - 40, 'the stalled share to be counted');
  await space.put('note', { title: 'my new note' });
  await v.syncAll();
  assert.equal(v.nodeStatus.get(url).ok, true, v.nodeStatus.get(url).error);
  assert.equal(answer, '', 'the stalled share is still waiting');
  const original = console.error;
  console.error = () => {}; // the dropped upload is logged
  try {
    s.destroy();
    await until(() => !server.inflight()[''], 'the closed connection to free its bytes');
  } finally {
    console.error = original;
  }
});

test('the node refuses to start with an in-flight limit too small for the largest upload', async () => {
  const { main } = await import('../node/server.mjs');
  assert.throws(() => main(['--inflight-mb', '255']), { message: '--inflight-mb must be at least 256: one client address may hold a quarter of it, and a quarter must fit the largest upload, a 64 MiB share' });
  assert.throws(() => main(['--inflight-mb', 'lots']), /at least 256/);
});

test('a body that stops arriving is dropped after the idle time and frees what it held; a slow one is read', async () => {
  const { url, server } = await node({ bodyIdleMs: 500, trustProxy: true });
  const path = '/v1/accounts/abcdefghijklmnopqrstuv';
  const s = net.connect(Number(new URL(url).port), '127.0.0.1');
  s.on('error', () => {});
  const closed = new Promise((r) => s.on('close', r));
  const t = Date.now();
  s.write(`PUT ${path} HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n${'x'.repeat(10)}`);
  await until(() => server.inflight()[''] === 10, 'the first bytes');
  await Promise.race([closed, sleep(3000).then(() => assert.fail('the stalled connection is still open'))]);
  assert.ok(Date.now() - t >= 450, 'not before the idle time');
  assert.deepEqual(server.inflight(), {});
  const slow = upload(url, path, 6, { first: 1 });
  for (let i = 0; i < 4; i++) { await sleep(150); slow.send(1); }
  await sleep(150);
  slow.end(1);
  assert.equal(await slow.status(), 400, 'read to the end and handled');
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

test('a node clock set back does not lock out addresses the node has already seen', async (t) => {
  const { url } = await node({ rateLimit: 60 });
  let clock = Date.now();
  t.mock.method(Date, 'now', () => clock);
  assert.equal((await fetch(`${url}/v1/info`)).status, 200);
  clock -= 10 * 60000;
  assert.equal((await fetch(`${url}/v1/info`)).status, 200);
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

test('owners can erase a profile from the node, and learn which nodes did not confirm', { timeout: 30000 }, async () => {
  const { url, dir } = await node();
  const v = await person('Lu');
  await v.addNode(url);
  const space = await v.createProfile({ kind: 'pet', name: 'Mochi', species: 'Cat' });
  await space.put('note', { title: 'x' });
  await space.saveFile(new Uint8Array([1, 2, 3]));
  await v.syncAll();
  assert.ok((await readdir(join(dir, 'ops'))).includes(space.id));
  assert.deepEqual(await v.removeProfile(space.id), []);
  for (const area of ['ops', 'opid', 'blob']) assert.deepEqual(await readdir(join(dir, area, space.id)).catch(() => []), []);
  await assert.rejects(v.client(url).request('GET', `/v1/spaces/${space.id}`, { session: v.session }), /Unknown profile/);
  const gone = await node();
  await v.addNode(gone.url);
  const other = await v.createProfile({ kind: 'pet', name: 'Tofu', species: 'Dog' });
  await v.syncAll();
  gone.server.closeAllConnections();
  gone.server.close();
  assert.deepEqual(await v.removeProfile(other.id), [gone.url]);
  // a node that takes the request and never answers does not hold the delete up
  const hung = await node();
  await v.addNode(hung.url);
  const third = await v.createProfile({ kind: 'pet', name: 'Pip', species: 'Bird' });
  await v.syncAll();
  hung.server.removeAllListeners('request');
  hung.server.on('request', () => {});
  const started = Date.now();
  assert.deepEqual(await v.removeProfile(third.id, { wait: 300 }), [gone.url, hung.url]);
  assert.ok(Date.now() - started < 5000);
  assert.equal(v.space(third.id), null);
  hung.server.closeAllConnections();
  hung.server.close();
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
