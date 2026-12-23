// The crypto primitives every record, share and grant goes through, and the account key.
// Each check pairs a round trip with the ways it must fail: wrong key, wrong context, changed bytes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { aesKey, seal, open, DecryptError, pad, unpad, generateSigning, importSigner, sign, verify, generateBox, generateKem, importBoxKey, boxFor, unbox, sha256, hybridKey } from '../web/src/lib/crypto.mjs';
import { MLKEM, mlkemKeyPair, mlkemEncapsulate, mlkemDecapsulate, mlkemPublicKeyOk } from '../web/src/lib/mlkem.mjs';
import { createAccount, unlock } from '../web/src/core/account.mjs';
import { b64url, fromB64url, utf8, fromUtf8, randomBytes, hex } from '../web/src/lib/bytes.mjs';
import { legacyBoxFor } from './legacy-v1.mjs';

const unhex = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));

test('AES-256-GCM: round trip; the key, the context and every byte are checked', async () => {
  const key = await aesKey(randomBytes(32));
  const sealed = await seal(key, 'Penicillin: hives', 'record|a');
  assert.equal(sealed.length, 12 + 17 + 16, 'IV, ciphertext, 128-bit tag');
  assert.equal(fromUtf8(await open(key, sealed, 'record|a')), 'Penicillin: hives');
  assert.notDeepEqual(await seal(key, 'Penicillin: hives', 'record|a'), sealed, 'a fresh IV every time');
  await assert.rejects(open(key, sealed, 'record|b'), DecryptError);
  await assert.rejects(open(await aesKey(randomBytes(32)), sealed, 'record|a'), DecryptError);
  for (let i = 0; i < sealed.length; i++) { // IV, ciphertext, tag
    const bad = sealed.slice(); bad[i] ^= 1;
    await assert.rejects(open(key, bad, 'record|a'), DecryptError, `byte ${i}`);
  }
  await assert.rejects(open(key, sealed.subarray(0, 27), 'record|a'), /truncated/);
});

test('padding: sizes fall into buckets, round trip, and a forged length is refused', () => {
  for (const [len, size] of [[0, 256], [252, 256], [253, 512], [65532, 65536], [65533, 131072]]) {
    const data = new Uint8Array(len).fill(7);
    const padded = pad(data);
    assert.equal(padded.length, size, `${len} bytes`);
    assert.deepEqual(unpad(padded), data);
  }
  const forged = pad(utf8('x'));
  new DataView(forged.buffer).setUint32(0, forged.length - 3); // one past the largest valid length
  assert.throws(() => unpad(forged), /Invalid padding/);
});

test('ML-KEM-1024 in the WebAssembly module matches NIST ACVP known answers', async () => {
  const v = JSON.parse(await readFile(new URL('./mlkem1024-acvp.json', import.meta.url), 'utf8'));
  const digest = async (bytes) => hex(await sha256(bytes));
  for (const t of v.keyGen) {
    const { publicKey, privateKey } = await mlkemKeyPair(unhex(t.d + t.z));
    assert.equal(await digest(publicKey), t.ekSha256, `keyGen ${t.tcId}: ek`);
    assert.equal(await digest(privateKey), t.dkSha256, `keyGen ${t.tcId}: dk`);
  }
  for (const t of v.encapsulation) {
    const { ciphertext, sharedSecret } = await mlkemEncapsulate(unhex(t.ek), unhex(t.m));
    assert.equal(await digest(ciphertext), t.cSha256, `encapsulation ${t.tcId}: c`);
    assert.equal(hex(sharedSecret), t.k.toLowerCase(), `encapsulation ${t.tcId}: k`);
  }
  for (const t of v.decapsulation) { // valid ciphertexts, and modified ones that give the implicit-rejection secret
    assert.equal(hex(await mlkemDecapsulate(unhex(t.dk), unhex(t.c))), t.k.toLowerCase(), `decapsulation ${t.tcId} (${t.reason})`);
  }
  for (const t of v.encapsulationKeyCheck) {
    const run = mlkemEncapsulate(unhex(t.ek));
    if (t.testPassed) await run; else await assert.rejects(run, /Invalid ML-KEM-1024 public key/, `${t.tcId} (${t.reason})`);
  }
  for (const t of v.decapsulationKeyCheck) {
    const run = mlkemDecapsulate(unhex(t.dk), new Uint8Array(MLKEM.ciphertext));
    if (t.testPassed) await run; else await assert.rejects(run, /Invalid ML-KEM-1024 private key/, `${t.tcId} (${t.reason})`);
  }
  assert.equal(v.keyGen.length + v.encapsulation.length + v.decapsulation.length + v.encapsulationKeyCheck.length + v.decapsulationKeyCheck.length, 47);
  await assert.rejects(mlkemKeyPair(new Uint8Array(63)), /must be 64 bytes/);
});

test('the ML-KEM-1024 public key check outside the WebAssembly agrees with ACVP and with libcrux', async () => {
  const v = JSON.parse(await readFile(new URL('./mlkem1024-acvp.json', import.meta.url), 'utf8'));
  for (const t of v.encapsulationKeyCheck) assert.equal(mlkemPublicKeyOk(unhex(t.ek)), t.testPassed, `${t.tcId} (${t.reason})`);
  const { pub } = await generateKem();
  assert.equal(mlkemPublicKeyOk(pub), true);
  const changed = (edit) => { const k = pub.slice(); edit(k); return k; };
  const bad = [
    changed((k) => { k[0] = 0x01; k[1] = (k[1] & 0xf0) | 0x0d; }), // first coefficient = q = 3329
    changed((k) => { k[1535] = 0xff; }), // last coefficient ≥ 4080
    changed((k) => { k[768] = 0xff; k[769] |= 0x0f; }), // one in the middle = 4095
  ];
  for (const k of bad) {
    assert.equal(mlkemPublicKeyOk(k), false);
    await assert.rejects(mlkemEncapsulate(k), /Invalid ML-KEM-1024 public key/, 'libcrux refuses it too');
  }
  const edge = changed((k) => { k[0] = 0x00; k[1] = (k[1] & 0xf0) | 0x0d; k.fill(0xff, 1536); }); // 3328, and any seed bytes
  assert.equal(mlkemPublicKeyOk(edge), true);
  await mlkemEncapsulate(edge);
  for (const k of [pub.slice(0, 1567), new Uint8Array(1569), [...pub], b64url(pub), null]) assert.equal(mlkemPublicKeyOk(k), false);
});

test('the hybrid wrapping key refuses an all-zero X25519 shared secret by itself', async () => {
  const rest = () => [new Uint8Array(MLKEM.ciphertext), randomBytes(32), randomBytes(MLKEM.publicKey), randomBytes(32), 'test'];
  await assert.rejects(hybridKey(randomBytes(32), new Uint8Array(32), ...rest()), DecryptError);
  assert.ok(await hybridKey(randomBytes(32), randomBytes(32), ...rest()), 'any other shared secret gives a key');
});

/** A recipient as an unlocked session holds its keys. */
async function recipient() {
  const box = await generateBox();
  const kem = await generateKem();
  return { boxKey: await importBoxKey(box.pkcs8), boxPub: b64url(box.pub), kemPub: b64url(kem.pub), kemKeys: [{ seed: kem.seed, pub: b64url(kem.pub) }] };
}
const CTX = 'grant|space-1|alice';
const flip = (text, at) => { const bytes = fromB64url(text); bytes[at < 0 ? bytes.length + at : at] ^= 1; return b64url(bytes); };

test('hybrid key wrapping (X25519 + ML-KEM-1024) opens only for the recipient and only in the same context', async () => {
  const alice = await recipient();
  const mallory = await recipient();
  const box = await boxFor(alice, utf8('profile key'), CTX);
  assert.deepEqual(Object.keys(box).sort(), ['c', 'e', 'k', 'v']);
  assert.equal(box.v, 2);
  assert.equal(fromB64url(box.e).length, 32);
  assert.equal(fromB64url(box.k).length, MLKEM.ciphertext);
  assert.equal(fromUtf8(await unbox(alice, box, CTX)), 'profile key');
  assert.notEqual((await boxFor(alice, utf8('profile key'), CTX)).k, box.k, 'fresh randomness every time');
  await assert.rejects(unbox(alice, box, 'grant|space-2|alice'), DecryptError);
  await assert.rejects(unbox(mallory, box, CTX), DecryptError);
  // Both of the recipient's own public keys are bound into the key too.
  await assert.rejects(unbox({ ...alice, boxPub: mallory.boxPub }, box, CTX), DecryptError);
  await assert.rejects(unbox({ ...alice, kemKeys: [{ ...alice.kemKeys[0], pub: mallory.kemPub }] }, box, CTX), DecryptError);
  // Half a key pair is not enough.
  await assert.rejects(unbox({ ...alice, kemKeys: mallory.kemKeys }, box, CTX), DecryptError);
  await assert.rejects(unbox({ ...mallory, kemKeys: alice.kemKeys }, box, CTX), DecryptError);
  // A key pair added on another device at the same time is tried as well.
  assert.equal(fromUtf8(await unbox({ ...alice, kemKeys: [...mallory.kemKeys, ...alice.kemKeys] }, box, CTX)), 'profile key');
  await assert.rejects(boxFor({ boxPub: alice.boxPub }, utf8('x'), CTX), /no ML-KEM key/, 'nothing is written without the ML-KEM half');
});

test('hybrid key wrapping: a changed bit anywhere in the X25519 key, the ML-KEM ciphertext or the AES-GCM part fails', async () => {
  const alice = await recipient();
  const box = await boxFor(alice, utf8('profile key'), CTX);
  for (const part of ['e', 'k', 'c']) {
    const len = fromB64url(box[part]).length;
    for (const at of [0, len >> 1, len - 1]) {
      await assert.rejects(unbox(alice, { ...box, [part]: flip(box[part], at) }, CTX), DecryptError, `${part} byte ${at}`);
    }
  }
  await assert.rejects(unbox(alice, { ...box, e: b64url(new Uint8Array(32)) }, CTX), DecryptError, 'a low-order X25519 key');
  await assert.rejects(unbox(alice, { ...box, k: b64url(fromB64url(box.k).subarray(1)) }, CTX), DecryptError, 'a short ciphertext');
});

test('hybrid key wrapping cannot be downgraded: removing or replacing the ML-KEM half fails, and v1 cannot pass as v2', async () => {
  const alice = await recipient();
  const box = await boxFor(alice, utf8('profile key'), CTX);
  const { k, ...noKem } = box;
  await assert.rejects(unbox(alice, noKem, CTX), DecryptError, 'v2 without its ML-KEM ciphertext');
  const { v, ...unversioned } = noKem;
  await assert.rejects(unbox(alice, unversioned, CTX), DecryptError, 'read as v1, the X25519 half alone does not open it');
  await assert.rejects(unbox(alice, { ...box, v: 1 }, CTX), DecryptError);
  await assert.rejects(unbox(alice, { ...box, v: 3 }, CTX), DecryptError);
  const { v: _, ...noVersion } = box;
  await assert.rejects(unbox(alice, noVersion, CTX), DecryptError, 'a ciphertext without a version is not v1');
  // Someone who replaces the ML-KEM half with an encapsulation of their own knows that shared secret, but not the X25519 one.
  const own = await mlkemEncapsulate(fromB64url(alice.kemPub));
  await assert.rejects(unbox(alice, { ...box, k: b64url(own.ciphertext) }, CTX), DecryptError, 'replaced ML-KEM half');
  const other = await boxFor(alice, utf8('profile key'), CTX);
  await assert.rejects(unbox(alice, { ...box, k: other.k }, CTX), DecryptError, 'ML-KEM half of another box');
  await assert.rejects(unbox(alice, { ...box, e: other.e }, CTX), DecryptError, 'X25519 half of another box');
  // A v1 box (X25519 alone) relabelled as v2 with any ML-KEM ciphertext does not open.
  const old = await legacyBoxFor(alice.boxPub, 'profile key', CTX);
  await assert.rejects(unbox(alice, { v: 2, e: old.e, k: b64url(own.ciphertext), c: old.c }, CTX), DecryptError);
  await assert.rejects(unbox(alice, { ...old, k: b64url(own.ciphertext) }, CTX), DecryptError);
});

test('v1 key wrapping (X25519 alone, from before hybrid wrapping) still opens, only for the recipient and context', async () => {
  const alice = await recipient();
  const mallory = await recipient();
  const old = await legacyBoxFor(alice.boxPub, 'profile key', CTX);
  assert.equal(fromUtf8(await unbox(alice, old, CTX)), 'profile key');
  await assert.rejects(unbox(alice, old, 'grant|space-2|alice'), DecryptError);
  await assert.rejects(unbox(mallory, old, CTX), DecryptError);
  for (const part of ['e', 'c']) await assert.rejects(unbox(alice, { ...old, [part]: flip(old[part], -1) }, CTX), DecryptError, part);
});

test('Ed25519 signatures verify only for the signed bytes and the signer', async () => {
  const a = await generateSigning();
  const b = await generateSigning();
  const sig = await sign(await importSigner(a.pkcs8), 'op|1');
  assert.equal(await verify(b64url(a.pub), b64url(sig), 'op|1'), true); // string form first: verify() caches keys by id
  assert.equal(await verify(a.pub, sig, 'op|1'), true);
  assert.equal(await verify(a.pub, sig, 'op|2'), false);
  assert.equal(await verify(b.pub, sig, 'op|1'), false);
  const bad = sig.slice(); bad[0] ^= 1;
  assert.equal(await verify(a.pub, bad, 'op|1'), false);
});

test('the account key needs both the passphrase and the Secret Key (real Argon2id parameters)', async () => {
  const passphrase = 'velvet harbor cocoa meteor tulip zebra';
  const { record, session } = await createAccount({ passphrase });
  assert.equal(session.keyring.v, 2);
  assert.equal(session.keyring.kems.length, 1, 'new accounts get an ML-KEM-1024 key');
  assert.equal(fromB64url(session.keyring.kems[0].seed).length, 64);
  assert.equal(record.kemPub, session.keyring.kems[0].pub);
  assert.equal(await verify(record.signPub, record.kemSig, `EHkem1|${record.acct}|${record.kemPub}`), true, 'signed by the account');
  const { salt, ...params } = record.kdf;
  assert.deepEqual(params, { alg: 'argon2id', m: 65536, t: 3, p: 1 }, '64 MiB, 3 passes');
  assert.equal(fromB64url(salt).length, 16);
  assert.equal(fromB64url(record.secretKey).length, 16);
  assert.equal((await unlock(record, passphrase)).acct, record.acct);
  await assert.rejects(unlock({ ...record, secretKey: b64url(randomBytes(16)) }, passphrase), DecryptError);
});
