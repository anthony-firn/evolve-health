// The crypto primitives every record, share and grant goes through, and the account key.
// Each check pairs a round trip with the ways it must fail: wrong key, wrong context, changed bytes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { aesKey, seal, open, DecryptError, pad, unpad, generateSigning, importSigner, sign, verify, generateBox, importBoxKey, boxFor, unbox } from '../web/src/lib/crypto.mjs';
import { createAccount, unlock } from '../web/src/core/account.mjs';
import { b64url, fromB64url, utf8, fromUtf8, randomBytes } from '../web/src/lib/bytes.mjs';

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

test('X25519 key wrapping opens only for the recipient and only in the same context', async () => {
  const alice = await generateBox();
  const mallory = await generateBox();
  const box = await boxFor(alice.pub, utf8('profile key'), 'grant|space-1|alice');
  const aliceKey = await importBoxKey(alice.pkcs8);
  assert.equal(fromUtf8(await unbox(aliceKey, alice.pub, box, 'grant|space-1|alice')), 'profile key');
  await assert.rejects(unbox(aliceKey, alice.pub, box, 'grant|space-2|alice'), DecryptError);
  await assert.rejects(unbox(await importBoxKey(mallory.pkcs8), mallory.pub, box, 'grant|space-1|alice'), DecryptError);
  for (const part of ['e', 'c']) {
    const bytes = fromB64url(box[part]); bytes[bytes.length - 1] ^= 1;
    await assert.rejects(unbox(aliceKey, alice.pub, { ...box, [part]: b64url(bytes) }, 'grant|space-1|alice'), DecryptError, part);
  }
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
  const { record } = await createAccount({ passphrase });
  const { salt, ...params } = record.kdf;
  assert.deepEqual(params, { alg: 'argon2id', m: 65536, t: 3, p: 1 }, '64 MiB, 3 passes');
  assert.equal(fromB64url(salt).length, 16);
  assert.equal(fromB64url(record.secretKey).length, 16);
  assert.equal((await unlock(record, passphrase)).acct, record.acct);
  await assert.rejects(unlock({ ...record, secretKey: b64url(randomBytes(16)) }, passphrase), DecryptError);
});
