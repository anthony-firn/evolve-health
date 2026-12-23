// WebCrypto wrappers. Everything encrypted by Evolve Health goes through seal()/open() (AES-256-GCM)
// and every write that leaves the device is signed with Ed25519. Keys for other people are wrapped
// with a hybrid of an ephemeral X25519 exchange and ML-KEM-1024 (see boxFor and docs/protocol.md).
import { b64url, fromB64url, concat, utf8, randomBytes } from './bytes.mjs';
import { MLKEM, mlkemKeyPair, mlkemEncapsulate, mlkemDecapsulate } from './mlkem.mjs';

const subtle = globalThis.crypto.subtle;
const asBytes = (data) => (typeof data === 'string' ? utf8(data) : data);

export async function sha256(data) {
  return new Uint8Array(await subtle.digest('SHA-256', asBytes(data)));
}

export async function hkdf(ikm, info, length = 32, salt = new Uint8Array(32)) {
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: asBytes(salt), info: asBytes(info) }, key, length * 8);
  return new Uint8Array(bits);
}

export async function hmac(keyBytes, data) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', key, asBytes(data)));
}

/** Import 32 raw bytes as a non-extractable AES-GCM key. */
export const aesKey = (raw) => subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

export async function seal(key, plaintext, aad = '') {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: asBytes(aad), tagLength: 128 }, key, asBytes(plaintext));
  return concat(iv, new Uint8Array(ct));
}

export async function open(key, sealed, aad = '') {
  if (sealed.length < 28) throw new Error('Encrypted data is truncated');
  try {
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: sealed.subarray(0, 12), additionalData: asBytes(aad), tagLength: 128 },
      key, sealed.subarray(12));
    return new Uint8Array(pt);
  } catch {
    throw new DecryptError();
  }
}

export class DecryptError extends Error {
  constructor() { super('Could not decrypt: wrong key or the data was changed'); this.name = 'DecryptError'; }
}

// Size buckets hide what kind of record an encrypted operation holds from storage nodes.
export function pad(data) {
  const need = data.length + 4;
  let size = 256;
  while (size < need && size < 65536) size *= 2;
  if (size < need) size = Math.ceil(need / 65536) * 65536;
  const out = new Uint8Array(size);
  new DataView(out.buffer).setUint32(0, data.length);
  out.set(data, 4);
  return out;
}

export function unpad(padded) {
  const len = new DataView(padded.buffer, padded.byteOffset, padded.byteLength).getUint32(0);
  if (len > padded.length - 4) throw new Error('Invalid padding');
  return padded.slice(4, 4 + len);
}

// ---- Ed25519 signatures ----

export async function supportsModernCurves() {
  try {
    await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
    await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
    return true;
  } catch {
    return false;
  }
}

export async function generateSigning() {
  const pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  return {
    pkcs8: new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey)),
    pub: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)),
  };
}

export const importSigner = (pkcs8) => subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);

export async function sign(privateKey, data) {
  return new Uint8Array(await subtle.sign({ name: 'Ed25519' }, privateKey, asBytes(data)));
}

const verifyKeys = new Map();
export async function verify(pubRaw, signature, data) {
  try {
    const id = typeof pubRaw === 'string' ? pubRaw : b64url(pubRaw);
    let key = verifyKeys.get(id);
    if (!key) {
      key = await subtle.importKey('raw', typeof pubRaw === 'string' ? fromB64url(pubRaw) : pubRaw, { name: 'Ed25519' }, false, ['verify']);
      if (verifyKeys.size > 512) verifyKeys.clear();
      verifyKeys.set(id, key);
    }
    return await subtle.verify({ name: 'Ed25519' }, key, typeof signature === 'string' ? fromB64url(signature) : signature, asBytes(data));
  } catch {
    return false;
  }
}

// ---- key wrapping: X25519 + ML-KEM-1024 (v2, written), X25519 alone (v1, read only) ----

export async function generateBox() {
  const pair = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return {
    pkcs8: new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey)),
    pub: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)),
  };
}

export const importBoxKey = (pkcs8) => subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, false, ['deriveBits']);

/** A new ML-KEM-1024 key pair, kept as the 64-byte seed it is derived from. */
export async function generateKem() {
  const seed = randomBytes(MLKEM.seed);
  return { seed, pub: (await mlkemKeyPair(seed)).publicKey };
}

const bytesOf = (v) => (typeof v === 'string' ? fromB64url(v) : v);

async function x25519(privateKey, peerPub) {
  const peer = await subtle.importKey('raw', peerPub, { name: 'X25519' }, false, []);
  return new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, privateKey, 256));
}

// v1, kept so profiles shared before hybrid wrapping still open. Nothing writes it any more.
async function boxKeyV1(privateKey, peerPub, epk, rpub, context) {
  const shared = await x25519(privateKey, peerPub);
  return aesKey(await hkdf(shared, `evolve-health/v1/box|${context}`, 32, concat(epk, rpub)));
}

const HYBRID_LABEL = 'evolve-health/v2/hybrid-box';
const boxAad = (context) => `evolve-health/v2/box|${context}`;
/** 4-byte big-endian length, then the bytes. */
function lp(bytes) {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out;
}

/**
 * The v2 wrapping key: HKDF-SHA-256 over both shared secrets, with `info` = the label and a SHA-256 of
 * the context, both ciphertexts and both recipient public keys (hashed: HKDF implementations limit
 * `info` to 1,024 bytes). Changing, removing or swapping either half changes the key, so the AES-GCM
 * tag no longer verifies. Exported for the tests only.
 */
export async function hybridKey(ssM, ssX, ctM, epk, pkM, pkX, context) {
  if (ssX.every((b) => b === 0)) throw new DecryptError(); // a low-order X25519 point
  const ikm = concat(ssM, ssX);
  ssM.fill(0); ssX.fill(0);
  const transcript = await sha256(concat(lp(utf8(context)), lp(ctM), lp(epk), lp(pkM), lp(pkX)));
  const raw = await hkdf(ikm, concat(utf8(HYBRID_LABEL), transcript), 32);
  ikm.fill(0);
  const key = await aesKey(raw);
  raw.fill(0);
  return key;
}

/**
 * Encrypt bytes so only the holder of both private keys behind `recipient` ({ boxPub, kemPub }: X25519
 * and ML-KEM-1024 public keys) can read them. Sent as { v: 2, e: X25519 ephemeral key, k: ML-KEM
 * ciphertext, c: AES-GCM }.
 */
export async function boxFor(recipient, plaintext, context) {
  const pkX = bytesOf(recipient?.boxPub), pkM = bytesOf(recipient?.kemPub);
  if (pkX?.length !== 32) throw new Error('Missing X25519 key');
  if (pkM?.length !== MLKEM.publicKey) throw new Error('This person has no ML-KEM key yet');
  const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const epk = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const ssX = await x25519(eph.privateKey, pkX);
  const { ciphertext: ctM, sharedSecret: ssM } = await mlkemEncapsulate(pkM);
  const key = await hybridKey(ssM, ssX, ctM, epk, pkM, pkX, context);
  return { v: 2, e: b64url(epk), k: b64url(ctM), c: b64url(await seal(key, plaintext, boxAad(context))) };
}

/**
 * Open a box sealed to `me` ({ boxKey, boxPub, kemKeys: [{ seed, pub }] }, as an unlocked session holds
 * them). v2 boxes need both halves; v1 boxes (X25519 alone, no `v` and no `k`) are still read.
 */
export async function unbox(me, box, context) {
  if (box?.v === undefined && box?.k === undefined) {
    const epk = fromB64url(box.e);
    const key = await boxKeyV1(me.boxKey, epk, epk, bytesOf(me.boxPub), context);
    return open(key, fromB64url(box.c), context);
  }
  let epk, ctM, sealed;
  try {
    if (box.v !== 2) throw new Error('unknown version');
    [epk, ctM, sealed] = [fromB64url(box.e), fromB64url(box.k), fromB64url(box.c)];
  } catch { throw new DecryptError(); }
  if (epk.length !== 32 || ctM.length !== MLKEM.ciphertext) throw new DecryptError();
  const pkX = bytesOf(me.boxPub);
  for (const kem of me.kemKeys || []) { // usually one; more after two devices added one at the same time
    let ssX;
    try { ssX = await x25519(me.boxKey, epk); } catch { throw new DecryptError(); }
    const ssM = await mlkemDecapsulate(kem.seed, ctM);
    try {
      return await open(await hybridKey(ssM, ssX, ctM, epk, bytesOf(kem.pub), pkX, context), sealed, boxAad(context));
    } catch (err) {
      if (!(err instanceof DecryptError)) throw err;
    }
  }
  throw new DecryptError();
}

/** Account ids are the first 128 bits of SHA-256 over the Ed25519 public key. */
export async function accountIdFor(signPub) {
  return b64url((await sha256(signPub)).subarray(0, 16));
}

/** A 12-digit code two people can read to each other to confirm no one swapped their keys. */
export async function safetyCode(a, b) {
  const parts = [a, b].map((p) => `${p.acct}:${p.signPub}:${p.boxPub}`).sort();
  const digest = await sha256(parts.join('|'));
  let n = 0n;
  for (const byte of digest.subarray(0, 8)) n = (n << 8n) | BigInt(byte);
  const digits = (n % 10n ** 12n).toString().padStart(12, '0');
  return digits.match(/.{4}/g).join(' ');
}
