// ML-KEM-1024 (FIPS 203) from the WebAssembly module in crates/argon2-wasm (libcrux-ml-kem). Each call
// runs in a fresh instance whose buffers are zeroed before release; randomness comes from Web Crypto.
import { randomBytes } from './bytes.mjs';
import { wasmModule } from './kdf.mjs';

export const MLKEM = Object.freeze({ seed: 64, publicKey: 1568, privateKey: 3168, ciphertext: 1568, random: 32, shared: 32 });

async function withInstance(fn) {
  const { exports } = await WebAssembly.instantiate(await wasmModule(), {});
  const bufs = [];
  const take = (len) => { const ptr = exports.eh_alloc(len); bufs.push([ptr, len]); return ptr; };
  const put = (bytes, len, what) => {
    if (!(bytes instanceof Uint8Array) || bytes.length !== len) throw new Error(`ML-KEM-1024 ${what} must be ${len} bytes`);
    const ptr = take(len);
    new Uint8Array(exports.memory.buffer, ptr, len).set(bytes);
    return ptr;
  };
  const get = (ptr, len) => new Uint8Array(exports.memory.buffer, ptr, len).slice();
  try {
    return await fn(exports, { take, put, get });
  } finally {
    for (const [ptr, len] of bufs) exports.eh_free(ptr, len);
  }
}

const check = (code, what) => {
  if (code === -2) throw new Error(`Invalid ML-KEM-1024 ${what}`);
  if (code !== 0) throw new Error(`ML-KEM-1024 failed (${code})`);
};

/** ML-KEM.KeyGen_internal(d, z), `seed` = d ‖ z (64 bytes): the key pair is a function of the seed. */
export function mlkemKeyPair(seed) {
  return withInstance((x, { take, put, get }) => {
    const s = put(seed, MLKEM.seed, 'seed'), pk = take(MLKEM.publicKey), sk = take(MLKEM.privateKey);
    check(x.eh_mlkem1024_keypair(s, pk, sk), 'seed');
    return { publicKey: get(pk, MLKEM.publicKey), privateKey: get(sk, MLKEM.privateKey) };
  });
}

/** Encapsulate to `publicKey` (checked as FIPS 203 requires). `m` is only given by known-answer tests. */
export function mlkemEncapsulate(publicKey, m = randomBytes(MLKEM.random)) {
  return withInstance((x, { take, put, get }) => {
    const pk = put(publicKey, MLKEM.publicKey, 'public key'), r = put(m, MLKEM.random, 'randomness');
    const ct = take(MLKEM.ciphertext), ss = take(MLKEM.shared);
    check(x.eh_mlkem1024_encapsulate(pk, r, ct, ss), 'public key');
    return { ciphertext: get(ct, MLKEM.ciphertext), sharedSecret: get(ss, MLKEM.shared) };
  });
}

/** Decapsulate with a 3,168-byte private key, or with the 64-byte seed it came from. */
export function mlkemDecapsulate(privateKeyOrSeed, ciphertext) {
  return withInstance((x, { take, put, get }) => {
    let sk;
    if (privateKeyOrSeed?.length === MLKEM.seed) {
      const s = put(privateKeyOrSeed, MLKEM.seed, 'seed');
      sk = take(MLKEM.privateKey);
      check(x.eh_mlkem1024_keypair(s, take(MLKEM.publicKey), sk), 'seed');
    } else {
      sk = put(privateKeyOrSeed, MLKEM.privateKey, 'private key');
    }
    const ct = put(ciphertext, MLKEM.ciphertext, 'ciphertext'), ss = take(MLKEM.shared);
    check(x.eh_mlkem1024_decapsulate(sk, ct, ss), 'private key');
    return get(ss, MLKEM.shared);
  });
}
