// What apps from before hybrid wrapping wrote, rebuilt here so the tests can check that current code
// still reads it. Nothing in web/ writes these formats any more.
import { aesKey, seal, hkdf } from '../web/src/lib/crypto.mjs';
import { saveKeyring } from '../web/src/core/account.mjs';
import { signMembership } from '../web/src/core/membership.mjs';
import { b64url, fromB64url, concat, utf8 } from '../web/src/lib/bytes.mjs';

/** A v1 box: ephemeral X25519, HKDF-SHA-256(salt = epk ‖ pub, info = "evolve-health/v1/box|" + ctx), AES-GCM. */
export async function legacyBoxFor(recipientPub, plaintext, context) {
  const { subtle } = globalThis.crypto;
  const rpub = typeof recipientPub === 'string' ? fromB64url(recipientPub) : recipientPub;
  const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const epk = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const peer = await subtle.importKey('raw', rpub, { name: 'X25519' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, eph.privateKey, 256));
  const key = await aesKey(await hkdf(shared, `evolve-health/v1/box|${context}`, 32, concat(epk, rpub)));
  return { e: b64url(epk), c: b64url(await seal(key, typeof plaintext === 'string' ? utf8(plaintext) : plaintext, context)) };
}

/** A v1 grant of `keys` for `member`, as the membership document carried it. */
export const legacyGrant = (space, member, keys) => legacyBoxFor(member.boxPub, utf8(JSON.stringify({ space, keys })), `grant|${space}|${member.acct}`);

/**
 * Turn an unlocked vault's account into one an app from before ML-KEM made: keyring version 1 without
 * `kems`, and an account record without `kemPub`. Saved to the device, not to any node.
 */
export async function makeV1Account(vault) {
  const { session } = vault;
  const keyring = structuredClone(session.keyring);
  delete keyring.kems;
  keyring.v = 1;
  session.keyring = keyring;
  delete session.record.kemPub;
  delete session.record.kemSig;
  Object.assign(session, { kemKeys: [], kemPub: undefined, kemSig: undefined }); // and it holds no ML-KEM key
  await saveKeyring(session);
  await vault.db.putAccount(session.record);
  return session.record;
}

/** A profile as an app from before hybrid wrapping created it: no `grantsV` (rewritten before any node has it). */
export async function legacyProfile(vault, profile) {
  const space = await vault.createProfile(profile);
  const { grantsV, ...doc } = space.membership;
  space.membership = await signMembership(vault.session, doc);
  await vault.db.setMeta(`membership:${space.id}`, space.membership);
  return space;
}
