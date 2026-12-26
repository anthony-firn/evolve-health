// Who may open a profile. Each profile ("space") has a membership document signed by its owner,
// or by a manager the owner certified. Storage nodes enforce it (only members can read, only
// helpers and above can write) and clients verify it, so a node cannot add itself as a member.
//
// The document also carries each member's copy of the profile keys, wrapped to that member's
// X25519 and ML-KEM-1024 keys together: the node stores the wrapped copies but can open none of them.
import { b64url, fromB64url, canonicalJSON, utf8, fromUtf8, randomBytes } from '../lib/bytes.mjs';
import { sign, verify, boxFor, unbox, accountIdFor, aesKey, seal, open, sha256 } from '../lib/crypto.mjs';
import { mlkemPublicKeyOk } from '../lib/mlkem.mjs';

export const ROLES = { viewer: 1, contributor: 2, manager: 3, owner: 4 };
export const ROLE_INFO = {
  owner: { label: 'Owner', blurb: 'Full control' },
  manager: { label: 'Manager', blurb: 'Can view, add, share and invite helpers' },
  contributor: { label: 'Helper', blurb: 'Can view and add records, like notes from an appointment' },
  viewer: { label: 'Viewer', blurb: 'Can view records only' },
};

const unsigned = (doc) => { const { sig, ...rest } = doc; return canonicalJSON(rest); };
const certText = (space, m) => `EHmgr1|${space}|${m.acct}|${m.signPub}`;

/** What an account signs to publish its ML-KEM-1024 public key (`kemSig`). */
export const kemText = (acct, kemPub) => `EHkem1|${acct}|${kemPub}`;
const KEM_PUB = /^[A-Za-z0-9_-]{2091}$/; // 1,568 bytes
const SIG = /^[A-Za-z0-9_-]{86}$/; // Ed25519: 64 bytes
/** True when `kemPub` is an ML-KEM-1024 public key that passes the FIPS 203 encapsulation key check. */
export const kemPubOk = (kemPub) => typeof kemPub === 'string' && KEM_PUB.test(kemPub) && mlkemPublicKeyOk(fromB64url(kemPub));
/** True when `kemPub` is a valid ML-KEM-1024 public key signed by the account `acct` with key `signPub`. */
export async function validKem(acct, signPub, kemPub, kemSig) {
  return kemPubOk(kemPub) && typeof kemSig === 'string' && SIG.test(kemSig) && verify(signPub, kemSig, kemText(acct, kemPub));
}

/**
 * `grantsV: 2` in a membership document: every grant in it is hybrid (v2). Set by the key upgrade (and on
 * profiles created since), never removed or lowered, and checked by clients and nodes, so an app from before
 * hybrid wrapping cannot add a v1 grant again: its change is refused with a message to update the app.
 */
export const GRANTS_V = 2;
/**
 * checkMembership's answer for a v1 grant in a document marked `grantsV: 2`: an app from before hybrid wrapping
 * wrote it through a node from before 0.3.0 (newer nodes refuse it). It may hold the current key (see
 * Vault.syncMembership).
 */
export const V1_GRANT_AFTER_UPGRADE = 'grant from before hybrid wrapping: update Evolve Health to change this profile';

/**
 * `keyCheck` in a membership document, "<epoch>.<fingerprint>": a public fingerprint of one epoch's profile key,
 * set when the profile is made and at every key rotation. Where a device holds more than one key for the
 * document's epoch (two devices that each made one, on nodes that split), it names the one to write with.
 * Reveals nothing about the 256-bit key. An app from before keyCheck keeps the field through its own rotation,
 * so one naming an earlier epoch than the document's says nothing about the current key.
 */
export const epochKeyCheck = async (space, epoch, key) => `${epoch}.${b64url(await sha256(utf8(`EHkey1|${space}|${epoch}|${key}`)))}`;
/** True when `doc.keyCheck` is for the document's current epoch. */
export const keyCheckCurrent = (doc) => typeof doc?.keyCheck === 'string' && Number(doc.keyCheck.split('.')[0]) === doc.epoch;
const KEY_CHECK = /^[1-9][0-9]{0,15}\.[A-Za-z0-9_-]{43}$/;

/**
 * The profile's home node: the one node whose acceptance makes a membership change take effect, and which takes
 * a change only on top of the document it holds, so two devices cannot both change it (Vault.publishOrThrow).
 * Named by `home` in the document (set when the profile is made, changed only by the owner); for documents
 * without it, the lowest node address, which every device works out the same way.
 */
export const homeOf = (doc) => doc?.home ?? [...(doc?.nodes || [])].sort()[0] ?? null;

export const memberOf = (doc, acct) => doc?.members?.find((m) => m.acct === acct) || null;
export const roleOf = (doc, acct) => memberOf(doc, acct)?.role || null;
export const can = (doc, acct, role) => (ROLES[roleOf(doc, acct)] || 0) >= ROLES[role];

export async function signMembership(session, doc) {
  const out = { ...doc, signer: session.acct, updatedAt: Date.now() };
  delete out.sig;
  out.sig = b64url(await sign(session.signer, `EHmem1|${unsigned(out)}`));
  return out;
}

export async function newMembership(session, space, kind, nodes = []) {
  return signMembership(session, {
    v: 1, space, kind, owner: session.acct, version: 1, epoch: 1, nodes, ...(nodes.length ? { home: nodes[0] } : {}), grantsV: GRANTS_V,
    members: [{ acct: session.acct, role: 'owner', signPub: session.signPub, boxPub: session.boxPub, kemPub: session.kemPub, kemSig: session.kemSig, since: Date.now() }],
    former: [], grants: {}, certs: {}, meta: null,
  });
}

async function hasValidCert(doc, member) {
  const owner = memberOf(doc, doc.owner);
  return Boolean(owner && doc.certs?.[member.acct] && await verify(owner.signPub, doc.certs[member.acct], certText(doc.space, member)));
}

/**
 * Returns null when `doc` is acceptable after `previous` (null when this is the first version seen),
 * otherwise a short reason. Used identically by clients and storage nodes.
 */
export async function checkMembership(doc, previous = null) {
  if (!doc || doc.v !== 1 || typeof doc.space !== 'string' || !Array.isArray(doc.members)) return 'malformed';
  if (![doc.version, doc.epoch].every((n) => Number.isSafeInteger(n) && n >= 1)) return 'malformed';
  const owner = doc.members.find((m) => m.acct === doc.owner);
  if (!owner || owner.role !== 'owner' || doc.members.filter((m) => m.role === 'owner').length !== 1) return 'owner missing';
  const seen = new Set();
  for (const m of doc.members) {
    if (!ROLES[m.role] || seen.has(m.acct)) return 'invalid member';
    seen.add(m.acct);
    if (await accountIdFor(fromB64url(m.signPub)) !== m.acct) return 'member key mismatch';
    if ((m.kemPub !== undefined || m.kemSig !== undefined) && !await validKem(m.acct, m.signPub, m.kemPub, m.kemSig)) return 'member key mismatch';
  }
  for (const m of doc.members.filter((x) => x.role === 'manager')) if (!await hasValidCert(doc, m)) return 'manager not certified by owner';
  if (doc.grantsV !== undefined && doc.grantsV !== GRANTS_V) return 'malformed';
  if (doc.keyCheck !== undefined && !(typeof doc.keyCheck === 'string' && KEY_CHECK.test(doc.keyCheck) && Number(doc.keyCheck.split('.')[0]) <= doc.epoch)) return 'malformed';
  if (doc.home !== undefined && !(typeof doc.home === 'string' && Array.isArray(doc.nodes) && doc.nodes.includes(doc.home))) return 'malformed';
  if (doc.homeId !== undefined && !(doc.home !== undefined && typeof doc.homeId === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(doc.homeId))) return 'malformed';
  if (doc.homeMoved !== undefined && !(Number.isSafeInteger(doc.homeMoved) && doc.homeMoved >= 1 && doc.homeMoved <= doc.version)) return 'malformed';
  if (previous) {
    if (previous.space !== doc.space || previous.owner !== doc.owner) return 'ownership changed';
    if (doc.version <= previous.version) return 'not newer';
    if (doc.epoch < previous.epoch) return 'epoch went backwards';
    if (previous.grantsV === GRANTS_V && doc.grantsV !== GRANTS_V) return 'hybrid grants undone: update Evolve Health to change this profile';
  }
  const authority = previous || doc;
  const signer = memberOf(authority, doc.signer);
  if (!signer || (signer.role !== 'owner' && !(signer.role === 'manager' && await hasValidCert(authority, signer)))) return 'signer cannot change members';
  // Only the owner moves the home node, names it by id or stops naming it, and a move records its version
  // (`homeMoved`), so that a document from before it never passes for one (Vault.syncMembership).
  const moved = previous && (homeOf(doc) !== homeOf(previous) || doc.homeMoved !== previous.homeMoved);
  const named = previous && (doc.homeId !== previous.homeId || (doc.home === undefined && previous.home !== undefined)); // or no longer named
  if ((moved || named) && signer.role !== 'owner') return 'only the owner can change the home node';
  if (moved && doc.home !== undefined && !((doc.homeMoved ?? 0) > (previous.homeMoved ?? 0))) return 'home moved back';
  // Seen for the first time (a newcomer): a later version may be signed by a manager, whose
  // authority is the owner's certificate checked above. Version 1 always comes from the owner.
  if (!previous && doc.version === 1 && doc.signer !== doc.owner) return 'first version must come from the owner';
  if (signer.role === 'manager' && previous) {
    // Managers may add or remove helpers and viewers, never change the owner or other managers.
    const managers = (d) => canonicalJSON(d.members.filter((m) => ROLES[m.role] >= ROLES.manager).map((m) => [m.acct, m.role]).sort());
    if (managers(doc) !== managers(previous) || canonicalJSON(doc.certs || {}) !== canonicalJSON(previous.certs || {})) return 'manager changed managers';
  }
  if (!await verify(signer.signPub, doc.sig, `EHmem1|${unsigned(doc)}`)) return 'bad signature';
  // Last, so this answer means everything else about the document verified (see Vault.syncMembership).
  if (doc.grantsV === GRANTS_V && hasV1Grants(doc)) return V1_GRANT_AFTER_UPGRADE;
  return null;
}

/** Owner-only: certify a member as a manager. */
export async function certifyManager(session, doc, member) {
  return b64url(await sign(session.signer, certText(doc.space, member)));
}

const grantContext = (space, acct) => `grant|${space}|${acct}`;

/**
 * Wrap every epoch key of this profile for one member (hybrid, v2). The member needs an ML-KEM key. `otherKeys`
 * ({ epoch: [key] }): further keys for an epoch, from both sides of a split, so records sealed with them open.
 */
export async function grantFor(space, member, keys, otherKeys = {}) {
  const more = Object.keys(otherKeys).length ? { otherKeys } : {};
  return boxFor(member, utf8(JSON.stringify({ space, keys, ...more })), grantContext(space, member.acct));
}

const keyText = (k) => typeof k === 'string' && /^[A-Za-z0-9_-]{43}$/.test(k);
/** This account's keys from its grant, `{ keys, otherKeys }`: hybrid (v2), or X25519 alone (v1) from before hybrid wrapping. */
export async function openGrant(session, doc) {
  const box = doc.grants?.[session.acct];
  if (!box) return null;
  if (doc.grantsV === GRANTS_V && box.v !== 2) throw new Error('A grant from before hybrid wrapping in a profile that has none');
  const grant = JSON.parse(fromUtf8(await unbox(session, box, grantContext(doc.space, session.acct))));
  if (grant.space !== doc.space) throw new Error('Grant is for a different profile');
  const otherKeys = {};
  for (const [epoch, list] of Object.entries(grant.otherKeys || {})) if (Array.isArray(list)) otherKeys[epoch] = list.filter(keyText);
  return { keys: grant.keys, otherKeys };
}

/**
 * Wrap keys for every member with a usable ML-KEM key; the person making the change too when `self` (key
 * rotation: the new key is then also in the document a node accepted, should this device lose it). Members
 * without one (none yet, or one failing the FIPS 203 check) get no grant: they keep the keys they had, and a
 * manager's device grants them the rest once they publish a usable one (Vault.catchUpGrants). No grant is
 * ever written in v1 again.
 */
export async function regrant(doc, keys, actor, { self = false, otherKeys = {} } = {}) {
  const grants = {}; // otherKeys: the same for everyone, or a function of the member's account
  for (const m of doc.members) {
    if ((self || m.acct !== actor) && kemPubOk(m.kemPub)) grants[m.acct] = await grantFor(doc.space, m, keys, typeof otherKeys === 'function' ? otherKeys(m.acct) : otherKeys);
  }
  return grants;
}

/** True while the document still holds a grant from before hybrid wrapping (v1). */
export const hasV1Grants = (doc) => Object.values(doc?.grants || {}).some((g) => g?.v !== 2);

/**
 * True for a shared profile whose current key may have been wrapped in v1 (X25519 alone) at some point: it
 * was shared before hybrid wrapping (it has grants or more than one member; a v1 grant may also have been
 * deleted without a rotation) and has not been through a key rotation since (no `grantsV`). The upgrade
 * replaces the key, so records written afterwards are safe from copies of the old grants.
 */
export const needsKeyUpgrade = (doc) => (doc?.grantsV !== GRANTS_V && (Object.keys(doc?.grants || {}).length > 0 || (doc?.members?.length || 0) > 1))
  || keyExposedAfterUpgrade(doc);
/** A v1 grant in a document marked `grantsV: 2` (see V1_GRANT_AFTER_UPGRADE): the key is replaced without waiting. */
export const keyExposedAfterUpgrade = (doc) => doc?.grantsV === GRANTS_V && hasV1Grants(doc);

export const newEpochKey = () => b64url(randomBytes(32));

/** Display names for members, sealed with the current profile key so nodes never see them. */
export async function sealMeta(doc, keys, meta) {
  const key = await aesKey(fromB64url(keys[doc.epoch]));
  return { epoch: doc.epoch, c: b64url(await seal(key, utf8(JSON.stringify(meta)), `meta|${doc.space}`)) };
}

export async function openMeta(doc, keys) {
  if (!doc.meta || !keys?.[doc.meta.epoch]) return { names: {} };
  try {
    const key = await aesKey(fromB64url(keys[doc.meta.epoch]));
    return JSON.parse(fromUtf8(await open(key, fromB64url(doc.meta.c), `meta|${doc.space}`)));
  } catch {
    return { names: {} };
  }
}
