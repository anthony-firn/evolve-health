// Accounts ("signing up"). There is no server account: signing up creates three key pairs on this
// device (Ed25519, X25519, ML-KEM-1024) and seals them, with the list of profiles this person can
// open, into a keyring.
//
// The keyring key comes from BOTH the passphrase (Argon2id) and a random 128-bit Secret Key
// printed on the Emergency Kit. A storage node only ever receives the sealed keyring, so it cannot
// guess the passphrase offline without also having the Secret Key.
import { b64url, fromB64url, concat, utf8, fromUtf8, randomBytes, base32, fromBase32, groupCode } from '../lib/bytes.mjs';
import { aesKey, seal, open, hkdf, sha256, sign, generateSigning, generateBox, generateKem, importSigner, importBoxKey, accountIdFor } from '../lib/crypto.mjs';
import { argon2id, checkKdf, ACCOUNT_KDF } from '../lib/kdf.mjs';
import { kemText } from './membership.mjs';

/** Keyring format: 1 had Ed25519 and X25519 keys; 2 adds `kems`, ML-KEM-1024 keys (see migrateKeyring). */
export const KEYRING_VERSION = 2;

export const normalizePassphrase = (p) => p.normalize('NFKC').trim();

async function deriveAccountKey(passphrase, secretKey, kdf, acct) {
  checkKdf(kdf); // every way in: sign-up, unlock, Emergency Kit, backup restore, passphrase change
  const stretched = await argon2id(utf8(normalizePassphrase(passphrase)), fromB64url(kdf.salt), kdf, 32);
  const raw = await hkdf(concat(stretched, secretKey), `evolve-health/v1/account|${acct}`, 32, fromB64url(kdf.salt));
  stretched.fill(0);
  const key = await aesKey(raw);
  raw.fill(0);
  return key;
}

/** Proves to a storage node that this device holds the Secret Key (for fetching the sealed keyring). */
export async function nodeAuthToken(secretKey, acct) {
  return b64url(await hkdf(secretKey, `evolve-health/v1/node-auth|${acct}`));
}
export const nodeAuthHash = async (token) => b64url(await sha256(fromB64url(token)));

const headerAad = (acct, version) => `evolve-health/v1/keyring|${acct}|${version}`;

async function sealKeyringWith(amk, keyring, version) {
  return { version, c: b64url(await seal(amk, utf8(JSON.stringify(keyring)), headerAad(keyring.acct, version))) };
}

/** A new ML-KEM-1024 key for the keyring, signed by the account so others can check it came from it. */
async function newKem(signer, acct) {
  const { seed, pub } = await generateKem();
  const entry = { seed: b64url(seed), pub: b64url(pub), at: Date.now() };
  seed.fill(0);
  entry.sig = b64url(await sign(signer, kemText(acct, entry.pub)));
  return entry;
}

// Oldest first. Every key stays in the keyring (boxes sealed to any of them still open); the oldest is the
// one published, so two devices that each added one settle on the same key once their keyrings merge.
const kemOrder = (a, b) => a.at - b.at || (a.pub < b.pub ? -1 : a.pub > b.pub ? 1 : 0);

/** Point the session (and its account record) at `keyring`, including its ML-KEM keys. */
export function adoptKeyring(session, keyring) {
  session.keyring = keyring;
  const kems = [...(keyring.kems || [])].sort(kemOrder);
  // The seeds as bytes: kept for keys still in the keyring, zeroed for any no longer in it.
  const held = new Map((session.kemKeys || []).map((k) => [k.pub, k.seed]));
  session.kemKeys = kems.map((k) => ({ seed: held.get(k.pub) ?? fromB64url(k.seed), pub: k.pub }));
  for (const [pub, seed] of held) if (!kems.some((k) => k.pub === pub)) seed.fill(0);
  session.kemPub = kems[0]?.pub;
  session.kemSig = kems[0]?.sig;
  if (session.kemPub) Object.assign(session.record, { kemPub: session.kemPub, kemSig: session.kemSig });
  return session;
}

async function sessionFrom(record, keyring, amk) {
  return adoptKeyring({
    acct: record.acct,
    record,
    amk,
    signer: await importSigner(fromB64url(keyring.sign)),
    boxKey: await importBoxKey(fromB64url(keyring.box)),
    signPub: keyring.signPub,
    boxPub: keyring.boxPub,
  }, keyring);
}

/**
 * A version 1 keyring gains an ML-KEM-1024 key pair when it is unlocked, and is sealed again as version 2
 * (header version + 1). Nothing else changes. The caller saves the account record (`session.migrated`).
 */
export async function migrateKeyring(session) {
  session.keyring.kems = [await newKem(session.signer, session.acct)];
  session.keyring.v = KEYRING_VERSION;
  adoptKeyring(session, session.keyring);
  await saveKeyring(session);
  session.migrated = true;
}

export async function createAccount({ passphrase, name = '', kdf = ACCOUNT_KDF, sample = false }) {
  const signing = await generateSigning();
  const box = await generateBox();
  const acct = await accountIdFor(signing.pub);
  const kem = await newKem(await importSigner(signing.pkcs8), acct);
  const secretKey = randomBytes(16);
  const kdfParams = { ...kdf, salt: b64url(randomBytes(16)) };
  const amk = await deriveAccountKey(passphrase, secretKey, kdfParams, acct);
  const keyring = {
    v: KEYRING_VERSION, acct, name,
    sign: b64url(signing.pkcs8), box: b64url(box.pkcs8), kems: [kem],
    signPub: b64url(signing.pub), boxPub: b64url(box.pub),
    nodes: [], spaces: {}, invites: {}, pending: [],
    prefs: { autoLockMinutes: 10 },
    updatedAt: Date.now(),
  };
  signing.pkcs8.fill(0); box.pkcs8.fill(0);
  const record = {
    acct, signPub: keyring.signPub, boxPub: keyring.boxPub, kemPub: kem.pub, kemSig: kem.sig, kdf: kdfParams,
    secretKey: b64url(secretKey), label: name, createdAt: Date.now(), sample,
    header: await sealKeyringWith(amk, keyring, 1),
  };
  return { record, session: await sessionFrom(record, keyring, amk) };
}

/**
 * Account keys for one passphrase, Secret Key and account, each derived once per key-stretching settings: copies of
 * the record from several nodes stretch the passphrase once, and a stretching that failed is not run again.
 */
export function accountKeys(passphrase, secretKey, acct) {
  const made = new Map();
  return (kdf) => {
    const id = JSON.stringify([kdf?.alg, kdf?.m, kdf?.t, kdf?.p, kdf?.salt]);
    if (!made.has(id)) made.set(id, deriveAccountKey(passphrase, secretKey, kdf, acct));
    return made.get(id);
  };
}

/**
 * True when a node's copy of an account record (GET /v1/accounts/:acct/header) has the shape the app reads: public
 * keys, and a sealed keyring with a version and 28 bytes to 2 MiB of base64url, so a malformed one costs no stretching.
 */
export const headerShapeOk = (h) => h !== null && typeof h === 'object' && [h.signPub, h.boxPub].every((k) => typeof k === 'string' && /^[A-Za-z0-9_-]{43}$/.test(k))
  && Number.isSafeInteger(h.header?.version) && h.header.version >= 1 && typeof h.header.c === 'string' && h.header.c.length >= 38
  && h.header.c.length <= 2 * 1024 * 1024 && /^[A-Za-z0-9_-]+$/.test(h.header.c);

/** Throws DecryptError when the passphrase (or Secret Key) is wrong. `keyFor`: from accountKeys, to share across copies. */
export async function unlock(record, passphrase, keyFor = accountKeys(passphrase, fromB64url(record.secretKey), record.acct)) {
  const amk = await keyFor(record.kdf);
  const keyring = JSON.parse(fromUtf8(await open(amk, fromB64url(record.header.c), headerAad(record.acct, record.header.version))));
  if (keyring.acct !== record.acct) throw new Error('This keyring belongs to a different account');
  const session = await sessionFrom(record, keyring, amk);
  // An account that published a key and has none in its keyring lost it (an app version that dropped it when
  // merging keyrings): Vault.recoverKem looks in the keyring a node holds before making another one.
  if (!keyring.kems?.length) {
    if (record.kemPub) session.kemLost = true; else await migrateKeyring(session);
  }
  return session;
}

/** Decrypt a header fetched from a node with an existing unlocked session's key. */
export async function openHeader(session, header) {
  return JSON.parse(fromUtf8(await open(session.amk, fromB64url(header.c), headerAad(session.acct, header.version))));
}

/** Re-seal after the keyring changed. Returns the updated account record (caller persists it). */
export async function saveKeyring(session) {
  session.keyring.updatedAt = Date.now();
  session.record.header = await sealKeyringWith(session.amk, session.keyring, session.record.header.version + 1);
  return session.record;
}

export async function changePassphrase(session, passphrase) {
  const kdf = { ...session.record.kdf, salt: b64url(randomBytes(16)) };
  const amk = await deriveAccountKey(passphrase, fromB64url(session.record.secretKey), kdf, session.acct);
  session.amk = amk;
  session.record.kdf = kdf;
  return saveKeyring(session);
}

/**
 * Requests and invites this account decided (approved, declined, cancelled, or dropped because another device had
 * decided first), as `decided: { id: until }`, so that a merge with a keyring still holding one does not bring it
 * back. Request ids (11 characters) and invite ids (16) never collide. An entry goes once it no longer matters: an
 * invite's at its expiry (replies to it are refused after that), a request's DECIDED_DAYS after the decision
 * (another device that holds it drops it at its next keyring merge; on one away for longer it shows again, and an
 * approval of it is still checked against the profile's document). At most DECIDED_MAX, the latest kept: under
 * 40 KB of a keyring. Keyrings from before it have none, and merge as before.
 */
export const DECIDED_DAYS = 365;
const DECIDED_MAX = 1000;
export function keepDecided(...lists) {
  const out = {}, now = Date.now();
  for (const list of lists) for (const [id, until] of Object.entries(list || {})) if (Number.isSafeInteger(until) && until > (out[id] || 0)) out[id] = until;
  return Object.fromEntries(Object.entries(out).filter(([, until]) => until > now).sort((x, y) => y[1] - x[1]).slice(0, DECIDED_MAX));
}

/**
 * Union of two keyrings, used when two devices changed the account at the same time. `a` is this device's: a
 * profile key is never replaced, so where the two hold different keys for one epoch (two devices that each made
 * one), `a`'s stays the one used (it matches the membership document this device checked) and the other is kept
 * in `otherKeys` for reading records sealed with it.
 */
export function mergeKeyrings(a, b) {
  const newer = a.updatedAt >= b.updatedAt ? a : b;
  const other = newer === a ? b : a; // (comparing the clone to `a` was never true, so a newer local keyring merged with itself)
  const out = structuredClone(newer);
  for (const [id, entry] of Object.entries(other.spaces || {})) {
    const mine = out.spaces[id];
    if (!mine) { out.spaces[id] = structuredClone(entry); continue; }
    const ours = a.spaces[id], theirs = b.spaces[id];
    const keys = { ...ours.keys }; // theirs only for epochs this device has no key for, and never one it set aside
    for (const [epoch, key] of Object.entries(theirs.keys || {})) if (!Object.hasOwn(keys, epoch) && !(ours.otherKeys?.[epoch] || []).includes(key)) keys[epoch] = key;
    const others = {};
    const keep = (epoch, key) => { if (key !== keys[epoch]) others[epoch] = [...new Set([...(others[epoch] || []), key])]; };
    for (const e of [ours, theirs]) {
      for (const [epoch, list] of Object.entries(e.otherKeys || {})) for (const key of list) keep(epoch, key);
      for (const [epoch, key] of Object.entries(e.keys || {})) keep(epoch, key);
    }
    mine.keys = keys;
    if (Object.keys(others).length) mine.otherKeys = others; else delete mine.otherKeys;
    const undone = [...new Map([...(ours.undone || []), ...(theirs.undone || [])].map((u) => [`${u.acct}|${u.removedIn}`, u])).values()]; // see Vault.applyMembership
    if (undone.length) mine.undone = undone; else delete mine.undone;
    if ((entry.version || 0) > (mine.version || 0)) for (const k of ['home', 'homeMoved']) { if (entry[k] !== undefined) mine[k] = entry[k]; else delete mine[k]; } // of the newer pin
    for (const k of ['version', 'epoch']) if (entry[k] > (mine[k] || 0)) mine[k] = entry[k]; // membership pins only move forward
    if (entry.removed && !mine.removed && (entry.removedAt || 0) > (mine.addedAt || 0)) mine.removed = entry.removed;
  }
  const decided = keepDecided(a.decided, b.decided);
  if (Object.keys(decided).length) out.decided = decided; else delete out.decided;
  out.invites = Object.fromEntries(Object.entries({ ...other.invites, ...out.invites }).filter(([id]) => !decided[id]));
  const pending = new Map([...(other.pending || []), ...(out.pending || [])].map((p) => [p.space, p]));
  out.requests = [...new Map([...(other.requests || []), ...(out.requests || [])].map((r) => [r.id, r])).values()].filter((r) => !decided[r.id] && !decided[r.invite]);
  out.pending = [...pending.values()].filter((p) => !out.spaces[p.space]);
  out.nodes = [...new Set([...(out.nodes || []), ...(other.nodes || [])])];
  const kems = new Map([...(other.kems || []), ...(out.kems || [])].map((k) => [k.pub, k]));
  if (kems.size) Object.assign(out, { kems: [...kems.values()].sort(kemOrder), v: Math.max(a.v || 1, b.v || 1, KEYRING_VERSION) });
  return out;
}

// ---- Emergency Kit ----

export const formatSecretKey = (record) => `EH1-${groupCode(base32(fromB64url(record.secretKey)))}`;

export function parseSecretKey(text) {
  return fromBase32(text.trim().replace(/^EH1-?/i, ''), 16);
}

/** The kit link opens the app ready to sign in on a new device. It never contains the passphrase. */
export function kitLink(appUrl, record, nodes = []) {
  const params = new URLSearchParams({ a: record.acct, k: base32(fromB64url(record.secretKey)) });
  if (nodes.length) params.set('n', nodes.join(' '));
  return `${appUrl}#kit?${params}`;
}

/** The most nodes Kit sign-in asks: more than an account uses. A Kit link naming more says so, and the person leaves some out. */
export const KIT_NODES = 8;
export const KIT_NODES_TEXT = `Kit sign-in asks at most ${KIT_NODES} nodes: leave some out.`;

export function parseKit(text) {
  const raw = text.trim();
  const query = raw.includes('#kit?') ? raw.split('#kit?')[1] : raw.startsWith('kit?') ? raw.slice(4) : null;
  if (!query) throw new Error('That is not an Emergency Kit link');
  const params = new URLSearchParams(query);
  const acct = params.get('a');
  const secretKey = fromBase32(params.get('k') || '', 16);
  if (!/^[A-Za-z0-9_-]{22}$/.test(acct || '')) throw new Error('The kit link is missing its account ID');
  return { acct, secretKey: b64url(secretKey), nodes: [...new Set((params.get('n') || '').split(' ').filter(Boolean))] };
}

// ---- Passphrases ----

const WORDS = ('acorn actor adapt agent alarm album alert alley amber ample angle ankle apple apron arena armor arrow aspen atlas attic '
  + 'audio autumn award bacon badge bagel baker bamboo banjo barn basil basket beach beacon bead bench berry bike birch bison '
  + 'blanket blaze bloom blue board bonus boot border brave bread brick bridge brook brush bubble bucket buddy bugle cabin '
  + 'cactus camel camp canal candle canoe canyon carbon cargo carpet castle cedar cello chalk charm cherry chess chimney cider '
  + 'cinema circus citrus clay cliff clock cloud clover coast cobalt cocoa comet coral cotton cousin coyote crane crater crayon '
  + 'creek cricket crown cupcake curtain daisy dance delta denim desert diary dolphin donkey dragon drift drum eagle easel echo '
  + 'elbow ember engine falcon fable feather fence fern ferry fiddle field flint flute focus forest fossil fountain fox frost '
  + 'galaxy garden garnet gecko ginger glacier glove goose grape gravel guitar hammer harbor harvest hazel heron hiking honey '
  + 'hornet igloo island ivory jacket jasmine jelly jigsaw jungle kayak kettle kitten koala ladder lagoon lantern laptop lemon '
  + 'lilac linen lizard lobster locket lotus lumber magnet mango maple marble meadow melon meteor mint mitten mosaic motel '
  + 'mural napkin nectar needle nickel noodle nutmeg oasis ocean olive onion opera orbit orchid otter oyster paddle panda '
  + 'parade parrot pasta peach pebble pecan pepper piano pickle pillow pilot pine planet plum pocket poppy prairie pretzel '
  + 'puzzle quartz quilt rabbit radar radish raft rainbow raven ribbon river robin rocket saddle salmon sandal satin scarf '
  + 'shadow shell silver sketch sled snail sonnet spark spruce squash stable stamp starling summit sunset swan tango teapot '
  + 'thimble thunder tiger timber toast tomato topaz tractor trail tulip tunnel turtle velvet violet voyage waffle walnut '
  + 'walrus willow window winter wizard yarn yogurt zebra zipper').split(' ');

export function suggestPassphrase(words = 6) {
  const out = [];
  while (out.length < words) {
    const b = randomBytes(2);
    const n = b[0] | (b[1] << 8);
    if (n >= 65536 - (65536 % WORDS.length)) continue; // reject to avoid modulo bias
    out.push(WORDS[n % WORDS.length]);
  }
  return out.join('-');
}

const COMMON = new Set(['password', 'password1', 'password123', 'qwerty', 'letmein', 'iloveyou', '123456789', '1234567890', 'welcome', 'monkey', 'dragon', 'football', 'baseball', 'sunshine', 'princess', 'trustno1']);

/** A rough strength estimate in bits; good enough to stop obviously weak choices. */
export function passphraseStrength(passphrase) {
  const p = normalizePassphrase(passphrase);
  if (!p) return { bits: 0, ok: false, hint: 'Choose a passphrase' };
  if (COMMON.has(p.toLowerCase())) return { bits: 5, ok: false, hint: 'That passphrase is one of the most common ones' };
  const words = p.split(/[\s\-_.]+/).filter(Boolean);
  const wordsAllKnown = words.length >= 4 && words.every((w) => WORDS.includes(w.toLowerCase()));
  let pool = 0;
  if (/[a-z]/.test(p)) pool += 26;
  if (/[A-Z]/.test(p)) pool += 26;
  if (/[0-9]/.test(p)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(p)) pool += 20;
  const repeats = p.length - new Set(p).size;
  let bits = Math.max(0, (p.length - repeats / 2) * Math.log2(Math.max(pool, 1)) * 0.55);
  if (wordsAllKnown) bits = words.length * Math.log2(WORDS.length);
  const ok = bits >= 44 && p.length >= 12;
  const hint = ok ? (bits >= 60 ? 'Strong' : 'Good') : p.length < 12 ? 'Use at least 12 characters — a few random words works well' : 'Add another word or two';
  return { bits: Math.round(bits), ok, hint };
}
