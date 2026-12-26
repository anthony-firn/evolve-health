// The app's model: accounts on this device, the unlocked session, its profiles and their sync.
import { b64url, fromB64url, utf8, fromUtf8, randomBytes, randomId, canonicalJSON, equalBytes } from '../lib/bytes.mjs';
import { hmac, boxFor, unbox, sha256, safetyCode, accountIdFor, DecryptError } from '../lib/crypto.mjs';
import {
  createAccount, unlock, accountKeys, headerShapeOk, saveKeyring, openHeader, mergeKeyrings, adoptKeyring, migrateKeyring, nodeAuthToken, nodeAuthHash, changePassphrase,
  keepDecided, DECIDED_DAYS, KIT_NODES,
} from './account.mjs';
import { checkKdf } from '../lib/kdf.mjs';
import { MemoryDB } from './db.mjs';
import { Space, Clock } from './space.mjs';
import {
  newMembership, signMembership, checkMembership, openGrant, grantFor, regrant, certifyManager,
  newEpochKey, sealMeta, openMeta, memberOf, validKem, kemPubOk, needsKeyUpgrade, keyExposedAfterUpgrade, epochKeyCheck, keyCheckCurrent, homeOf, GRANTS_V, V1_GRANT_AFTER_UPGRADE, ROLES,
} from './membership.mjs';
import { NodeClient, NodeError, normalizeNodeUrl, onRelayChange, nodeLabel } from './sync.mjs';

const INVITE_DAYS = 7;
/** The most a node's answer with an account's sealed keyring can take: nodes keep keyrings of up to 2 MiB. */
const HEADER_BYTES = 2 * 1024 * 1024 + 64 * 1024;
/** How long a node is waited for while signing in (Emergency Kit, and recovering a lost ML-KEM key). */
const NODE_WAIT = 15000;
/** How long a device keeps a node's answer about a member's ML-KEM key (and waits to retry the key upgrade). */
const KEM_RETRY_MS = 5 * 60 * 1000;
/** A member's usable ML-KEM key in their entry is replaced by another published one at most this often. */
const KEM_SWAP_MS = 24 * 60 * 60 * 1000;

/** A membership change the profile's home node did not take: nothing changed on this device. `reason`: conflict, refused or unreachable. */
export class MembershipError extends Error {
  constructor(reason, detail) {
    super(reason === 'conflict' ? 'Someone changed who has access at the same moment, so nothing changed here: try again after the next sync.'
      : reason === 'decided' ? 'This request was already decided on another device, so nothing changed here.'
      : reason === 'refused' ? `The profile’s home sync node refused the change, so nothing changed (${detail}).`
        : 'No answer from the profile’s home sync node, so nothing changed here. Changes to who has access wait until it answers; records still sync. If the change reached it, it shows after the next sync.');
    this.reason = reason;
  }
}

/**
 * The keys to hold after taking `doc`, from the ones held ({ keys, otherKeys }) and the ones its grant brings (or
 * null). No key is ever dropped: another key for an epoch goes to `otherKeys`, which only opens records. For the
 * document's epoch, the key to write with is the one its keyCheck names, else the one its grant brings, else the
 * one held; when the keyCheck names a key this device does not have, it has none to write with until it gets it.
 */
async function chooseKeys(held, granted, doc) {
  const { keys, otherKeys: others } = addKeys(held, granted);
  const e = String(doc.epoch);
  const candidates = [...new Set([granted?.keys?.[e], keys[e], ...(others[e] || [])].filter(Boolean))];
  let write = keyCheckCurrent(doc) ? undefined : candidates[0];
  if (keyCheckCurrent(doc)) for (const key of candidates) if (await epochKeyCheck(doc.space, doc.epoch, key) === doc.keyCheck) { write = key; break; }
  return writeWith({ keys, otherKeys: others }, e, write);
}
/** The keys held ({ keys, otherKeys }) with the ones `granted` brings added; another key for an epoch held goes to otherKeys. */
function addKeys(held, granted) {
  const keys = { ...held.keys };
  const others = structuredClone(held.otherKeys || {});
  const keep = (epoch, key) => { if (key !== keys[epoch] && !(others[epoch] || []).includes(key)) others[epoch] = [...(others[epoch] || []), key]; };
  for (const [epoch, list] of Object.entries(granted?.otherKeys || {})) for (const key of list) keep(epoch, key);
  for (const [epoch, key] of Object.entries(granted?.keys || {})) if (Object.hasOwn(keys, epoch)) keep(epoch, key); else keys[epoch] = key;
  return { keys, otherKeys: others };
}
/** Those keys with `write` (or none: undefined) the key to write with for epoch `e`; the key it replaces opens records still. */
function writeWith({ keys, otherKeys: others }, e, write) {
  if (write !== keys[e]) {
    if (keys[e] !== undefined) others[e] = [...(others[e] || []), keys[e]];
    if (write === undefined) delete keys[e]; else keys[e] = write;
  }
  for (const epoch of Object.keys(others)) {
    others[epoch] = [...new Set(others[epoch])].filter((k) => k !== keys[epoch]);
    if (!others[epoch].length) delete others[epoch];
  }
  return { keys, otherKeys: others };
}
const setOtherKeys = (entry, otherKeys) => { if (Object.keys(otherKeys).length) entry.otherKeys = otherKeys; else delete entry.otherKeys; };
/** chooseKeys, kept in the keyring entry; chosen again when the entry's keys changed while choosing (a key replacement). */
async function takeKeys(entry, granted, doc) {
  for (;;) {
    const { keys, otherKeys } = entry;
    const chosen = await chooseKeys(entry, granted, doc);
    if (entry.keys !== keys || entry.otherKeys !== otherKeys) continue;
    entry.keys = chosen.keys;
    setOtherKeys(entry, chosen.otherKeys);
    return chosen;
  }
}
/**
 * A removal this device's side of a split made (version `removedIn`) that `doc` does not have (see
 * applyMembership): it still lists the person, added before that version. Removed again, or added again since,
 * and it no longer counts, wherever the entry comes from (a keyring merge keeps every entry).
 */
const undoneIn = (u, doc) => { const m = memberOf(doc, u.acct); return Boolean(m) && (m.addedIn ?? 0) < u.removedIn; };
/** True when `acct` is such a person: grants to them carry none of this device's other keys. */
const withheld = (entry, doc, acct) => (entry?.undone || []).some((u) => u.acct === acct && undoneIn(u, doc));
/** `entry.undone` after `doc`, with `back` added: only the removals that still count. */
function keepUndone(entry, doc, back = []) {
  const undone = [...new Map([...(entry.undone || []), ...back].map((u) => [`${u.acct}|${u.removedIn}`, u])).values()].filter((u) => undoneIn(u, doc));
  if (undone.length) entry.undone = undone; else delete entry.undone;
}
/** Changes that write grants or members' names need the profile's current key. */
function needKey(space, doc = space.membership) {
  if (!space.rawKeys[doc.epoch]) throw new Error('This device does not have the profile\u2019s current key yet, so it cannot make this change. Try again after the next sync, or on another of your devices.');
}
/** True when two keyrings hold the same things, whatever the order of their lists (a merge that added nothing). */
const byText = (list) => [...(list || [])].map(canonicalJSON).sort();
const sameKeyring = (a, b) => [a, b].map((k) => canonicalJSON({ ...k, updatedAt: 0, ...Object.fromEntries(['nodes', 'kems', 'requests', 'pending'].map((f) => [f, byText(k[f])])) }))
  .reduce((x, y) => x === y);

// The keyring is sealed and versioned, so it remembers each profile's owner and the newest membership
// version and epoch a node has held for it. A document that contradicts them (another owner, another
// profile, an older version or epoch) is refused, so a node cannot swap owners or roll membership back.
// Version and epoch are raised only for documents fetched from or accepted by a node: a pin that names a
// version no node holds would lock every new device out of the profile. The copy stored on this device
// was checked when it was stored, so only its profile and owner are compared.
function unpinned(id, entry, doc, { local = false } = {}) {
  if (doc?.space !== id) return 'wrong profile';
  if (entry.owner && doc.owner !== entry.owner) return 'owner changed';
  if (local) return null;
  if (doc.version < (entry.version || 0)) return 'older version';
  if (doc.epoch < (entry.epoch || 0)) return 'older epoch';
  return null;
}
/** A node that does not know this account (it lost its data, or went back to a backup made before it registered). */
const unknownAccount = (err) => err instanceof NodeError && err.status === 401 && /Unknown account on this node|registered account required/.test(err.message || '');
const ADD_AS_HOME = 'If it is gone for good, use “Add as home node” in Settings › Sync.';
const RELINK_DAY = 86400000;
/** Raise the pins to `doc`, which its home node holds, with its `home` and `homeMoved` (homeDocument); true if anything changed. */
function pin(entry, doc) {
  const text = () => `${entry.owner}|${entry.version}|${entry.epoch}|${entry.home}|${entry.homeMoved}`;
  const before = text();
  entry.owner ||= doc.owner;
  if (doc.version >= (entry.version || 0)) for (const k of ['home', 'homeMoved']) { if (doc[k] !== undefined) entry[k] = doc[k]; else delete entry[k]; }
  entry.version = Math.max(entry.version || 0, doc.version);
  entry.epoch = Math.max(entry.epoch || 0, doc.epoch);
  return text() !== before;
}

/** kemCache entries are per account and node list: another profile's nodes may answer differently. */
const kemCacheKey = (acct, nodes) => `${acct}|${nodes.join(' ')}`;

/** Every node this account uses: its own, its profiles' and its pending invites'. */
const accountNodes = (keyring) => [...new Set([...(keyring.nodes || []), ...Object.values(keyring.spaces || {}).flatMap((e) => e.nodes || []),
  ...(keyring.pending || []).flatMap((p) => p.nodes || [])])];

export class Vault {
  constructor(db) {
    this.db = db;
    this.session = null;
    this.spaces = new Map();
    this.listeners = new Set();
    this.nodeStatus = new Map();
    this.syncing = null;
    this.followUp = null;
    this.timer = null;
    this.relayOff = null;
    this.kemCache = new Map(); // acct and node list (kemCacheKey) -> { at, signPub, kem, invalid }: the nodes' answer about an ML-KEM key
    this.upgradeTried = new Map(); // space id -> when this device last tried the key upgrade by itself
    this.grantRetried = new Map(); // space|version -> when a grant this device could not open last made it merge its keyring
    this.homeLost = new Map(); // space id -> { url, id }: the home node of a profile this account owns has a new id (relinkHome)
    this.homeNamed = new Map(); // space id -> when this device last tried to name the home node by id (nameHome)
    this.registering = new Set(); // nodes this device is registering its account at again
  }

  static async open({ memory = false } = {}) {
    let db;
    if (memory || typeof indexedDB === 'undefined') db = new MemoryDB();
    else { const { IdbDB } = await import('./db.mjs'); db = await IdbDB.open(); }
    const vault = new Vault(db);
    let device = await db.getMeta('device');
    if (!device) { device = randomId(6); await db.setMeta('device', device); }
    vault.clock = new Clock(device);
    return vault;
  }

  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  emit(what = 'change') { for (const fn of this.listeners) fn(what); }

  listAccounts() { return this.db.listAccounts(); }
  get keyring() { return this.session?.keyring; }

  // ---- signing up, unlocking, locking ----

  async create({ name, passphrase, kdf, sample = false }) {
    const { record, session } = await createAccount({ name, passphrase, kdf, sample });
    await this.db.putAccount(record);
    await this.start(session);
    return session;
  }

  async unlock(acct, passphrase) {
    const record = await this.db.getAccount(acct);
    if (!record) throw new Error('No account with that ID on this device');
    const session = await this.readyKem(await unlock(record, passphrase));
    if (session.migrated) await this.db.putAccount(session.record); // the keyring gained its ML-KEM key
    await this.start(session);
    return session;
  }

  /** Every way in (unlock, Emergency Kit, backup): a keyring that lost its ML-KEM key gets it back, or a new one. */
  async readyKem(session, wait) {
    if (session.kemLost) await this.recoverKem(session, wait);
    return session;
  }

  /**
   * This keyring has no ML-KEM key although the account published one (an app version that lost it while
   * merging keyrings): merge the keyring a node holds first, and make a new key only if that has none either.
   */
  async recoverKem(session, wait = NODE_WAIT) {
    for (const url of accountNodes(session.keyring)) {
      try { // a node that has not answered within `wait` ms is passed over
        const remote = await this.client(url).request('GET', `/v1/accounts/${session.acct}/header`, { session, signal: AbortSignal.timeout(wait), maxBytes: HEADER_BYTES });
        adoptKeyring(session, mergeKeyrings(session.keyring, await openHeader(session, remote.header)));
        session.record.header.version = Math.max(session.record.header.version, remote.header.version);
        if (session.kemKeys.length) break;
      } catch { /* the next node */ }
    }
    if (session.kemKeys.length) { await saveKeyring(session); session.migrated = true; } else await migrateKeyring(session);
  }

  /**
   * New device: fetch the sealed keyring with the Emergency Kit, then unlock it with the passphrase. Every node the
   * Kit lists is asked at once (one that has not answered within `wait` ms is passed over), and only the newest
   * keyring is opened, so a node that kept an older one (it was away when membership or the passphrase changed) does
   * not win over one holding the current pins. A node cannot make a keyring look newer: its version is sealed with it
   * (headerAad). When the newest does not open, no older one is tried: the error names the node that holds it, and an
   * older keyring opens only once the person leaves that node out.
   */
  async signInWithKit({ acct, secretKey, nodes }, passphrase, { wait = NODE_WAIT } = {}) {
    if (!nodes.length) throw new Error('Add the address of a node that holds this account');
    if (nodes.length > KIT_NODES) throw new Error(`Kit sign-in asks at most ${KIT_NODES} nodes: leave some out.`);
    const token = await nodeAuthToken(fromB64url(secretKey), acct);
    const keyFor = accountKeys(passphrase, fromB64url(secretKey), acct); // one stretching per settings, across nodes
    const answers = await Promise.allSettled(nodes.map(async (url) => {
      const node = new NodeClient(normalizeNodeUrl(url));
      const h = await node.request('GET', `/v1/accounts/${acct}/header`, { bearer: token, signal: AbortSignal.timeout(wait), maxBytes: HEADER_BYTES });
      // Checked before any stretching: an answer of the wrong shape, or with settings an account is never made with, is no keyring.
      if (!headerShapeOk(h)) throw new Error(`${nodeLabel(node.url)} did not send a keyring`);
      if (await accountIdFor(fromB64url(h.signPub)) !== acct) throw new Error('Node returned a different account');
      checkKdf(h.kdf);
      return { url: node.url, h };
    }));
    const version = ({ h }) => h.header.version;
    const found = answers.filter((a) => a.status === 'fulfilled').map((a) => a.value).sort((x, y) => version(y) - version(x)); // ties: Kit order
    const newest = found.filter((a) => version(a) === version(found[0]));
    let lastError = answers.filter((a) => a.status === 'rejected').pop()?.reason;
    const refused = []; // the nodes whose newest keyring this passphrase does not open
    for (const { url, h } of newest) {
      const record = { acct, signPub: h.signPub, boxPub: h.boxPub, kdf: h.kdf, header: h.header, secretKey, label: '', createdAt: Date.now() };
      // The key the node publishes for this account, so a keyring that lost it is noticed (see readyKem).
      if (await validKem(acct, h.signPub, h.kemPub, h.kemSig).catch(() => false)) Object.assign(record, { kemPub: h.kemPub, kemSig: h.kemSig });
      let session;
      try { session = await unlock(record, passphrase, keyFor); } catch (err) {
        if (err instanceof DecryptError) refused.push(nodeLabel(url)); else lastError = err;
        continue;
      }
      await this.readyKem(session, wait);
      record.label = session.keyring.name || '';
      await this.db.putAccount(record);
      await this.start(session);
      return session;
    }
    if (refused.length && found.length > newest.length) {
      throw new Error(`The newest keyring, on ${refused.join(', ')}, does not open with this passphrase. The passphrase may have been changed on another device, or that node may be wrong: to open the older keyring your other nodes hold, leave it out.`);
    }
    if (refused.length) throw new Error('That passphrase does not open this account');
    throw lastError || new Error('Could not sign in');
  }

  async start(session) {
    this.lock(false);
    this.session = session;
    this.spaces = new Map();
    await this.loadSpaces();
    this.relayOff = onRelayChange(() => this.scheduleSync(300));
    this.timer = setInterval(() => this.syncAll().catch(() => {}), 30000);
    this.emit('unlock');
    this.scheduleSync(50);
  }

  lock(notify = true) {
    for (const k of this.session?.kemKeys || []) k.seed.fill(0); // the ML-KEM seeds as bytes (the keyring holds them as text)
    clearInterval(this.timer);
    clearTimeout(this.syncSoon);
    this.relayOff?.();
    this.relayOff = null;
    this.timer = null;
    this.session = null;
    this.spaces = new Map();
    this.nodeStatus = new Map();
    this.kemCache = new Map();
    this.upgradeTried = new Map();
    this.grantRetried = new Map();
    this.homeLost = new Map();
    this.homeNamed = new Map();
    if (notify) this.emit('lock');
  }

  async persistKeyring() {
    await saveKeyring(this.session);
    await this.db.putAccount(this.session.record);
    this.emit();
  }

  async changePassphrase(passphrase) {
    await changePassphrase(this.session, passphrase);
    await this.db.putAccount(this.session.record);
    this.scheduleSync();
  }

  async forgetAccount(acct) {
    const record = await this.db.getAccount(acct);
    if (this.session?.acct === acct) {
      for (const id of Object.keys(this.keyring.spaces)) await this.db.deleteSpace(id);
      this.lock();
    }
    if (record) await this.db.deleteAccount(acct);
    this.emit();
  }

  // ---- encrypted backup (for people without a sync node) ----

  async exportBackup() {
    const { secretKey, ...account } = this.session.record;
    const spaces = [];
    for (const [id, entry] of Object.entries(this.keyring.spaces)) {
      if (entry.removed) continue;
      const membership = await this.db.getMeta(`membership:${id}`);
      if (!membership) continue;
      const ops = (await this.db.getOps(id)).map(({ lseq, ...env }) => env);
      const blobs = {};
      for (const hash of await this.db.blobHashes(id)) blobs[hash] = b64url(await this.db.getBlob(id, hash));
      spaces.push({ id, membership, ops, blobs });
    }
    return { format: 'evolve-health-backup', v: 1, createdAt: Date.now(), account, spaces };
  }

  /** Restore needs the Secret Key from the Emergency Kit: backups never contain it. */
  async restoreBackup(backup, secretKey, passphrase) {
    if (backup?.format !== 'evolve-health-backup' || backup.v !== 1) throw new Error('This is not an Evolve Health backup file');
    const record = { ...backup.account, secretKey };
    let session;
    try { session = await unlock(record, passphrase); } catch (err) {
      if (err instanceof DecryptError) throw new Error('The Secret Key or passphrase does not open this backup');
      throw err;
    }
    await this.readyKem(session);
    await this.db.putAccount(record);
    for (const s of backup.spaces) {
      if (s.membership?.space !== s.id || await checkMembership(s.membership, null)) continue;
      await this.db.setMeta(`membership:${s.id}`, s.membership);
      await this.db.addOps(s.id, s.ops);
      for (const [hash, data] of Object.entries(s.blobs || {})) await this.db.putBlob(s.id, hash, fromB64url(data));
    }
    await this.start(session);
    return session;
  }

  // ---- profiles ----

  async loadSpaces() {
    for (const [id, entry] of Object.entries(this.keyring.spaces)) {
      if (entry.removed) continue;
      const membership = await this.db.getMeta(`membership:${id}`);
      if (!membership || unpinned(id, entry, membership, { local: true })) continue;
      const space = new Space({ id, db: this.db, session: this.session, clock: this.clock, membership, keys: entry.keys, otherKeys: entry.otherKeys });
      space.onChange(() => { this.emit(); this.scheduleSync(); });
      await space.load();
      this.spaces.set(id, space);
    }
  }

  profiles() {
    return [...this.spaces.values()].map((space) => ({
      id: space.id, space, kind: space.membership.kind, role: space.role,
      owner: space.membership.owner, mine: space.membership.owner === this.session.acct,
      name: String(space.profile.name || 'Unnamed'),
    })).sort((a, b) => (a.mine === b.mine ? 0 : a.mine ? -1 : 1) || (a.kind === b.kind ? 0 : a.kind === 'person' ? -1 : 1) || a.name.localeCompare(b.name));
  }

  space(id) { return this.spaces.get(id) || null; }

  async createProfile(profile) {
    const id = randomId(16);
    const keys = { 1: newEpochKey() };
    const membership = await newMembership(this.session, id, profile.kind, [...this.keyring.nodes]);
    membership.keyCheck = await epochKeyCheck(id, 1, keys[1]);
    if (membership.home) membership.homeId = await this.homeIdOf(membership.home, membership.nodes);
    if (membership.homeId === undefined) delete membership.homeId;
    membership.meta = await sealMeta(membership, keys, { names: { [this.session.acct]: this.keyring.name || 'Owner' } });
    const signed = await signMembership(this.session, membership);
    await this.db.setMeta(`membership:${id}`, signed);
    this.keyring.spaces[id] = { keys, role: 'owner', owner: this.session.acct, kind: profile.kind, nodes: [...this.keyring.nodes], addedAt: Date.now(), version: 1, epoch: 1 };
    await this.persistKeyring();
    const space = new Space({ id, db: this.db, session: this.session, clock: this.clock, membership: signed, keys });
    space.onChange(() => { this.emit(); this.scheduleSync(); });
    this.spaces.set(id, space);
    await space.put('profile', profile, 'profile');
    return space;
  }

  /** Remove a profile from this account. Owners also ask their nodes to delete it: returns the nodes that did not confirm. */
  async removeProfile(id, { wait = 15000 } = {}) {
    const space = this.spaces.get(id);
    const entry = this.keyring.spaces[id];
    const nodes = space?.membership.owner === this.session.acct ? space.membership.nodes || [] : [];
    // Asked all at once; a node that has not answered within `wait` ms counts as not having confirmed, so a hung
    // node does not hold the delete up.
    const confirmed = await Promise.all(nodes.map((url) => {
      let timer;
      const late = new Promise((resolve, reject) => { timer = setTimeout(reject, wait); });
      return Promise.race([this.client(url).request('DELETE', `/v1/spaces/${id}`, { session: this.session }), late])
        .then(() => true, () => false).finally(() => clearTimeout(timer));
    }));
    const kept = nodes.filter((url, i) => !confirmed[i]);
    if (entry) entry.removed = true, entry.removedAt = Date.now();
    this.spaces.delete(id);
    await this.db.deleteSpace(id);
    await this.persistKeyring();
    return kept;
  }

  // ---- storage nodes ----

  /** A node that no longer knows this account is given it again (syncAccount), and the request is made once more. */
  client(url) {
    const node = new NodeClient(url), request = node.request.bind(node);
    node.request = async (method, path, opts = {}) => {
      try { return await request(method, path, opts); } catch (err) {
        if (!unknownAccount(err) || !opts.session || opts.session !== this.session || this.registering.has(url)) throw err;
      }
      let reason = null;
      this.registering.add(url);
      try {
        await this.db.setMeta(`header:${this.session.acct}:${url}`, null);
        await this.syncAccount(url);
      } catch (err) {
        if (err instanceof NodeError && err.status === 0) throw err; // not reached: nothing to say about the account
        reason = err.message;
      } finally { this.registering.delete(url); }
      if (reason === null) {
        try { return await request(method, path, opts); } catch (err) { if (!unknownAccount(err)) throw err; }
      }
      const home = [...this.spaces.values()].some((s) => s.membership.owner === this.session.acct && homeOf(s.membership) === url);
      const why = /registration code/.test(reason ?? '') ? 'needs a registration code from its operator to take it again' : `did not take it again (${reason ?? 'it still does not know it'})`;
      throw new NodeError(401, `${nodeLabel(url)} no longer knows this account and ${why}.${home ? ` ${ADD_AS_HOME}` : ''}`);
    };
    return node;
  }

  /** The id a node gives itself, by which a membership document names its home node (`homeId`), or undefined. */
  async nodeId(url) {
    const id = (await this.client(url).info().catch(() => null))?.id;
    return typeof id === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(id) ? id : undefined;
  }

  /**
   * The id to name home node `url` by in a document listing `nodes`: the one it gives, unless another of them gives it
   * too (a node naming itself with another's id), and undefined then or without an answer. Re-linking a home node
   * makes the same check, and says which (relinkHome).
   */
  async homeIdOf(url, nodes) {
    const id = await this.nodeId(url);
    if (!id) return undefined;
    for (const n of nodes) if (n !== url && await this.nodeId(n) === id) return undefined;
    return id;
  }

  /**
   * Add a node to the account and to every profile it owns. `home`: also make it their home node, for when the
   * current one is gone for good. That is a key rotation the new node takes, not the old home: no change built on
   * the old epoch can follow it, and the old home stays listed, so devices still using it get the move once it
   * answers again (and devices on the profile's other nodes at their next sync).
   */
  async addNode(text, { home = false } = {}) {
    const url = normalizeNodeUrl(text);
    const info = await this.client(url).info();
    if (info.software !== 'evolve-health-node') throw new Error('That address is not an Evolve Health node');
    await this.syncAccount(url); // registered first: the node takes membership documents from registered accounts only
    if (!this.keyring.nodes.includes(url)) this.keyring.nodes.push(url);
    let failed = null; // one profile's change that no node took does not hold up the others
    for (const space of this.spaces.values()) {
      if (space.membership.owner !== this.session.acct || (home ? homeOf(space.membership) === url : space.membership.nodes.includes(url))) continue;
      const add = (doc) => [...new Set([...doc.nodes, url])];
      try {
        if (!home) await this.updateMembership(space, (doc) => ({ ...doc, nodes: add(doc) }));
        else {
          await this.syncMembership(space, url).catch(() => {}); // a copy it holds is brought up to date first
          await this.rotateKeys(space, (doc) => { doc.nodes = add(doc); doc.home = url; }, { home: url });
        }
        this.keyring.spaces[space.id].nodes = [...space.membership.nodes];
      } catch (err) { failed ||= err; }
    }
    await this.persistKeyring();
    await this.syncAll();
    if (failed) throw failed;
    return info;
  }

  /** The account stops using `url` only once every profile it owns has left it (a home node passes its role on). */
  async removeNode(url) {
    let failed = null;
    for (const space of this.spaces.values()) {
      if (space.membership.owner !== this.session.acct || !space.membership.nodes.includes(url)) continue;
      await this.updateMembership(space, (doc) => {
        const nodes = doc.nodes.filter((n) => n !== url);
        return { ...doc, nodes, home: homeOf(doc) === url ? nodes[0] : homeOf(doc) };
      }).catch((err) => { failed ||= err; });
    }
    if (failed) throw failed;
    this.keyring.nodes = this.keyring.nodes.filter((n) => n !== url);
    this.nodeStatus.delete(url);
    await this.persistKeyring();
  }

  scheduleSync(delay = 1500) {
    if (!this.session) return;
    clearTimeout(this.syncSoon);
    this.syncSoon = setTimeout(() => this.syncAll().catch(() => {}), delay);
  }

  nodesInUse() {
    const set = new Set(this.keyring.nodes);
    for (const s of this.spaces.values()) for (const n of s.membership.nodes || []) set.add(n);
    for (const p of this.keyring.pending || []) for (const n of p.nodes) set.add(n);
    for (const [id, e] of Object.entries(this.keyring.spaces)) if (!e.removed && !this.spaces.has(id)) for (const n of e.nodes || []) set.add(n); // not open here yet
    return [...set];
  }

  async syncAll() {
    if (!this.session) return;
    if (this.syncing) {
      // The run going now may have read the profiles before this call: wait for one more after it, so
      // whatever was saved before the call is synced when it returns.
      const next = () => { this.followUp = null; return this.syncAll(); };
      return (this.followUp ??= this.syncing.then(next, next));
    }
    const session = this.session;
    this.syncing = (async () => {
      const refused = await this.loadNewSpaces(); // profiles in the keyring that are not on this device yet
      for (const url of this.nodesInUse()) {
        if (this.session !== session) return;
        const status = { at: Date.now(), ok: true, error: null };
        try {
          // Registered on every node in use (requests are signed), including nodes of shared profiles and
          // pending invites, which are not this account's defaults for its own profiles.
          await this.syncAccount(url);
          await this.syncPending(url);
          let failed = null; // one profile's problem does not hold up the others or the inbox
          for (const space of [...this.spaces.values()]) {
            if ((space.membership.nodes || []).includes(url)) await this.syncSpace(space, url).catch((err) => { failed ||= err; });
          }
          await this.processInbox(url);
          if (failed) throw failed;
        } catch (err) {
          Object.assign(status, { ok: false, error: err.message });
        }
        if (status.ok && refused.has(url)) Object.assign(status, { ok: false, error: refused.get(url) });
        this.nodeStatus.set(url, status);
      }
      this.emit('sync');
    })();
    try { await this.syncing; } finally { this.syncing = null; }
  }

  async syncAccount(url) {
    const pushed = await this.db.getMeta(`header:${this.session.acct}:${url}`);
    const rec = this.session.record;
    if (pushed === rec.header.version) return;
    const node = this.client(url);
    const body = {
      signPub: rec.signPub, boxPub: rec.boxPub, kemPub: rec.kemPub, kemSig: rec.kemSig, kdf: rec.kdf, header: rec.header,
      authHash: await nodeAuthHash(await nodeAuthToken(fromB64url(rec.secretKey), rec.acct)),
    };
    try {
      await node.request('PUT', `/v1/accounts/${rec.acct}`, { session: this.session, body });
    } catch (err) {
      if (!(err instanceof NodeError) || err.status !== 409) throw err;
      // Another device saved a newer keyring: merge both and save the union.
      await this.mergeRemoteKeyring(node);
      await this.loadNewSpaces();
      return this.syncAccount(url);
    }
    await this.db.setMeta(`header:${this.session.acct}:${url}`, rec.header.version);
  }

  /**
   * Merge the keyring another device of this account saved on `node` into this one, and save the union. With
   * `ifChanged`, nothing is saved (or sent at the next sync) when the merge adds nothing. True when it changed.
   */
  async mergeRemoteKeyring(node, { ifChanged = false } = {}) {
    const rec = this.session.record;
    const remote = await node.request('GET', `/v1/accounts/${rec.acct}/header`, { session: this.session });
    let theirs;
    try { theirs = await openHeader(this.session, remote.header); } catch {
      throw new Error('This account’s passphrase was changed on another device. Lock, then unlock with the new passphrase.');
    }
    const merged = mergeKeyrings(this.session.keyring, theirs);
    if (ifChanged && sameKeyring(merged, this.session.keyring)) return false;
    adoptKeyring(this.session, merged);
    rec.header.version = Math.max(rec.header.version, remote.header.version);
    // A key the merge brought for an epoch is written with only if the document's keyCheck names it (chooseKeys).
    for (const space of this.spaces.values()) if (this.keyring.spaces[space.id]) await takeKeys(this.keyring.spaces[space.id], null, space.membership);
    await this.persistKeyring();
    for (const space of this.spaces.values()) { // profile keys the other device had: records sealed with them open now
      const entry = this.keyring.spaces[space.id];
      if (!entry || (canonicalJSON(entry.keys) === canonicalJSON(space.rawKeys) && canonicalJSON(entry.otherKeys || {}) === canonicalJSON(space.otherKeys))) continue;
      space.setKeys(entry.keys, entry.otherKeys);
      await space.ingest(await this.db.getOps(space.id));
    }
    return true;
  }

  /** Returns the nodes that sent a document this account refused, with the reason, to report as sync problems. */
  async loadNewSpaces() {
    let adopted = false;
    const refused = new Map();
    for (const [id, entry] of Object.entries(this.keyring.spaces)) {
      if (entry.removed || this.spaces.has(id)) continue;
      const known = new Set([entry.home, ...(entry.nodes || []), ...this.keyring.nodes].filter(Boolean));
      const { membership, problem } = await this.homeDocument(id, entry, known);
      if (!membership || this.spaces.has(id)) { if (problem) refused.set(...problem); continue; } // or opened meanwhile (syncAccount)
      try {
        await takeKeys(entry, null, membership); // another device of this account may hold more than one key for an epoch
        pin(entry, membership);
        await this.adoptSpace(id, membership, entry.keys);
        adopted = true;
      } catch { /* again at the next sync */ }
    }
    if (adopted) await this.persistKeyring();
    return refused;
  }

  /**
   * What a device without the profile takes: only a document its home node serves. The keyring's `home` is
   * trusted; a document elsewhere only points to its home node, asked when it is one of `urls` or the pointer is
   * the owner's move since the pins (a node this device does not use is contacted for nothing else). It is followed
   * when it names the keyring's home or one of `urls` (with no home in the keyring), or when it moves the home
   * since the pins (higher version and `homeMoved`) and comes from the keyring's home or is the owner's. Each step
   * must follow from the one before. A document without `home` (from before it) may come from any node it lists.
   * `accept(doc)`: false to pass over it. Returns { membership } or { problem: [url, text] }.
   */
  async homeDocument(id, entry, urls, accept = async () => true) {
    const got = new Map();
    const get = (url) => { // a node that does not know this account yet is given it (client)
      if (!got.has(url)) got.set(url, this.client(url).request('GET', `/v1/spaces/${id}`, { session: this.session }).then((r) => r.membership, () => null));
      return got.get(url);
    };
    const homeAt = (doc, url) => doc.home ?? ((doc.nodes || []).includes(url) ? url : homeOf(doc));
    let problem = null;
    for (const url of urls) {
      let doc = await get(url);
      if (!doc) continue;
      const bad = unpinned(id, entry, doc) || await checkMembership(doc, null);
      if (bad) { problem ||= [url, `This node sent a membership document for a profile that this account refused (${bad})`]; continue; }
      const trusted = doc.home === undefined ? entry.home === undefined && homeAt(doc, url) === url
        : url === entry.home || doc.home === entry.home || (entry.home === undefined && urls.has(doc.home))
          || (doc.signer === doc.owner && doc.version > (entry.version || 0) && (doc.homeMoved || 0) > (entry.homeMoved || 0));
      if (!trusted) { problem ||= [url, `A profile on this node names a home node this device cannot confirm yet (${doc.home})`]; continue; }
      let at = url;
      for (let hop = 0; doc && at !== homeAt(doc, at) && hop < 3; hop++) {
        const home = homeAt(doc, at), moves = doc.signer === doc.owner && (doc.homeMoved || 0) > (entry.homeMoved || 0);
        if (!urls.has(home) && !moves) { problem = [url, `A profile on this node names a home node this device cannot confirm yet (${home})`]; doc = null; break; }
        const next = await get(home);
        const stop = !next ? `A profile on this node waits for its home node (${home}) to answer before it opens here`
          : next.sig !== doc.sig && (unpinned(id, entry, next) || await checkMembership(next, doc)) && `The home node (${home}) of a profile on this node holds a membership document this device cannot follow`;
        if (stop) { problem = [url, stop]; doc = null; } else [doc, at] = [next, home];
      }
      if (doc && at === homeAt(doc, at) && await accept(doc)) return { membership: doc };
    }
    return { problem };
  }

  async adoptSpace(id, membership, keys) {
    await this.db.setMeta(`membership:${id}`, membership);
    const space = new Space({ id, db: this.db, session: this.session, clock: this.clock, membership, keys, otherKeys: this.keyring.spaces[id]?.otherKeys });
    space.onChange(() => { this.emit(); this.scheduleSync(); });
    await space.load();
    this.spaces.set(id, space);
    return space;
  }

  async syncSpace(space, url) {
    const node = this.client(url);
    const id = space.id;
    await this.syncMembership(space, url);
    if (!this.spaces.has(id)) return;
    // The node now holds this version, so it can be pinned (see unpinned).
    const entry = this.keyring.spaces[id];
    if (entry && pin(entry, space.membership)) await this.persistKeyring();
    if (space.canManage()) {
      await this.nameHome(space, url);
      await this.autoUpgrade(space);
      if (!keyExposedAfterUpgrade(space.membership)) await this.catchUpGrants(space); // the rotation comes first (see syncMembership)
    }

    // Push operations this node has not seen from us, then pull what others wrote.
    const ops = await this.db.getOps(id);
    if (space.canWrite()) {
      const pushedKey = `push:${url}:${id}`;
      const pushedUpTo = (await this.db.getMeta(pushedKey)) || 0;
      const toPush = ops.filter((o) => o.lseq > pushedUpTo);
      for (let i = 0; i < toPush.length;) {
        const batch = []; // at most 200 operations or about 8 MiB, under the node's 16 MiB body limit
        for (let size = 0; i < toPush.length && batch.length < 200 && (!batch.length || size + toPush[i].c.length <= 8 * 1024 * 1024); i++) {
          batch.push(toPush[i]); size += toPush[i].c.length;
        }
        await node.request('POST', `/v1/spaces/${id}/ops`, { session: this.session, body: { ops: batch.map(({ lseq, ...env }) => env) } });
        await this.db.setMeta(pushedKey, batch[batch.length - 1].lseq);
      }
      await this.pushBlobs(space, url);
    }
    const pullKey = `pull:${url}:${id}`;
    let after = (await this.db.getMeta(pullKey)) || 0;
    for (;;) {
      const res = await node.request('GET', `/v1/spaces/${id}/ops?after=${after}`, { session: this.session });
      if (res.ops.length) {
        const added = await this.db.addOps(id, res.ops.map(({ n, ...env }) => env));
        if (added.length) await space.ingest(added);
      }
      after = res.next;
      await this.db.setMeta(pullKey, after);
      if (!res.more) break;
    }
    if (this.homeLost.get(id)?.url === url) throw this.homeLostError(space, url, this.homeLost.get(id).id);
  }

  /**
   * A home node that lost its data has a new id, and while documents name the old one it does not know it is the
   * home node (it would take copies). The owner confirms naming it again (relinkHome); other devices wait.
   */
  homeLostError(space, url, id) {
    if (space.membership.owner !== this.session.acct) return new Error('The profile’s home node lost its data (it has a new id): the owner’s device sets it up again');
    this.homeLost.set(space.id, { url, id });
    return new Error(`Your home node (${nodeLabel(url)}) seems to have lost its data: confirm to re-link it in Settings › Sync. ${ADD_AS_HOME}`);
  }

  /**
   * The owner's confirmation that the home node lost its data: documents name it by the id it has now. Only once
   * this account is registered there again, never with an id another of the profile's nodes reports, and at most
   * once a day per profile.
   */
  async relinkHome(space) {
    const url = homeOf(space.membership), lost = this.homeLost.get(space.id);
    if (space.membership.owner !== this.session.acct || lost?.url !== url) throw new Error('This profile’s home node has nothing to re-link');
    const { protocol, hostname } = new URL(url);
    if (protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(hostname)) throw new Error(`${url} is re-linked only over https. ${ADD_AS_HOME}`);
    try { await this.client(url).request('GET', `/v1/spaces/${space.id}`, { session: this.session }); } catch (err) {
      if (!(err instanceof NodeError && err.status === 404)) throw new Error(`${nodeLabel(url)} does not take this account again (${err.message}), so it is not re-linked. ${ADD_AS_HOME}`);
    }
    const id = await this.nodeId(url);
    if (!id || id === space.membership.homeId) throw new Error(`${nodeLabel(url)} did not give a new id, so it is not re-linked`);
    for (const n of space.membership.nodes) {
      if (n !== url && await this.nodeId(n) === id) throw new Error(`${nodeLabel(n)} reports the same id as the home node, so it is not re-linked. ${ADD_AS_HOME}`);
    }
    const last = await this.db.getMeta(`relinked:${space.id}`);
    if (last && Date.now() - last < RELINK_DAY) throw new Error(`This profile’s home node was re-linked less than a day ago. ${ADD_AS_HOME}`);
    await this.updateMembership(space, (doc) => {
      if (homeOf(doc) !== url) throw new MembershipError('conflict'); // the id is that node's: not for another home
      return { ...doc, homeId: id };
    });
    await this.db.setMeta(`relinked:${space.id}`, Date.now());
    this.homeLost.delete(space.id);
  }

  /**
   * Line up this device's membership document with `url`'s. Changes come from the profile's home node: a newer
   * document there is checked and taken, and at the same version a different one (two sides of a split an older
   * app made) gives way to it. Any other node brings only the owner's move of the home node, so devices still on
   * the old home find the new one, and gets copies: an older document there gets ours.
   */
  async syncMembership(space, url) {
    const node = this.client(url);
    const id = space.id;
    const copy = () => node.request('PUT', `/v1/spaces/${id}?copy=1`, { session: this.session, body: space.membership });
    let remote, nodeId;
    try {
      ({ membership: remote, node: nodeId } = await node.request('GET', `/v1/spaces/${id}`, { session: this.session }));
    } catch (err) {
      // A refusal from a node is not proof of removal (it may be lying or out of date): it is reported as
      // a sync problem. Access ends only with a newer signed membership document that leaves this account out.
      if (!(err instanceof NodeError && err.status === 404 && space.canManage())) throw err;
      const homeId = url === homeOf(space.membership) && space.membership.homeId !== undefined && await this.nodeId(url);
      if (homeId && homeId !== space.membership.homeId) throw this.homeLostError(space, url, homeId);
      return copy();
    }
    if (url === homeOf(space.membership) && typeof nodeId === 'string' && space.membership.homeId !== undefined) {
      if (nodeId === space.membership.homeId) this.homeLost.delete(id);
      else if (space.membership.owner === this.session.acct) this.homeLost.set(id, { url, id: nodeId }); // reported after the sync (syncSpace)
    }
    const local = space.membership;
    const fromHome = url === homeOf(local), home = fromHome || local.home === undefined; // before `home`, any node
    if (remote.version > local.version) {
      const problem = unpinned(id, this.keyring.spaces[id], remote) || await checkMembership(remote, local);
      // An app from before hybrid wrapping wrote a v1 grant through a node from before 0.3.0, after the upgrade: the
      // current key may be in it. Otherwise the change verified, so the owner's or a manager's device replaces the key
      // at once, on top of that change where the home node holds it; other devices refuse it until then.
      const manages = ROLES[memberOf(remote, this.session.acct)?.role] >= ROLES.manager;
      if (problem === V1_GRANT_AFTER_UPGRADE && manages) {
        if (!home && Date.now() - (this.upgradeTried.get(id) || 0) < KEM_RETRY_MS) return; // from another node, once in a while
        if (home) await this.applyMembership(space, remote);
        this.upgradeTried.set(id, Date.now()); // autoUpgrade tries again later if no node takes it now
        return this.rotateKeys(space).catch((err) => {
          throw new Error(`An older app version shared this profile’s key without hybrid wrapping; replacing the key failed: ${err.message}`);
        });
      }
      if (problem) throw new Error(home ? 'A node sent a membership change that does not verify' : `A node other than the profile’s home node holds a newer membership document that this device cannot follow (${problem})`);
      if (!home && !((remote.homeMoved || 0) > (local.homeMoved || 0))) return; // elsewhere only a later move of the home node
      await this.applyMembership(space, remote);
    } else if (remote.version < local.version) {
      if (fromHome && local.homeId !== undefined && local.owner !== this.session.acct) {
        throw new Error('The profile’s home node holds an older membership document (restored from a backup?): the owner’s device brings it up to date');
      }
      await copy();
    } else if (remote.sig !== local.sig && fromHome) {
      const problem = unpinned(id, this.keyring.spaces[id], remote) || (remote.owner !== local.owner && 'owner changed')
        || (local.grantsV === GRANTS_V && remote.grantsV !== GRANTS_V && 'hybrid grants undone') || await checkMembership(remote, null);
      if (problem) throw new Error(`The home node holds another membership document of the same version, which this device refused (${problem})`);
      await this.applyMembership(space, remote);
    }
  }

  async pushBlobs(space, url) {
    const key = `blobs:${url}:${space.id}`;
    const done = new Set((await this.db.getMeta(key)) || []);
    const todo = (await this.db.blobHashes(space.id)).filter((h) => !done.has(h));
    if (!todo.length) return;
    const node = this.client(url);
    for (let i = 0; i < todo.length; i += 1000) {
      const { missing } = await node.request('POST', `/v1/spaces/${space.id}/blobs`, { session: this.session, body: { hashes: todo.slice(i, i + 1000) } });
      for (const hash of missing) await node.request('PUT', `/v1/spaces/${space.id}/blobs/${hash}`, { session: this.session, body: await this.db.getBlob(space.id, hash) });
    }
    for (const h of todo) done.add(h);
    await this.db.setMeta(key, [...done]);
  }

  /** Fetch a file chunk from whichever node has it. */
  fetchBlob = async (spaceId, hash) => {
    const space = this.spaces.get(spaceId);
    for (const url of space?.membership.nodes || []) {
      try {
        return (await this.client(url).request('GET', `/v1/spaces/${spaceId}/blobs/${hash}`, { session: this.session, raw: true })).bytes;
      } catch { /* next */ }
    }
    return null;
  };

  readFile(space, ref) { return space.readFile(ref, this.fetchBlob); }

  /**
   * Take `doc`, a verified document. No profile key is dropped (chooseKeys): where its grant brings another key for
   * an epoch this device holds (the two sides of a split), both open records, and its keyCheck decides which one
   * writes. Someone this device's side had removed whom `doc` lists again (the other side kept them; a person
   * invited again since has a later `since`) gets none of this side's keys (withheld), and the owner's or a
   * manager's device is asked whether to remove them again ('undone').
   */
  async applyMembership(space, doc) {
    const me = memberOf(doc, this.session.acct);
    if (!me) return this.lostAccess(space);
    const granted = await this.openMyGrant(doc);
    // The entry as it is after each wait: opening the grant, or a sync while the keys are taken, may put a merged
    // keyring in place, with its own entry.
    let entry, chosen;
    do chosen = await takeKeys(entry = this.keyring.spaces[space.id], granted, doc); while (entry !== this.keyring.spaces[space.id]);
    const { keys, otherKeys } = chosen;
    space.setKeys(keys, otherKeys);
    const back = (space.membership.former || []).filter((f) => f.removedIn && !memberOf(space.membership, f.acct)).map((f) => ({ acct: f.acct, removedIn: f.removedIn }))
      .filter((u) => undoneIn(u, doc));
    keepUndone(entry, doc, back);
    entry.role = me.role;
    pin(entry, doc);
    space.membership = doc;
    await this.db.setMeta(`membership:${space.id}`, doc);
    await this.persistKeyring();
    // Re-read stored operations: some may only now be readable with a new key.
    await space.ingest(await this.db.getOps(space.id));
    this.emit();
    if (back.length && ROLES[me.role] >= ROLES.manager) { this.undone = { space, accts: back.map((u) => u.acct) }; this.emit('undone'); }
  }

  /**
   * This account's keys from its grant in `doc`. One sealed to an ML-KEM key that another device of this account
   * added and this one does not have yet: merge the keyring a node holds, then try once more.
   */
  async openMyGrant(doc) {
    try { return await openGrant(this.session, doc); } catch (err) {
      const tried = `${doc.space}|${doc.version}`;
      if (!(err instanceof DecryptError) || Date.now() - (this.grantRetried.get(tried) || 0) < KEM_RETRY_MS) throw err;
      this.grantRetried.set(tried, Date.now());
      for (const url of accountNodes(this.keyring)) if (await this.mergeRemoteKeyring(this.client(url), { ifChanged: true }).then(() => true, () => false)) break;
      return openGrant(this.session, doc);
    }
  }

  /** Removed from the profile: it leaves this device, with everything stored for it (its document too). */
  async lostAccess(space) {
    const entry = this.keyring.spaces[space.id];
    if (entry) Object.assign(entry, { removed: true, removedAt: Date.now(), removedNote: 'Access was removed by the owner' });
    this.spaces.delete(space.id);
    await this.db.deleteSpace(space.id);
    await this.persistKeyring();
  }

  // ---- caregivers and family: ongoing access to a profile ----

  /**
   * Change the membership document. It is used on this device only once the profile's home node has taken it (a
   * profile without nodes: at once), so two devices can never each go on with their own version; changes need
   * the home node, records do not. Throws MembershipError when it did not take it. `retry`: made again on top of a
   * change that came first (onLatest).
   */
  async updateMembership(space, change, { retry = true } = {}) {
    const attempt = async (base) => {
      const signed = await this.prepareMembership(space, change, base);
      const taken = await this.publishOrThrow(space, signed, { base });
      if (!taken && space.membership !== base) throw new MembershipError('conflict'); // no node compared them: changed here meanwhile
      if (this.stillOn(space, base, signed)) {
        space.membership = signed;
        await this.db.setMeta(`membership:${space.id}`, signed);
        if (taken) pin(this.keyring.spaces[space.id], signed);
        await this.persistKeyring();
      } else if (this.overtaken(space, signed)) throw new MembershipError('conflict');
      return signed;
    };
    return retry ? this.onLatest(space, attempt) : attempt(space.membership);
  }

  /**
   * True when `signed`, a change on top of `base`, is to be used now: the profile is still on this device, which
   * still holds `base` (or `signed` itself). The home node took it, and while it was copied to the other nodes (each
   * may take its time) a sync can have loaded another document, which stays (see overtaken), or the profile can have
   * left this device (lostAccess, which erased what was stored for it: nothing is written back).
   */
  stillOn(space, base, signed) {
    return this.spaces.get(space.id) === space && (space.membership === base || space.membership.sig === signed.sig);
  }

  /**
   * True when the document a sync loaded instead of `signed` (stillOn) cannot have been built on it, so the change is
   * not in it: another side of a split, such as an owner's home move another node took while the old home was out of
   * reach, which reached this device while the change was copied. That is one of its version or older, or one whose
   * last home move (`homeMoved`, which later versions naming a home keep) is not `signed`'s and dates from its version or
   * before. A newer one the home node took after `signed`, moving the home node or not, was built on it.
   */
  overtaken(space, signed) {
    const held = space.membership, moved = held.homeMoved ?? 0;
    return this.spaces.get(space.id) === space && (held.version <= signed.version || (moved !== (signed.homeMoved ?? 0) && moved <= signed.version));
  }

  /**
   * `attempt(base)` makes a membership change on top of `base`, the document as it is when it starts, taken once:
   * every part of the change is made from it, and the home node takes the change only while it still holds that
   * document. When another change came first (a conflict, with the newer document loaded, or on a profile without
   * nodes a change made on this device meanwhile), it is made once more on top of that one. A change that no longer
   * fits a document throws MembershipError('conflict'), and nothing changed.
   */
  async onLatest(space, attempt) {
    const base = space.membership;
    try { return await attempt(base); } catch (err) {
      if (!(err instanceof MembershipError && err.reason === 'conflict') || space.membership === base) throw err;
    }
    return attempt(space.membership);
  }

  /**
   * Send `signed` to the profile's home node (`home`: by default the one `base` names) as a change on top of `base`
   * (by default this device's current document), which the home node takes only while it still holds that
   * document: true when it took it, false when the profile has no nodes, MembershipError otherwise (after a 409,
   * with the home node's document loaded if it verifies). Then copied to the other nodes; sync copies it to any that
   * miss it now.
   */
  async publishOrThrow(space, signed, { base = space.membership, home = homeOf(base) ?? homeOf(signed) } = {}) {
    if (!home) return false;
    const put = (url, query) => this.client(url).request('PUT', `/v1/spaces/${space.id}?${query}`, { session: this.session, body: signed });
    try { await put(home, `base=${base.sig}`); } catch (err) {
      if (err instanceof NodeError && err.status === 409) { await this.syncMembership(space, home).catch(() => {}); throw new MembershipError('conflict'); }
      throw err instanceof NodeError ? new MembershipError('refused', err.message) : new MembershipError('unreachable');
    }
    await Promise.all((signed.nodes || []).filter((url) => url !== home).map((url) => put(url, 'copy=1').catch(() => {})));
    return true;
  }

  /**
   * The version of the membership document after `base` (the current one when it starts; see onLatest) with
   * `change`, signed and checked, not yet used.
   */
  async prepareMembership(space, change, base = space.membership) {
    const next = await change(structuredClone(base));
    next.version = base.version + 1; // the home node takes only the version after the one it holds
    if (!next.nodes?.length) { delete next.home; delete next.homeId; } else {
      if (next.home === undefined) next.home = homeOf(base) ?? homeOf(next); // written down, so adding a node never moves it
      if (next.home !== homeOf(base)) { next.homeMoved = next.version; delete next.homeId; } // see checkMembership
      if (next.homeId === undefined && next.owner === this.session.acct) next.homeId = await this.homeIdOf(next.home, next.nodes); // how it knows itself
      if (next.homeId === undefined) delete next.homeId;
    }
    // Viewers listed before write windows existed keep the window they had: up to the last change.
    for (const m of next.members) if (m.role === 'viewer' && m.writeUntil === undefined) m.writeUntil = base.updatedAt || 0;
    const signed = await signMembership(this.session, next);
    const problem = await checkMembership(signed, base);
    if (problem === 'signer cannot change members') throw new Error('You can no longer change who has access to this profile, so nothing changed.');
    if (problem) throw new Error(`That change is not allowed (${problem})`);
    return signed;
  }

  // ---- ML-KEM keys of members: grants are hybrid (X25519 + ML-KEM-1024) and need both public keys ----

  /**
   * A member's ML-KEM key as published on one of `nodes`, used only when it passes the FIPS 203 check and
   * carries the member's own signature. Each answer is kept for KEM_RETRY_MS, also when there is no key, so
   * syncs and the Access page do not ask the nodes every time; `invalid` notes a published key that failed.
   */
  async lookupKem(member, nodes) {
    const cached = kemCacheKey(member.acct, nodes);
    const hit = this.kemCache.get(cached);
    if (hit && hit.signPub === member.signPub && Date.now() - hit.at < KEM_RETRY_MS) return hit.kem;
    let kem = null, invalid = false;
    for (const url of nodes) {
      try {
        const pub = await this.client(url).request('GET', `/v1/accounts/${member.acct}/public`);
        if (pub.signPub !== member.signPub || pub.kemPub === undefined) continue;
        if (await validKem(member.acct, member.signPub, pub.kemPub, pub.kemSig)) { kem = { kemPub: pub.kemPub, kemSig: pub.kemSig }; break; }
        invalid = true;
      } catch { /* next node */ }
    }
    this.kemCache.set(cached, { at: Date.now(), signPub: member.signPub, kem, invalid: !kem && invalid });
    return kem;
  }

  /**
   * Members' published ML-KEM keys to put in their entry: where the entry has no usable key, and where it has one
   * but the member now publishes another (an app that lost its key and made a new one) at most once a day per
   * member, so nodes answering with different keys cannot keep rewriting the document. This account's own comes
   * from the session.
   */
  async memberKems(space, doc = space.membership) {
    const swaps = this.keyring.spaces[space.id]?.kemSwaps || {};
    const found = new Map();
    for (const m of doc.members) {
      const kem = m.acct === this.session.acct ? (this.session.kemPub ? { kemPub: this.session.kemPub, kemSig: this.session.kemSig } : null)
        : await this.lookupKem(m, doc.nodes || []);
      if (!kem || kem.kemPub === m.kemPub || (kemPubOk(m.kemPub) && Date.now() - (swaps[m.acct] || 0) < KEM_SWAP_MS)) continue;
      found.set(m.acct, kem);
    }
    return found;
  }

  /** Note which members' usable keys `found` replaced (see memberKems); true if any, and the caller saves the keyring. */
  noteKemSwaps(space, before, found) {
    const entry = this.keyring.spaces[space.id];
    const swapped = [...found.keys()].filter((acct) => kemPubOk(memberOf(before, acct)?.kemPub));
    for (const acct of swapped) entry.kemSwaps = { ...entry.kemSwaps, [acct]: Date.now() };
    return swapped.length > 0;
  }

  /**
   * Members given access before they had a usable ML-KEM key, left without a grant by a key rotation, or whose
   * app now publishes another key: once a node has their signed key, the owner's or a manager's device puts it
   * in their entry with a hybrid grant of every key it holds.
   */
  async catchUpGrants(space) {
    if (!space.rawKeys[space.membership.epoch]) return; // the grants it rewrites would lose the current key
    const found = await this.memberKems(space);
    const share = await this.keysToShare(space);
    if (!found.size && !share) return;
    const before = space.membership;
    try {
      await this.updateMembership(space, async (doc) => {
        if (!space.rawKeys[doc.epoch]) throw new MembershipError('conflict'); // a newer document whose key is not here yet
        for (const m of doc.members) if (found.has(m.acct)) Object.assign(m, found.get(m.acct));
        const to = { ...doc, members: doc.members.filter((m) => share || found.has(m.acct)) };
        const otherKeys = (acct) => (withheld(this.keyring.spaces[space.id], doc, acct) ? {} : space.otherKeys);
        doc.grants = { ...doc.grants, ...await regrant(to, space.rawKeys, this.session.acct, { self: true, otherKeys }) };
        return doc;
      }, { retry: false }); // what is due was worked out from the document before: the next sync works it out again
    } catch (err) {
      if (err instanceof MembershipError && err.reason === 'conflict') return; // another change won and is loaded; the next sync tries again
      throw err;
    }
    if (this.noteKemSwaps(space, before, found)) await this.persistKeyring();
  }

  /**
   * True when this device holds profile keys that its own grant in the document lacks: keys from both sides of a
   * split. Catch-up then grants every member all of them, so records written on either side open everywhere,
   * except to someone this side had removed (withheld).
   */
  async keysToShare(space) {
    if (!Object.keys(space.otherKeys).length) return false;
    const granted = await openGrant(this.session, space.membership).catch(() => null);
    const pairs = (keys = {}, others = {}) => [...Object.entries(keys).map(([e, k]) => `${e}|${k}`), ...Object.entries(others).flatMap(([e, list]) => list.map((k) => `${e}|${k}`))];
    const has = new Set(pairs(granted?.keys, granted?.otherKeys));
    return pairs(space.rawKeys, space.otherKeys).some((pair) => !has.has(pair));
  }

  /**
   * Replace the profile key (a new epoch) after `edit` changed the document. Every member with a usable ML-KEM
   * key, this account included, gets a hybrid grant of all keys; the grants this replaces, v1 ones included, are
   * gone from the document nodes store, and `grantsV` marks it. The new key is used only once a node has taken
   * the document: when two devices replace the key at once, the node takes one and the other changes nothing
   * here, so neither writes records under a key the other never gets. Records keep their keys: earlier epochs'
   * keys travel inside the new grants.
   */
  async rotateKeys(space, edit = null, { home } = {}) {
    // Refused because another change came first, a change made with it is made again on top of that one; a
    // rotation alone is not: the other change may have done what it was for (see upgradeSharing, autoUpgrade).
    const attempt = (base) => this.rotateOn(space, base, edit, home);
    return edit ? this.onLatest(space, attempt) : attempt(space.membership);
  }

  /** rotateKeys on top of `base` (see onLatest). */
  async rotateOn(space, base, edit, home) {
    needKey(space); // otherwise the new grants would lose the current key, and the names sealed with it
    const entry = this.keyring.spaces[space.id];
    const keys = { ...space.rawKeys }; // taken with the document, before anything waits
    const others = structuredClone(entry.otherKeys || {});
    const names = (await openMeta(base, keys)).names || {};
    const kems = await this.memberKems(space, base);
    const signed = await this.prepareMembership(space, async (doc) => {
      await edit?.(doc, names);
      for (const m of doc.members) if (kems.has(m.acct)) Object.assign(m, kems.get(m.acct));
      doc.epoch += 1;
      // A key this device already holds for that epoch (another side of a split) stays, for reading.
      if (Object.hasOwn(keys, doc.epoch)) others[doc.epoch] = [...new Set([...(others[doc.epoch] || []), keys[doc.epoch]])];
      keys[doc.epoch] = newEpochKey();
      doc.keyCheck = await epochKeyCheck(doc.space, doc.epoch, keys[doc.epoch]);
      doc.grantsV = GRANTS_V;
      doc.grants = await regrant(doc, keys, this.session.acct, { self: true, otherKeys: (acct) => (withheld(entry, doc, acct) ? {} : others) });
      doc.meta = await sealMeta(doc, keys, { names });
      return doc;
    }, base);
    const taken = await this.publishOrThrow(space, signed, { base, ...(home && { home }) });
    if (!taken && space.membership !== base) throw new MembershipError('conflict'); // no node compared them: changed here meanwhile
    if (this.spaces.get(space.id) !== space) return; // access ended meanwhile (stillOn)
    // Added to the keys held now, not put in their place: a keyring merge may have brought others meanwhile, and put
    // its keyring in place of the one `entry` is in.
    if (this.stillOn(space, base, signed)) {
      const kept = this.keyring.spaces[space.id];
      const held = writeWith(addKeys(kept, { keys, otherKeys: others }), signed.epoch, keys[signed.epoch]);
      kept.keys = held.keys;
      setOtherKeys(kept, held.otherKeys);
      space.setKeys(held.keys, held.otherKeys);
      space.membership = signed;
      await this.db.setMeta(`membership:${space.id}`, signed);
      const now = this.keyring.spaces[space.id]; // after the wait: a merge may have put its own entry in place, with these keys
      keepUndone(now, signed);
      if (taken) pin(now, signed);
    } else {
      // Another document was loaded meanwhile: its keyCheck names the key to write with, and the new key opens records.
      let entry, chosen;
      do {
        entry = this.keyring.spaces[space.id];
        const added = addKeys(entry, { keys, otherKeys: others });
        entry.keys = added.keys;
        setOtherKeys(entry, added.otherKeys);
        chosen = await takeKeys(entry, null, space.membership);
      } while (entry !== this.keyring.spaces[space.id]);
      space.setKeys(chosen.keys, chosen.otherKeys);
      if (this.overtaken(space, signed)) { await this.persistKeyring(); throw new MembershipError('conflict'); }
    }
    this.noteKemSwaps(space, base, kems);
    await this.persistKeyring();
  }

  /**
   * A profile shared before hybrid wrapping (needsKeyUpgrade): who has no usable ML-KEM key yet (`waiting`), and
   * of those, whose app published one that fails the check (`invalid`). Null when there is nothing to upgrade.
   */
  async keyUpgrade(space) {
    if (!needsKeyUpgrade(space.membership)) return null;
    const kems = await this.memberKems(space);
    const waiting = space.membership.members.filter((m) => !kems.has(m.acct) && !kemPubOk(m.kemPub)).map((m) => m.acct);
    return { waiting, invalid: waiting.filter((acct) => this.kemCache.get(kemCacheKey(acct, space.membership.nodes || []))?.invalid) };
  }

  /**
   * Replace the profile key so its current key was never in a v1 grant. Sync does this by itself once nobody is
   * waiting (autoUpgrade); `anyway` does it now, and those still waiting get no grant until their app publishes a
   * usable key (catchUpGrants).
   */
  async upgradeSharing(space, { anyway = false } = {}) {
    if (!space.canManage()) throw new Error('Only the owner or a manager can do this');
    const status = await this.keyUpgrade(space);
    if (!status) return false;
    if (status.waiting.length && !anyway) throw new Error(`${status.waiting.length === 1 ? 'One person needs' : `${status.waiting.length} people need`} to open Evolve Health once first`);
    await this.rotateKeys(space);
    return true;
  }

  /**
   * During sync with the home node on the owner's device: a document naming its home node by address only gets the
   * node's id (`homeId`, by which the node knows it is home), as an ordinary change; it is missing when the node did
   * not answer `/v1/info` at the change that named it. Only once a newer app wrote `home`: a profile an older app
   * still changes stays as it is. Tried every few minutes at most, and only with the id the node gives now, never one
   * another of the profile's nodes gives (homeIdOf): no answer, and nothing changes.
   */
  async nameHome(space, url) {
    const doc = space.membership;
    if (doc.owner !== this.session.acct || doc.home !== url || doc.homeId !== undefined) return;
    if (Date.now() - (this.homeNamed.get(space.id) || 0) < KEM_RETRY_MS) return;
    this.homeNamed.set(space.id, Date.now());
    const id = await this.homeIdOf(url, doc.nodes);
    if (!id) return;
    await this.updateMembership(space, (d) => {
      if (d.home !== url || d.homeId !== undefined) throw new MembershipError('conflict'); // changed meanwhile
      return { ...d, homeId: id };
    }, { retry: false }).catch(() => {});
  }

  /** During sync on the owner's or a manager's device: the key upgrade, as soon as nobody is waiting. */
  async autoUpgrade(space) {
    if (!needsKeyUpgrade(space.membership) || Date.now() - (this.upgradeTried.get(space.id) || 0) < KEM_RETRY_MS) return;
    this.upgradeTried.set(space.id, Date.now());
    const status = await this.keyUpgrade(space);
    // A node refusing it (another device upgraded first) is not a sync problem: the next sync loads that change.
    if (status && (!status.waiting.length || keyExposedAfterUpgrade(space.membership))) await this.rotateKeys(space).catch(() => {});
  }

  async members(space) {
    const meta = await openMeta(space.membership, space.rawKeys);
    return space.membership.members.map((m) => ({ ...m, name: meta.names?.[m.acct] || (m.acct === this.session.acct ? 'You' : 'Unnamed'), you: m.acct === this.session.acct }));
  }

  async createInvite(space, { role, label }) {
    if (!space.canManage()) throw new Error('Only the owner or a manager can invite people');
    if (role === 'manager' && space.membership.owner !== this.session.acct) throw new Error('Only the owner can add managers');
    const nodes = space.membership.nodes || [];
    if (!nodes.length) throw new Error('Add a sync node first: invites travel through a node you both can reach');
    if (!this.session.kemPub) throw new Error('This device has no ML-KEM key yet, which invites need. Lock Evolve Health and unlock it again to make one.');
    const invite = {
      id: randomId(12), space: space.id, secret: b64url(randomBytes(16)), role, label, createdAt: Date.now(), expiresAt: Date.now() + INVITE_DAYS * 86400000,
      mv: space.membership.version, // what a request it brings is decided against (approveRequest)
    };
    this.keyring.invites[invite.id] = invite;
    await this.persistKeyring();
    // The invited person seals their reply to this account's X25519 and ML-KEM keys; the ML-KEM key is too large
    // for the link (and its QR code), so they fetch it from the node and check it against `oq`.
    for (const url of nodes) await this.syncAccount(url).catch(() => {});
    const payload = {
      v: 1, n: nodes, o: this.session.acct, os: this.session.signPub, ob: this.session.boxPub, oq: b64url(await sha256(fromB64url(this.session.kemPub))),
      w: space.membership.owner, s: space.id, mv: space.membership.version, hm: space.membership.homeMoved || 0, // pins (syncPending)
      i: invite.id, k: invite.secret, r: role, l: space.profile.name || 'a profile', f: this.keyring.name || '', x: invite.expiresAt,
    };
    return { invite, code: b64url(utf8(JSON.stringify(payload))) };
  }

  async cancelInvite(id) { this.forgetDecided([], [id]); await this.persistKeyring(); }

  /**
   * Requests and invites decided here: gone from this keyring, and from any merged with it later (keepDecided). Other
   * replies to an invite decided this way (someone else had the link) go with it; a declined request leaves its
   * invite open.
   */
  forgetDecided(requestIds, inviteIds) {
    const k = this.keyring, now = Date.now();
    const gone = Object.fromEntries([
      ...requestIds.map((id) => [id, now + DECIDED_DAYS * 86400000]),
      ...inviteIds.map((id) => [id, k.invites[id]?.expiresAt ?? now + INVITE_DAYS * 86400000]),
    ]);
    for (const id of inviteIds) delete k.invites[id];
    k.requests = (k.requests || []).filter((r) => !requestIds.includes(r.id) && !inviteIds.includes(r.invite));
    const decided = keepDecided(k.decided, gone);
    if (Object.keys(decided).length) k.decided = decided; else delete k.decided;
  }

  static parseInvite(code) {
    const p = JSON.parse(fromUtf8(fromB64url(code)));
    if (p.v !== 1 || !p.o || !p.s || !p.i || !p.k || !Array.isArray(p.n)) throw new Error('That invite link is incomplete');
    return p;
  }

  inviteMac(p, me) {
    return hmac(fromB64url(p.k), canonicalJSON({ invite: p.i, space: p.s, acct: me.acct, signPub: me.signPub, boxPub: me.boxPub, kemPub: me.kemPub, kemSig: me.kemSig, name: me.name }));
  }

  /** The inviter's ML-KEM key from a node that stores hybrid inbox messages, checked against the invite. */
  async inviterKem(p, url) {
    const node = this.client(url);
    if (!(await node.info())?.features?.includes('hybrid-box')) {
      throw new Error('The invite’s node needs an update (Evolve Health node 0.3.0 or later) before it can pass on your request.');
    }
    const pub = await node.request('GET', `/v1/accounts/${p.o}/public`);
    if (pub.signPub !== p.os || pub.boxPub !== p.ob || !await validKem(p.o, p.os, pub.kemPub, pub.kemSig)
      || (p.oq && b64url(await sha256(fromB64url(pub.kemPub))) !== p.oq)) {
      throw new Error('The node does not have the keys this invite names. Ask for a new invite.');
    }
    return pub.kemPub;
  }

  /** The invited person accepts: their public keys go to the owner's inbox, sealed to the owner. */
  async acceptInvite(code, { name } = {}) {
    const p = Vault.parseInvite(code);
    if (p.x < Date.now()) throw new Error('This invite has expired. Ask for a new one.');
    if (p.o === this.session.acct || (p.w || p.o) === this.session.acct) throw new Error('This invite is for someone else: you made it');
    if (this.spaces.has(p.s)) throw new Error('You already have access to this profile');
    if (await accountIdFor(fromB64url(p.os)) !== p.o) throw new Error('The invite’s owner key does not match');
    const nodes = p.n.map(normalizeNodeUrl); // kept on the pending entry and the shared profile, not as defaults
    const me = { acct: this.session.acct, signPub: this.session.signPub, boxPub: this.session.boxPub, kemPub: this.session.kemPub, kemSig: this.session.kemSig, name: name || this.keyring.name || '' };
    const mac = b64url(await this.inviteMac(p, me));
    const message = { type: 'invite-accept', invite: p.i, space: p.s, ...me, mac };
    const safety = await safetyCode({ acct: p.o, signPub: p.os, boxPub: p.ob }, me);
    this.keyring.pending = [...(this.keyring.pending || []).filter((x) => x.space !== p.s),
      { space: p.s, owner: p.w || p.o, inviter: p.o, inviterSign: p.os, inviterBox: p.ob, nodes, inviteId: p.i, label: p.l, from: p.f, role: p.r, at: Date.now(), code: safety,
        ...(Number.isSafeInteger(p.mv) && Number.isSafeInteger(p.hm) && { version: p.mv, homeMoved: p.hm }) }];
    await this.persistKeyring();
    let sent = false, lastError;
    for (const url of nodes) {
      try {
        await this.syncAccount(url);
        const kemPub = await this.inviterKem(p, url);
        const sealed = await boxFor({ boxPub: p.ob, kemPub }, utf8(JSON.stringify(message)), `inbox|${p.o}`);
        await this.client(url).request('POST', `/v1/accounts/${p.o}/inbox`, { body: sealed });
        sent = true;
        break;
      } catch (err) { lastError = err; }
    }
    if (!sent) throw lastError || new Error('Could not reach the invite’s node');
    return { code: safety };
  }

  async processInbox(url) {
    const node = this.client(url);
    const { messages } = await node.request('GET', `/v1/accounts/${this.session.acct}/inbox`, { session: this.session });
    let changed = false;
    for (const msg of messages) {
      try {
        const body = JSON.parse(fromUtf8(await unbox(this.session, msg, `inbox|${this.session.acct}`)));
        const invite = this.keyring.invites[body.invite];
        if (body.type === 'invite-accept' && invite && invite.space === body.space && invite.expiresAt > Date.now()) {
          const expected = await this.inviteMac({ i: invite.id, s: invite.space, k: invite.secret }, body);
          if (equalBytes(expected, fromB64url(body.mac)) && await accountIdFor(fromB64url(body.signPub)) === body.acct) {
            // A reply from an app without ML-KEM keys carries none. One whose key fails the check, or its signature, is
            // kept as a reply without a key: they join with no grant and are caught up once their app publishes a usable one.
            const kem = await validKem(body.acct, body.signPub, body.kemPub, body.kemSig) ? { kemPub: body.kemPub, kemSig: body.kemSig } : {};
            this.forgetDecided((this.keyring.requests || []).filter((r) => r.acct === body.acct && r.space === body.space).map((r) => r.id), []); // an earlier reply of theirs
            this.keyring.requests = [...this.keyring.requests, {
              id: randomId(8), invite: invite.id, space: invite.space, role: invite.role, label: invite.label,
              v: Math.max(invite.mv || 0, this.spaces.get(invite.space)?.membership.version || 0), // the document it came in on
              acct: body.acct, signPub: body.signPub, boxPub: body.boxPub, ...kem, name: body.name, at: msg.at,
              code: await safetyCode({ acct: this.session.acct, signPub: this.session.signPub, boxPub: this.session.boxPub }, body),
            }];
            changed = true;
          }
        }
      } catch { /* unreadable or forged messages are dropped */ }
      await node.request('DELETE', `/v1/accounts/${this.session.acct}/inbox/${msg.id}`, { session: this.session });
    }
    if (changed) { await this.persistKeyring(); this.emit('request'); }
  }

  requests() { return (this.keyring?.requests || []).filter((r) => this.spaces.has(r.space)); }

  async declineRequest(id) {
    this.forgetDecided([id], []); // the invite stays open: the person it was for may still use it
    await this.persistKeyring();
  }

  async approveRequest(id) {
    const req = (this.keyring.requests || []).find((r) => r.id === id);
    const space = req && this.spaces.get(req.space);
    if (!space) throw new Error('That request is no longer valid');
    needKey(space);
    const from = space.membership.version; // the document the person approves on
    const since = req.v ?? from; // the document the request came in on (a request from before it was kept: as above)
    const member = { acct: req.acct, role: req.role, signPub: req.signPub, boxPub: req.boxPub, since: Date.now() };
    // A request from an app without ML-KEM keys: their key may be on a node by now. Without one they join with
    // no grant, and get it once they publish a key (catchUpGrants); until then the profile stays pending for them.
    const kem = kemPubOk(req.kemPub) ? { kemPub: req.kemPub, kemSig: req.kemSig } : await this.lookupKem(member, space.membership.nodes || []);
    if (kem) Object.assign(member, kem);
    await this.updateMembership(space, async (doc) => { // all from `doc`, the document it changes (see onLatest)
      // Since the request came in, another device approved them, or approved and removed them: that decision stays.
      const m = memberOf(doc, req.acct);
      if (m?.addedIn > since || doc.former?.some((f) => f.acct === req.acct && f.removedIn > since)) throw new MembershipError('decided');
      // Listed meanwhile by an app that does not say when: perhaps as they already were, so try again (as for a member).
      if (m && m.addedIn === undefined && doc.version > from) throw new MembershipError('conflict');
      needKey(space, doc);
      const before = doc.former?.find((m) => m.acct === req.acct);
      if (member.role === 'viewer') member.writeUntil = before ? before.writeUntil ?? before.removed : 0;
      const names = (await openMeta(doc, space.rawKeys)).names || {};
      member.addedIn = doc.version + 1;
      doc.members = [...doc.members.filter((m) => m.acct !== member.acct), member];
      doc.former = (doc.former || []).filter((m) => m.acct !== member.acct);
      if (member.role === 'manager') doc.certs = { ...doc.certs, [member.acct]: await certifyManager(this.session, doc, member) };
      doc.grants = { ...doc.grants };
      if (kemPubOk(member.kemPub)) doc.grants[member.acct] = await grantFor(doc.space, member, space.rawKeys, space.otherKeys);
      else delete doc.grants[member.acct];
      doc.meta = await sealMeta(doc, space.rawKeys, { names: { ...names, [member.acct]: req.name || req.label || 'Caregiver' } });
      return doc;
    }).catch(async (err) => {
      // Decided on another device: off the list here too.
      if (err instanceof MembershipError && err.reason === 'decided') { this.forgetDecided([req.id], [req.invite]); await this.persistKeyring(); }
      throw err;
    });
    this.forgetDecided([req.id], [req.invite]);
    await this.persistKeyring();
  }

  async changeRole(space, acct, role) {
    needKey(space);
    await this.updateMembership(space, async (doc) => {
      const m = doc.members.find((x) => x.acct === acct);
      if (!m) throw new MembershipError('conflict'); // removed meanwhile
      if (m.role === 'owner') throw new Error('That person\u2019s access cannot be changed');
      needKey(space, doc);
      const names = (await openMeta(doc, space.rawKeys)).names || {}; // from the document it changes (see onLatest)
      if (role !== 'viewer') delete m.writeUntil;
      else if (m.role !== 'viewer') m.writeUntil = this.clock.time(); // what they wrote until now stays valid
      m.role = role;
      const certs = { ...doc.certs };
      if (role === 'manager') certs[acct] = await certifyManager(this.session, doc, m); else delete certs[acct];
      doc.certs = certs;
      doc.meta = await sealMeta(doc, space.rawKeys, { names });
      return doc;
    });
  }

  /** Remove someone and rotate the profile key: what a device writes once it has the new membership is unreadable to them. */
  async removeMember(space, acct) {
    await this.rotateKeys(space, (doc, names) => {
      const m = doc.members.find((x) => x.acct === acct);
      if (!m) throw new MembershipError('conflict'); // removed meanwhile
      if (m.role === 'owner') throw new Error('The owner cannot be removed');
      doc.members = doc.members.filter((x) => x.acct !== acct);
      const writeUntil = m.role === 'viewer' ? m.writeUntil ?? doc.updatedAt : this.clock.time();
      doc.former = [...(doc.former || []), { acct: m.acct, signPub: m.signPub, removed: Date.now(), removedIn: doc.version + 1, writeUntil }];
      const certs = { ...doc.certs }; delete certs[acct]; doc.certs = certs;
      delete names[acct];
    });
  }

  /** Invited person: check whether the owner has approved, then load the profile. */
  async syncPending(url) {
    for (const p of [...(this.keyring.pending || [])]) {
      if (!p.nodes.includes(url) || this.spaces.has(p.space)) continue;
      let granted = null;
      // Pinned to the invite link: an older link follows a home move only to a node it lists.
      const pins = { owner: p.owner, version: p.version, homeMoved: p.homeMoved ?? Number.MAX_SAFE_INTEGER };
      const { membership, problem } = await this.homeDocument(p.space, pins, new Set([url, ...p.nodes]), async (doc) => {
        // The person who invited us must hold the keys named in the invite and be allowed to add people.
        const inviter = memberOf(doc, p.inviter);
        if (!inviter || inviter.signPub !== p.inviterSign || inviter.boxPub !== p.inviterBox || ROLES[inviter.role] < ROLES.manager) {
          throw new Error('The shared profile does not match the invite');
        }
        granted = memberOf(doc, this.session.acct) && await this.openMyGrant(doc);
        return Boolean(granted);
      });
      if (!membership || this.spaces.has(p.space)) { if (problem) throw new Error(problem[1]); continue; }
      const me = memberOf(membership, this.session.acct);
      const entry = { role: me.role, owner: p.owner, kind: membership.kind, nodes: membership.nodes, addedAt: Date.now() };
      pin(entry, membership);
      const { keys } = await takeKeys(entry, granted, membership);
      this.keyring.spaces[p.space] = entry;
      this.keyring.pending = this.keyring.pending.filter((x) => x.space !== p.space);
      await this.persistKeyring();
      await this.adoptSpace(p.space, membership, keys);
      this.emit('joined');
    }
  }

  // ---- shares for professionals, hosted on a node ----

  /** `pinHash`: for shares with a PIN, so the node can check it (see `pinProof` in share/package.mjs). */
  async publishShare(url, bytes, expiresAt, pinHash) {
    const id = randomId(16);
    if (pinHash && !(await this.client(url).request('GET', '/v1/info'))?.features?.includes('share-pin')) {
      // An older node would hand the share to anyone with the link, without the PIN or a try limit.
      throw new Error('This node does not check share PINs (it needs Evolve Health node 0.2.0 or later). Update the node, or send a self-contained link or a file instead.');
    }
    const headers = { 'eh-expires': String(expiresAt), ...(pinHash && { 'eh-pin-hash': pinHash }) };
    await this.client(url).request('PUT', `/v1/shares/${id}`, { session: this.session, body: bytes, headers });
    return id;
  }
  withdrawShare(url, id) { return this.client(url).request('DELETE', `/v1/shares/${id}`, { session: this.session }); }
  shareLog(url, id) { return this.client(url).request('GET', `/v1/shares/${id}/log`, { session: this.session }); }
}

export { ROLES };
