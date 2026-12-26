// Evolve Health storage node: the request logic, independent of transport and storage.
//
// A node stores only ciphertext plus the public metadata needed to enforce access: account public
// keys (Ed25519, X25519 and a signed ML-KEM-1024 key), profile membership documents and opaque,
// padded operations and file chunks. It never
// receives a passphrase, a Secret Key or a profile key. Anyone can run one; people can use several.
import { b64url, fromB64url, fromUtf8, utf8, randomId } from '../lib/bytes.mjs';
import { sha256, verify, accountIdFor } from '../lib/crypto.mjs';
import { checkMembership, homeOf, kemPubOk, ROLES } from './../core/membership.mjs';

export const NODE_VERSION = '0.3.0';
const ID = /^[A-Za-z0-9_-]{16,64}$/;
const KEY = /^[A-Za-z0-9_-]{43}$/; // 32 bytes, base64url
const KEM_PUB = /^[A-Za-z0-9_-]{2091}$/; // ML-KEM-1024 ciphertext: 1,568 bytes
const SIG = /^[A-Za-z0-9_-]{86}$/; // Ed25519 signature: 64 bytes
const EPK = /^[A-Za-z0-9_-]{43}$/; // X25519 public key: 32 bytes
const B64URL = /^[A-Za-z0-9_-]*$/;
const DAY = 86400000;
// Every profile is charged at least this much for its membership document, so the document can grow
// (removing someone rewraps keys for everyone left) without hitting the quota.
const MEMBERSHIP_RESERVE = 16 * 1024;
const COPY_AHEAD = 64; // the most versions a copy may skip, unless the owner's and with a new key (a home move)
// Charged per stored operation on top of its envelope: the sequence number and the id index written with it.
const OP_OVERHEAD = 128;

export const DEFAULT_CONFIG = {
  name: 'Evolve Health node',
  registration: 'open', // 'open' or 'code'
  registrationCodes: [],
  maxAccounts: 10000,
  quotaBytes: 2 * 1024 ** 3,
  maxShareBytes: 64 * 1024 ** 2,
  maxShareDays: 366,
  maxOpBytes: 1024 * 1024,
  inboxLimit: 200,
  inboxMessageBytes: 16384,
  maxPinTries: 5,
  clockSkewMs: 5 * 60 * 1000,
};

export class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const json = (status, value) => ({ status, json: value });
const pad12 = (n) => String(n).padStart(12, '0');

/** Request-signature string. Clients sign exactly this with their account's Ed25519 key. */
export async function signedString(method, path, t, body) {
  return `EH1\n${method.toUpperCase()}\n${path}\n${t}\n${b64url(await sha256(body || new Uint8Array()))}`;
}

export class StorageNode {
  constructor({ kv, now = () => Date.now(), config = {} }) {
    this.kv = kv;
    this.now = now;
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.locks = new Map();
    this.lastSweep = 0;
    this.usedSignatures = new Map(); // signature -> when its timestamp stops being accepted
  }

  /** Serialize work per key (appends and usage counters must not interleave). */
  async locked(key, fn) {
    const run = (this.locks.get(key) || Promise.resolve()).then(fn);
    const tail = run.catch(() => {}); // the next caller waits for this one, whatever its outcome
    this.locks.set(key, tail);
    try { return await run; } finally {
      if (this.locks.get(key) === tail) this.locks.delete(key); // nobody queued behind us
    }
  }

  async handle({ method, path, headers = {}, body }) {
    try {
      body = body || new Uint8Array();
      if (this.now() - this.lastSweep > 10 * 60000) { this.lastSweep = this.now(); await this.sweep(); }
      return await this.route(method.toUpperCase(), path, lower(headers), body);
    } catch (err) {
      if (err instanceof HttpError) return json(err.status, { error: err.message });
      this.config.onError?.(err);
      return json(500, { error: 'Internal error' });
    }
  }

  async route(method, path, headers, body) {
    const url = new URL(path, 'http://node');
    const parts = url.pathname.split('/').filter(Boolean);
    if (parts[0] !== 'v1') throw new HttpError(404, 'Not found');
    const [, area, id, sub, item] = parts;
    const ctx = { method, path: url.pathname + url.search, headers, body, url };

    if (area === 'info' && method === 'GET') return json(200, await this.info());
    if (area === 'accounts' && id) {
      checkId(id);
      if (!sub && method === 'PUT') return this.putAccount(ctx, id);
      if (!sub && method === 'DELETE') return this.deleteAccount(ctx, id);
      if (sub === 'public' && method === 'GET') return this.accountPublic(id);
      if (sub === 'header' && method === 'GET') return this.accountHeader(ctx, id);
      if (sub === 'inbox' && !item && method === 'POST') return this.inboxPost(ctx, id);
      if (sub === 'inbox' && !item && method === 'GET') return this.inboxList(ctx, id);
      if (sub === 'inbox' && item && method === 'DELETE') return this.inboxDelete(ctx, id, item);
    }
    if (area === 'spaces' && id) {
      checkId(id);
      if (!sub && method === 'PUT') return this.putSpace(ctx, id);
      if (!sub && method === 'GET') return this.getSpace(ctx, id);
      if (!sub && method === 'DELETE') return this.deleteSpace(ctx, id);
      if (sub === 'ops' && method === 'POST') return this.pushOps(ctx, id);
      if (sub === 'ops' && method === 'GET') return this.pullOps(ctx, id);
      if (sub === 'blobs' && item === undefined && method === 'POST') return this.missingBlobs(ctx, id);
      if (sub === 'blobs' && item && method === 'PUT') return this.putBlob(ctx, id, item);
      if (sub === 'blobs' && item && method === 'GET') return this.getBlob(ctx, id, item);
    }
    if (area === 'shares' && id) {
      checkId(id);
      if (!sub && method === 'PUT') return this.putShare(ctx, id);
      if (!sub && method === 'GET') return this.getShare(ctx, id);
      if (!sub && method === 'DELETE') return this.deleteShare(ctx, id);
      if (sub === 'log' && method === 'GET') return this.shareLog(ctx, id);
    }
    throw new HttpError(404, 'Not found');
  }

  /** This node's id, made at random once: a membership document names its home node by it (`homeId`). */
  id() {
    return (this.idMade ??= (async () => {
      const kept = await this.kv.getJSON('node/id');
      if (kept?.id) return kept.id;
      const id = randomId(16);
      await this.kv.putJSON('node/id', { id });
      return id;
    })());
  }

  async info() {
    const c = this.config;
    return {
      software: 'evolve-health-node', version: NODE_VERSION, id: await this.id(), name: c.name, registration: c.registration,
      // share-pin: checks the PIN of hosted shares and deletes them after maxPinTries wrong tries.
      // hybrid-box: stores accounts' ML-KEM keys and hybrid (X25519 + ML-KEM-1024) inbox messages.
      features: ['share-pin', 'hybrid-box'],
      limits: { quotaBytes: c.quotaBytes, maxShareBytes: c.maxShareBytes, maxShareDays: c.maxShareDays },
    };
  }

  // ---- authentication ----

  async authenticate(ctx, { pub } = {}) {
    const auth = ctx.headers.authorization || '';
    const m = /^EH1 acct=([A-Za-z0-9_-]{22}),t=(\d{10,16}),sig=([A-Za-z0-9_-]{86})$/.exec(auth); // Ed25519: 64 bytes
    if (!m) throw new HttpError(401, 'Signed request required');
    const [, acct, t, sig] = m;
    // base64url leaves spare bits in the last character: only the canonical spelling is accepted, so the
    // same signature cannot pass as a new request below.
    if (b64url(fromB64url(sig)) !== sig) throw new HttpError(401, 'Bad request signature');
    if (Math.abs(this.now() - Number(t)) > this.config.clockSkewMs) throw new HttpError(401, 'Request time is too far from the node clock');
    const account = pub ? null : await this.kv.getJSON(`account/${acct}`);
    const key = pub || account?.signPub;
    if (!key) throw new HttpError(401, 'Unknown account on this node');
    if (!await verify(key, sig, await signedString(ctx.method, ctx.path, t, ctx.body))) throw new HttpError(401, 'Bad request signature');
    // A signed change is accepted once. Clients sign every request afresh; reads may repeat, since two
    // identical reads in the same millisecond carry the same signature.
    if (ctx.method !== 'GET') {
      if (this.usedSignatures.has(sig)) throw new HttpError(401, 'This signed request was already used');
      const now = this.now();
      if (this.usedSignatures.size > 10000) for (const [s, until] of this.usedSignatures) if (until < now) this.usedSignatures.delete(s);
      this.usedSignatures.set(sig, Number(t) + this.config.clockSkewMs);
    }
    return { acct, account };
  }

  // ---- accounts ----

  async putAccount(ctx, acct) {
    const req = parseJSON(ctx.body);
    const existing = await this.kv.getJSON(`account/${acct}`);
    const pub = existing?.signPub || req.signPub;
    if (typeof pub !== 'string' || await accountIdFor(fromB64url(pub)) !== acct) throw new HttpError(400, 'Account id does not match its key');
    const auth = await this.authenticate(ctx, { pub });
    if (auth.acct !== acct) throw new HttpError(403, 'Not your account');
    if (!req.header || typeof req.header.c !== 'string' || !Number.isSafeInteger(req.header.version)) throw new HttpError(400, 'Missing sealed keyring');
    if (req.header.c.length > 2 * 1024 * 1024) throw new HttpError(413, 'Keyring is too large');
    // Everything stored is checked by shape and counted against the account's quota.
    if ((req.kdf !== undefined || !existing) && !validKdf(req.kdf)) throw new HttpError(400, 'Bad key-stretching parameters');
    if ((req.authHash !== undefined || !existing) && !KEY.test(req.authHash)) throw new HttpError(400, 'Bad sign-in proof');
    if (!existing && (req.signPub !== pub || !KEY.test(req.boxPub))) throw new HttpError(400, 'Missing public keys');
    // The ML-KEM key must pass the FIPS 203 encapsulation key check; whoever uses it also checks the account's
    // signature (kemSig), which the node does not.
    if ((req.kemPub !== undefined || req.kemSig !== undefined) && !(kemPubOk(req.kemPub) && typeof req.kemSig === 'string' && SIG.test(req.kemSig))) throw new HttpError(400, 'Bad ML-KEM key');
    return this.locked(`account/${acct}`, async () => {
      const current = await this.kv.getJSON(`account/${acct}`);
      const kem = req.kemPub ? { kemPub: req.kemPub, kemSig: req.kemSig } : { kemPub: current?.kemPub, kemSig: current?.kemSig };
      const kept = { signPub: pub, boxPub: current?.boxPub ?? req.boxPub, ...kem, authHash: req.authHash ?? current?.authHash, kdf: req.kdf ?? current?.kdf, header: { version: req.header.version, c: req.header.c } };
      const bytes = utf8(JSON.stringify(kept)).length;
      if (!current) {
        if (this.config.registration === 'code' && !this.config.registrationCodes.includes(ctx.headers['eh-node-code'])) {
          throw new HttpError(403, 'This node needs a registration code from its operator');
        }
        const count = (await this.kv.list('account/')).length;
        if (count >= this.config.maxAccounts) throw new HttpError(403, 'This node is full');
        if (bytes > this.config.quotaBytes) throw new HttpError(507, 'Storage quota reached on this node');
        await this.kv.putJSON(`account/${acct}`, { acct, ...kept, createdAt: this.now(), usage: bytes, accountBytes: bytes });
        return json(201, { ok: true, version: req.header.version });
      }
      if (req.header.version <= current.header.version) return json(409, { error: 'Keyring version is not newer', version: current.header.version });
      // Counted but never refused: a keyring is at most 2 MiB, and refusing it would stop sync.
      const usage = Math.max(0, current.usage + bytes - (current.accountBytes ?? bytes));
      await this.kv.putJSON(`account/${acct}`, { ...current, ...kept, usage, accountBytes: bytes });
      return json(200, { ok: true, version: req.header.version });
    });
  }

  async accountPublic(acct) {
    const a = await this.kv.getJSON(`account/${acct}`);
    if (!a) throw new HttpError(404, 'Unknown account');
    return json(200, { acct, signPub: a.signPub, boxPub: a.boxPub, kemPub: a.kemPub, kemSig: a.kemSig });
  }

  /** The sealed keyring, for signing in on a new device. Requires proof of the Secret Key. */
  async accountHeader(ctx, acct) {
    const a = await this.kv.getJSON(`account/${acct}`);
    const token = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(ctx.headers.authorization || '')?.[1];
    if (a && !token) {
      // Signed requests from the account itself are also fine (for merging between devices).
      await this.authenticate(ctx);
    } else if (!a || b64url(await sha256(fromB64url(token))) !== a.authHash) {
      throw new HttpError(404, 'No account with that Emergency Kit on this node');
    }
    return json(200, { acct, signPub: a.signPub, boxPub: a.boxPub, kemPub: a.kemPub, kemSig: a.kemSig, kdf: a.kdf, header: a.header });
  }

  // ---- inbox: small sealed messages anyone may leave for an account (invite replies) ----

  async inboxPost(ctx, acct) {
    if (!await this.kv.getJSON(`account/${acct}`)) throw new HttpError(404, 'Unknown account');
    if (ctx.body.length > this.config.inboxMessageBytes) throw new HttpError(413, 'Message too large');
    const msg = parseJSON(ctx.body);
    // Hybrid { v: 2, e, k, c }, or X25519 alone { e, c } from apps before hybrid wrapping.
    const hybrid = msg.v === 2 && typeof msg.k === 'string' && KEM_PUB.test(msg.k) && typeof msg.e === 'string' && EPK.test(msg.e);
    if (typeof msg.e !== 'string' || typeof msg.c !== 'string' || !(hybrid || (msg.v === undefined && msg.k === undefined))) throw new HttpError(400, 'Messages must be sealed');
    return this.locked(`inbox/${acct}`, async () => {
      const keys = await this.kv.list(`inbox/${acct}/`);
      if (keys.length >= this.config.inboxLimit) throw new HttpError(429, 'Inbox is full');
      const id = `${pad12(this.now())}-${randomId(9)}`;
      await this.kv.putJSON(`inbox/${acct}/${id}`, { id, at: this.now(), ...(hybrid && { v: 2, k: msg.k }), e: msg.e, c: msg.c });
      return json(201, { id });
    });
  }

  async inboxList(ctx, acct) {
    const auth = await this.authenticate(ctx);
    if (auth.acct !== acct) throw new HttpError(403, 'Not your inbox');
    const out = [];
    for (const key of await this.kv.list(`inbox/${acct}/`)) out.push(await this.kv.getJSON(key));
    return json(200, { messages: out.filter(Boolean) });
  }

  async inboxDelete(ctx, acct, id) {
    const auth = await this.authenticate(ctx);
    if (auth.acct !== acct) throw new HttpError(403, 'Not your inbox');
    if (!/^[0-9]{12,16}-[A-Za-z0-9_-]{12}$/.test(id)) throw new HttpError(400, 'Bad message id');
    await this.kv.del(`inbox/${acct}/${id}`);
    return json(200, { ok: true });
  }

  // ---- profiles (spaces) ----

  async member(ctx, space, minRole) {
    const auth = await this.authenticate(ctx);
    const rec = await this.kv.getJSON(`space/${space}`);
    if (!rec) throw new HttpError(404, 'Unknown profile');
    const m = rec.membership.members.find((x) => x.acct === auth.acct);
    if (!m || ROLES[m.role] < ROLES[minRole]) throw new HttpError(403, 'Not a member with that access');
    return { ...auth, rec };
  }

  async putSpace(ctx, space) {
    const auth = await this.authenticate(ctx);
    const doc = parseJSON(ctx.body);
    if (doc.space !== space) throw new HttpError(400, 'Profile id mismatch');
    if (ctx.body.length > 4 * 1024 * 1024) throw new HttpError(413, 'Membership document too large');
    return this.locked(`space/${space}`, async () => {
      const rec = await this.kv.getJSON(`space/${space}`);
      if (!rec && doc.owner !== auth.acct) throw new HttpError(403, 'Only the owner can create a profile here');
      if (doc.signer !== auth.acct) throw new HttpError(403, 'Document must be signed by the uploader');
      const held = rec?.membership;
      if (held?.sig === doc.sig) return json(200, { ok: true, version: doc.version }); // sent again (its answer was lost)
      // A change names the document it was built on (`base`) and is taken only as the next version of the one held
      // here; otherwise 409, and the device loads this one. `copy`: a document the home node took, passed on. Neither:
      // an app from before 0.3.0, which may change only profiles that no newer app has changed. `based`, kept once
      // set: a newer app changed it here, or passed on a document it wrote (with `home` or `grantsV`); a copy of
      // an older app's document does not count, so the owner on that app can still change it.
      const base = ctx.url.searchParams.get('base');
      const copy = base === null && ctx.url.searchParams.has('copy');
      const based = Boolean(rec?.based) || base !== null || (copy && (doc.home !== undefined || doc.grantsV !== undefined));
      if (held && base !== null && base !== held.sig) throw new HttpError(409, 'Membership rejected: built on an older document');
      if (held && base === null && !copy && (rec.based || held.home !== undefined || held.grantsV !== undefined)) {
        throw new HttpError(422, 'Membership rejected: update Evolve Health to change this profile');
      }
      // The home node takes no copies but the owner's, however far ahead (a home node restored from a backup catches
      // up). Elsewhere a copy far ahead must be the owner's, with a new key, as a home move has.
      if (held && copy) {
        const owners = doc.signer === doc.owner, home = await this.isHome(held);
        const refused = (!owners && homeOf(doc) === homeOf(held) && home && 'the home node takes changes, not copies')
          || (doc.version > held.version + COPY_AHEAD && !(owners && (doc.epoch > held.epoch || home)) && 'too far ahead');
        if (refused) throw new HttpError(422, `Membership rejected: ${refused}`);
      }
      const problem = (held && base !== null && doc.version !== held.version + 1 && 'not the next version') || await checkMembership(doc, held || null);
      // 409 only when another change got there first (try again on top of it); a rule the document breaks is 422.
      if (problem) throw new HttpError(!rec ? 400 : problem === 'not newer' ? 409 : 422, `Membership rejected: ${problem}`);
      // Charged to the owner, at least MEMBERSHIP_RESERVE. Documents stored before this are charged from
      // their next change in size on.
      const docBytes = Math.max(ctx.body.length, MEMBERSHIP_RESERVE);
      const grow = docBytes - (rec ? rec.docBytes ?? docBytes : 0);
      if (grow > 0) await this.charge(doc.owner, grow);
      if (grow < 0) await this.refund(doc.owner, -grow);
      await this.kv.putJSON(`space/${space}`, { membership: doc, seq: rec?.seq || 0, bytes: (rec?.bytes || 0) + grow, docBytes, createdAt: rec?.createdAt || this.now(), ...(based && { based }) });
      return json(rec ? 200 : 201, { ok: true, version: doc.version });
    });
  }

  /** True when `doc` names this node as its home: by `homeId`, else by the configured public address. */
  async isHome(doc) {
    if (doc.homeId !== undefined) return doc.homeId === await this.id();
    return Boolean(this.config.publicUrl) && homeOf(doc) === this.config.publicUrl;
  }

  /** Owner only: erase a profile's membership, operations and file chunks from this node. */
  async deleteSpace(ctx, space) {
    const auth = await this.authenticate(ctx);
    return this.locked(`space/${space}`, async () => {
      const rec = await this.kv.getJSON(`space/${space}`);
      if (!rec) return json(200, { ok: true });
      if (rec.membership.owner !== auth.acct) throw new HttpError(403, 'Only the owner can delete a profile');
      for (const prefix of [`ops/${space}/`, `opid/${space}/`, `blob/${space}/`]) {
        for (const key of await this.kv.list(prefix)) await this.kv.del(key);
      }
      await this.kv.del(`space/${space}`);
      await this.locked(`account/${auth.acct}`, async () => {
        const a = await this.kv.getJSON(`account/${auth.acct}`);
        if (a) { a.usage = Math.max(0, a.usage - rec.bytes); await this.kv.putJSON(`account/${auth.acct}`, a); }
      });
      return json(200, { ok: true });
    });
  }

  /** Erase an account's keyring, inbox and shares. Profiles it owns must be deleted first, so the
   * storage they use stays counted (deleting and registering again would otherwise reset the quota). */
  async deleteAccount(ctx, acct) {
    const auth = await this.authenticate(ctx);
    if (auth.acct !== acct) throw new HttpError(403, 'Not your account');
    for (const key of await this.kv.list('space/')) {
      if ((await this.kv.getJSON(key))?.membership.owner === acct) throw new HttpError(409, 'Delete the profiles you own on this node first');
    }
    for (const key of await this.kv.list('share/')) {
      const meta = await this.kv.getJSON(key);
      if (meta?.creator === acct) await this.removeShare(meta);
    }
    for (const key of await this.kv.list(`inbox/${acct}/`)) await this.kv.del(key);
    await this.kv.del(`account/${acct}`);
    return json(200, { ok: true });
  }

  async getSpace(ctx, space) {
    const auth = await this.authenticate(ctx);
    const rec = await this.kv.getJSON(`space/${space}`);
    if (!rec) throw new HttpError(404, 'Unknown profile');
    // Former members get the membership document, never the records, so their devices can verify the
    // owner's signed removal instead of taking a node's word for it.
    const listed = (list) => (list || []).some((m) => m.acct === auth.acct);
    if (!listed(rec.membership.members) && !listed(rec.membership.former)) throw new HttpError(403, 'Not a member with that access');
    return json(200, { membership: rec.membership, seq: rec.seq, node: await this.id() }); // its id: a home node that lost its data has a new one
  }

  async charge(owner, bytes) {
    return this.locked(`account/${owner}`, async () => {
      const a = await this.kv.getJSON(`account/${owner}`);
      if (!a) throw new HttpError(403, 'Profile owner is not registered on this node');
      if (a.usage + bytes > this.config.quotaBytes) throw new HttpError(507, 'Storage quota reached on this node');
      a.usage += bytes;
      await this.kv.putJSON(`account/${owner}`, a);
    });
  }

  async refund(owner, bytes) {
    await this.locked(`account/${owner}`, async () => {
      const a = await this.kv.getJSON(`account/${owner}`);
      if (a) { a.usage = Math.max(0, a.usage - bytes); await this.kv.putJSON(`account/${owner}`, a); }
    });
  }

  async pushOps(ctx, space) {
    const { rec } = await this.member(ctx, space, 'contributor');
    const { ops } = parseJSON(ctx.body);
    if (!Array.isArray(ops) || ops.length > 500) throw new HttpError(400, 'Send between 1 and 500 operations');
    const doc = rec.membership;
    const keyOf = (acct) => (doc.members.find((m) => m.acct === acct) || doc.former?.find((m) => m.acct === acct))?.signPub;
    // Each envelope is checked on its own: one malformed or unsigned operation is skipped and counted,
    // so it cannot block the rest of a device's backlog.
    const valid = [];
    let rejected = 0;
    for (const env of ops) {
      const shaped = env && env.v === 1 && env.space === space && typeof env.id === 'string' && ID.test(env.id)
        && Number.isSafeInteger(env.epoch) && env.epoch > 0 && typeof env.author === 'string' && env.author.length <= 64
        && typeof env.c === 'string' && B64URL.test(env.c) && typeof env.sig === 'string' && env.sig.length <= 128 && env.c.length <= this.config.maxOpBytes;
      const pub = shaped && keyOf(env.author);
      if (!pub || !await verify(pub, env.sig, `EHop1|${env.space}|${env.id}|${env.epoch}|${env.author}|${env.c}`)) { rejected++; continue; }
      valid.push({ v: 1, space, id: env.id, epoch: env.epoch, author: env.author, c: env.c, sig: env.sig });
    }
    return this.locked(`space/${space}`, async () => {
      const current = await this.kv.getJSON(`space/${space}`);
      let added = 0, bytes = 0;
      const fresh = [];
      for (const env of valid) {
        if (await this.kv.has(`opid/${space}/${env.id}`)) continue;
        fresh.push(env); bytes += utf8(JSON.stringify(env)).length + OP_OVERHEAD; // everything written for it
      }
      if (bytes) await this.charge(current.membership.owner, bytes);
      for (const env of fresh) {
        current.seq += 1;
        await this.kv.putJSON(`ops/${space}/${pad12(current.seq)}`, { ...env, n: current.seq });
        await this.kv.putJSON(`opid/${space}/${env.id}`, { n: current.seq });
        added++;
      }
      current.bytes += bytes;
      await this.kv.putJSON(`space/${space}`, current);
      return json(200, { added, rejected, seq: current.seq });
    });
  }

  async pullOps(ctx, space) {
    const { rec } = await this.member(ctx, space, 'viewer');
    const after = Math.max(0, parseInt(ctx.url.searchParams.get('after') || '0', 10) || 0);
    const limit = Math.min(1000, Math.max(1, parseInt(ctx.url.searchParams.get('limit') || '500', 10) || 500));
    const ops = [];
    for (let n = after + 1; n <= rec.seq && ops.length < limit; n++) {
      const env = await this.kv.getJSON(`ops/${space}/${pad12(n)}`);
      if (env) ops.push(env);
    }
    const last = ops.length ? ops[ops.length - 1].n : after;
    return json(200, { ops, next: last, more: last < rec.seq });
  }

  async missingBlobs(ctx, space) {
    await this.member(ctx, space, 'viewer');
    const { hashes } = parseJSON(ctx.body);
    if (!Array.isArray(hashes) || hashes.length > 5000) throw new HttpError(400, 'Send up to 5000 hashes');
    const missing = [];
    for (const h of hashes) if (/^[A-Za-z0-9_-]{43}$/.test(h) && !await this.kv.has(`blob/${space}/${h}`)) missing.push(h);
    return json(200, { missing });
  }

  async putBlob(ctx, space, hash) {
    const { rec } = await this.member(ctx, space, 'contributor');
    if (!/^[A-Za-z0-9_-]{43}$/.test(hash) || b64url(await sha256(ctx.body)) !== hash) throw new HttpError(400, 'Chunk does not match its hash');
    if (await this.kv.has(`blob/${space}/${hash}`)) return json(200, { ok: true });
    await this.charge(rec.membership.owner, ctx.body.length);
    await this.kv.putBytes(`blob/${space}/${hash}`, ctx.body);
    await this.locked(`space/${space}`, async () => {
      const current = await this.kv.getJSON(`space/${space}`);
      if (current) { current.bytes += ctx.body.length; await this.kv.putJSON(`space/${space}`, current); }
    });
    return json(201, { ok: true });
  }

  async getBlob(ctx, space, hash) {
    await this.member(ctx, space, 'viewer');
    if (!/^[A-Za-z0-9_-]{43}$/.test(hash)) throw new HttpError(400, 'Bad hash');
    const bytes = await this.kv.getBytes(`blob/${space}/${hash}`);
    if (!bytes) throw new HttpError(404, 'Not on this node');
    return { status: 200, bytes };
  }

  // ---- shares for professionals: one sealed package, deletable, with an open counter ----

  async putShare(ctx, id) {
    const auth = await this.authenticate(ctx);
    if (ctx.body.length > this.config.maxShareBytes) throw new HttpError(413, 'Share is larger than this node allows');
    const expires = Number(ctx.headers['eh-expires']);
    const maxExpiry = this.now() + this.config.maxShareDays * DAY;
    if (!Number.isFinite(expires) || expires <= this.now() || expires > maxExpiry) throw new HttpError(400, `Shares must expire within ${this.config.maxShareDays} days`);
    const pinHash = ctx.headers['eh-pin-hash'];
    if (hasPin(ctx.body) && !/^[A-Za-z0-9_-]{43}$/.test(pinHash || '')) throw new HttpError(400, 'A share with a PIN needs its PIN check: update Evolve Health and share again');
    if (await this.kv.has(`share/${id}`)) throw new HttpError(409, 'Share id already used');
    await this.charge(auth.acct, ctx.body.length);
    await this.kv.putBytes(`sharedata/${id}`, ctx.body);
    await this.kv.putJSON(`share/${id}`, { id, creator: auth.acct, size: ctx.body.length, createdAt: this.now(), expiresAt: expires, opens: [], ...(hasPin(ctx.body) && { pinHash, pinFailures: 0 }) });
    return json(201, { id, expiresAt: expires });
  }

  async getShare(ctx, id) {
    const meta = await this.kv.getJSON(`share/${id}`);
    if (!meta || meta.expiresAt <= this.now()) {
      if (meta) await this.removeShare(meta);
      throw new HttpError(404, 'This share has expired or was withdrawn');
    }
    const bytes = await this.kv.getBytes(`sharedata/${id}`);
    if (!meta.pinHash && bytes && hasPin(bytes)) {
      // Stored before nodes checked PINs: handing it out would let anyone with the link guess the PIN offline.
      throw new HttpError(410, 'This share was made with an older version of Evolve Health and can no longer be opened. Ask the person who shared it for a new link.');
    }
    const proof = ctx.headers['eh-share-pin'];
    if (meta.pinHash && !proof) throw new HttpError(401, 'This share needs its PIN');
    return this.locked(`share/${id}`, async () => {
      const m = await this.kv.getJSON(`share/${id}`);
      if (!m) throw new HttpError(404, 'This share has expired or was withdrawn');
      if (m.pinHash) {
        const ok = /^[A-Za-z0-9_-]{43}$/.test(proof) && equalText(b64url(await sha256(fromB64url(proof))), m.pinHash);
        m.pinFailures = ok ? 0 : (m.pinFailures || 0) + 1;
        if (m.pinFailures >= this.config.maxPinTries) {
          await this.removeShare(m);
          throw new HttpError(410, 'Too many wrong PINs: the share was deleted. Ask the person who shared it for a new link.');
        }
        if (!ok) {
          await this.kv.putJSON(`share/${id}`, m);
          const left = this.config.maxPinTries - m.pinFailures;
          throw new HttpError(403, `That PIN is not right. ${left} ${left === 1 ? 'try' : 'tries'} left before the share is deleted.`);
        }
      }
      m.opens = [...m.opens, this.now()].slice(-100); // times only; no addresses are recorded
      await this.kv.putJSON(`share/${id}`, m);
      return { status: 200, bytes, headers: { 'eh-expires': String(meta.expiresAt) } };
    });
  }

  async shareMeta(ctx, id) {
    const auth = await this.authenticate(ctx);
    const meta = await this.kv.getJSON(`share/${id}`);
    if (!meta) throw new HttpError(404, 'Share not found');
    if (meta.creator !== auth.acct) throw new HttpError(403, 'Not your share');
    return meta;
  }

  async shareLog(ctx, id) {
    const meta = await this.shareMeta(ctx, id);
    return json(200, { opens: meta.opens, expiresAt: meta.expiresAt, createdAt: meta.createdAt });
  }

  async deleteShare(ctx, id) {
    await this.removeShare(await this.shareMeta(ctx, id));
    return json(200, { ok: true });
  }

  async removeShare(meta) {
    await this.kv.del(`sharedata/${meta.id}`);
    await this.kv.del(`share/${meta.id}`);
    await this.locked(`account/${meta.creator}`, async () => {
      const a = await this.kv.getJSON(`account/${meta.creator}`);
      if (a) { a.usage = Math.max(0, a.usage - meta.size); await this.kv.putJSON(`account/${meta.creator}`, a); }
    });
  }

  async sweep() {
    for (const key of await this.kv.list('share/')) {
      const meta = await this.kv.getJSON(key);
      if (meta && meta.expiresAt <= this.now()) await this.removeShare(meta);
    }
  }
}

function checkId(id) { if (!ID.test(id)) throw new HttpError(400, 'Bad id'); }
function validKdf(k) {
  return k !== null && typeof k === 'object' && k.alg === 'argon2id' && /^[A-Za-z0-9_-]{22}$/.test(k.salt)
    && [k.m, k.t, k.p].every((n) => Number.isSafeInteger(n) && n > 0 && n <= 4194304) && JSON.stringify(k).length <= 256;
}
/** Share packages start with [format version 1, has PIN]. */
const hasPin = (bytes) => bytes.length > 1 && bytes[0] === 1 && bytes[1] === 1;
function equalText(a, b) {
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.min(a.length, b.length); i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function lower(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) out[k.toLowerCase()] = v;
  return out;
}
function parseJSON(body) {
  try { return JSON.parse(fromUtf8(body)); } catch { throw new HttpError(400, 'Body must be JSON'); }
}

// ---- key-value stores ----

/** In-memory store (tests and the sample vault). */
export class MemoryKV {
  constructor() { this.map = new Map(); }
  async getJSON(k) { const v = this.map.get(k); return v === undefined ? null : JSON.parse(v); }
  async putJSON(k, v) { this.map.set(k, JSON.stringify(v)); }
  async getBytes(k) { const v = this.map.get(k); return v instanceof Uint8Array ? v.slice() : null; }
  async putBytes(k, v) { this.map.set(k, v.slice()); }
  async has(k) { return this.map.has(k); }
  async del(k) { this.map.delete(k); }
  async list(prefix) { return [...this.map.keys()].filter((k) => k.startsWith(prefix)).sort(); }
}

