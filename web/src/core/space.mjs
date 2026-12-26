// A profile's records (one person or one pet). Every change is an operation: the whole record,
// encrypted with the profile key, padded to a size bucket and signed by its author. The current
// state is the newest operation per record (last-writer-wins on a hybrid logical clock), so
// devices and storage nodes can exchange operations in any order and still agree.
import { b64url, fromB64url, utf8, fromUtf8, randomId, concat } from '../lib/bytes.mjs';
import { aesKey, seal, open, sign, verify, pad, unpad, sha256 } from '../lib/crypto.mjs';
import { ROLES } from './membership.mjs';
import { readRecord, unfit } from '../health/model.mjs';

/** Operations dated further ahead of this device's clock wait until then (twice the nodes' request skew). */
export const MAX_AHEAD_MS = 10 * 60 * 1000;
const COUNTER_MAX = 36 ** 4 - 1; // four base-36 digits
export const hlcTime = (hlc) => parseInt(hlc.slice(0, 9), 36);

export class Clock {
  constructor(device) { this.device = device; this.last = 0; this.counter = 0; }
  now() {
    const ms = Date.now();
    if (ms > this.last) { this.last = ms; this.counter = 0; } else if (this.counter < COUNTER_MAX) this.counter++; else { this.last++; this.counter = 0; }
    return `${this.last.toString(36).padStart(9, '0')}.${this.counter.toString(36).padStart(4, '0')}.${this.device}`;
  }
  /** Milliseconds no earlier than any reading this clock made or observed. */
  time() { return Math.max(Date.now(), this.last); }
  observe(hlc) {
    const [ms36, c36] = hlc.split('.');
    const ms = parseInt(ms36, 36), c = parseInt(c36, 36);
    if (ms > this.last || (ms === this.last && c > this.counter)) { this.last = ms; this.counter = c; }
  }
}

const opAad = (env) => `EHop1|${env.space}|${env.id}|${env.epoch}|${env.author}`;
const opSigned = (env) => `${opAad(env)}|${env.c}`;

// Operations come from other people's devices, so every field is checked before it is used.
const OP_ID = /^[A-Za-z0-9_-]{16,64}$/;
const HLC = /^[0-9a-z]{9}\.[0-9a-z]{4}\.[A-Za-z0-9_-]{1,64}$/;
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max;
const wellFormed = (env) => text(env.id, 64) && OP_ID.test(env.id) && Number.isSafeInteger(env.epoch) && env.epoch > 0
  && text(env.author, 64) && typeof env.c === 'string' && typeof env.sig === 'string';
/** A whole record, or a deletion, stamped with a clock reading. */
const validOp = (op) => isObject(op) && text(op.rid, 128) && text(op.kind, 64) && text(op.hlc, 80) && HLC.test(op.hlc)
  && (op.del === true || (!op.del && isObject(op.data)));
export const CHUNK = 262140; // padded chunks are exactly 256 KiB

export class Space {
  /**
   * @param {object} o
   * @param {string} o.id profile id
   * @param {object} o.db local storage
   * @param {object} o.session unlocked account session
   * @param {Clock} o.clock
   * @param {object} o.membership current membership document
   * @param {Record<string,string>} o.keys epoch -> raw key (base64url)
   */
  constructor({ id, db, session, clock, membership, keys, otherKeys }) {
    Object.assign(this, { id, db, session, clock, membership });
    this.setKeys(keys, otherKeys);
    this.records = new Map();
    this.seen = new Set();
    this.rejected = 0;
    this.unread = new Map(); // rid -> newest clock reading of a change this version could not read
    this.listeners = new Set();
  }

  /** `otherKeys`: { epoch: [key] }, keys kept when two devices made different ones for an epoch; read only. */
  setKeys(keys, otherKeys = this.otherKeys) { this.rawKeys = { ...keys }; this.otherKeys = { ...otherKeys }; this.keys = new Map(); }

  async key(epoch) {
    const keys = this.keys; // stored into and read from the same map, even if setKeys swaps in another meanwhile
    if (!keys.has(epoch)) {
      const raw = Object.hasOwn(this.rawKeys, epoch) ? this.rawKeys[epoch] : null;
      if (!raw) return null;
      keys.set(epoch, await aesKey(fromB64url(raw)));
    }
    return keys.get(epoch);
  }

  get epoch() { return this.membership.epoch; }
  get role() { return this.membership.members.find((m) => m.acct === this.session.acct)?.role || null; }
  canWrite() { return (ROLES[this.role] || 0) >= ROLES.contributor; }
  canManage() { return (ROLES[this.role] || 0) >= ROLES.manager; }

  /**
   * An author's key and the latest clock reading they may have written at: helpers and above any time,
   * viewers and removed members only before their write access ended (`writeUntil`; documents from
   * before that field fall back to the document's last change for viewers and the removal for others).
   */
  writer(acct) {
    const doc = this.membership;
    const m = doc.members.find((x) => x.acct === acct);
    if (m) return { pub: m.signPub, until: (ROLES[m.role] || 0) >= ROLES.contributor ? Infinity : m.writeUntil ?? doc.updatedAt ?? 0 };
    const gone = (doc.former || []).filter((x) => x.acct === acct).sort((a, b) => b.removed - a.removed)[0];
    return gone ? { pub: gone.signPub, until: gone.writeUntil ?? gone.removed ?? 0 } : null;
  }

  onChange(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  emit(rids) { for (const fn of this.listeners) fn(rids); }

  async load() {
    await this.ingest(await this.db.getOps(this.id));
    return this;
  }

  /** The operation inside `env`, or null when it is malformed, not signed by a member or unreadable. */
  async read(env) {
    if (!wellFormed(env)) return null;
    try {
      const author = this.writer(env.author);
      // The epoch's key, then any other kept for it (two devices that each made one; see setKeys).
      const keys = [await this.key(env.epoch), ...(Object.hasOwn(this.otherKeys, env.epoch) ? this.otherKeys[env.epoch] : [])].filter(Boolean);
      if (!author || !keys.length || !await verify(author.pub, env.sig, opSigned(env))) return null;
      let plain;
      for (const k of keys) {
        try { plain = await open(typeof k === 'string' ? await aesKey(fromB64url(k)) : k, fromB64url(env.c), opAad(env)); break; } catch { /* the next key */ }
      }
      if (!plain) return null;
      const op = JSON.parse(fromUtf8(unpad(plain)));
      if (!validOp(op) || hlcTime(op.hlc) > Math.min(author.until, Date.now() + MAX_AHEAD_MS)) return null;
      if (op.del) return op;
      const { data } = readRecord(op.kind, op.data); // fields as the views use them (see health/model.mjs)
      return data ? { ...op, data } : { ...op, data: null, unread: true };
    } catch {
      return null;
    }
  }

  /** Verify, decrypt and fold operations. Bad ones are counted and skipped one by one, never fatal. */
  async ingest(envs) {
    const changed = new Set();
    for (const env of envs) {
      if (!isObject(env) || env.space !== this.id || this.seen.has(env.id)) continue;
      const op = await this.read(env);
      if (!op) { this.rejected++; continue; }
      if (op.unread) {
        this.rejected++;
        if (!(this.unread.get(op.rid) >= op.hlc)) this.unread.set(op.rid, op.hlc);
        this.clock.observe(op.hlc); // so a change saved over it here is stamped after it (read() bounds how far ahead)
        continue;
      }
      this.seen.add(env.id);
      this.clock.observe(op.hlc);
      const current = this.records.get(op.rid);
      if (!current || current.hlc < op.hlc) {
        this.records.set(op.rid, { rid: op.rid, kind: op.kind, data: op.data, del: Boolean(op.del), hlc: op.hlc, author: env.author, opId: env.id });
        changed.add(op.rid);
      }
    }
    if (changed.size) this.emit(changed);
    return changed;
  }

  /** An error thrown before anything is stored says so (`unwritten`), so a caller can delete files it stored for it. */
  async write(kind, data, rid = randomId(12), del = false) {
    const env = await this.sealOp(kind, data, rid, del).catch((err) => { if (err instanceof Error) err.unwritten = true; throw err; });
    await this.db.addOps(this.id, [env]);
    await this.ingest([env]);
    return rid;
  }

  /** The operation, checked, sealed and signed; nothing is stored. */
  async sealOp(kind, data, rid, del) {
    if (!this.canWrite()) throw new Error('You can view this profile but not change it');
    const json = JSON.stringify({ rid, kind, data, del, hlc: this.clock.now() });
    const stored = JSON.parse(json).data;
    const bad = del ? null : readRecord(kind, stored).bad; // no device, this one included, could read it
    if (bad) throw new Error(`Not saved: ${unfit(kind, stored, bad)}.`);
    // The epoch and its key are read once, for both sealing and the label. If either changes while sealing (someone
    // was removed, and the old key is one they hold; or another key became the one to write with for the epoch), it
    // is sealed again with the new one before anything is stored; each change takes a new membership document or
    // keyring, so this ends.
    let env, raw;
    do {
      const epoch = this.epoch;
      raw = this.rawKeys[epoch];
      const key = await this.key(epoch);
      if (!key) throw new Error('Not saved: this device does not have the profile\u2019s current key yet, so others could not read it. It comes from the owner\u2019s or a manager\u2019s device that has it, at its next sync.');
      env = { v: 1, space: this.id, id: randomId(16), epoch, author: this.session.acct };
      env.c = b64url(await seal(key, pad(utf8(json)), opAad(env)));
      env.sig = b64url(await sign(this.session.signer, opSigned(env)));
    } while (env.epoch !== this.epoch || raw !== this.rawKeys[env.epoch]);
    return env;
  }

  /** `files`: saved for this record (saveFile). When the write stored nothing, their chunks are deleted. */
  async put(kind, data, rid, files = []) {
    try { return await this.write(kind, data, rid); } catch (err) {
      if (err?.unwritten) for (const file of files) await this.discardFile(file).catch(() => {});
      throw err;
    }
  }
  remove(rid) { const r = this.records.get(rid); return this.write(r?.kind || 'deleted', null, rid, true); }

  get(rid) { const r = this.records.get(rid); return r && !r.del ? r : null; }
  list(kind) { return [...this.records.values()].filter((r) => !r.del && (!kind || r.kind === kind)); }
  get profile() { return this.get('profile')?.data || {}; }
  /** Whether the latest change to `rid` is one this version could not read (the one before is shown, if any). */
  hasUnread(rid) { const hlc = this.unread.get(rid); return hlc !== undefined && !(this.records.get(rid)?.hlc > hlc); }
  /** Records this version could not read, or whose latest change it could not read. */
  unreadCount() { let n = 0; for (const rid of this.unread.keys()) if (this.hasUnread(rid)) n++; return n; }

  // ---- files: chunked, each chunk sealed with a per-file key and stored by its hash ----

  async saveFile(bytes, { name = 'file', type = 'application/octet-stream' } = {}) {
    const fileKeyRaw = crypto.getRandomValues(new Uint8Array(32));
    const fileKey = await aesKey(fileKeyRaw);
    const total = Math.max(1, Math.ceil(bytes.length / CHUNK));
    const hashes = [];
    for (let i = 0; i < total; i++) {
      const sealed = await seal(fileKey, pad(bytes.subarray(i * CHUNK, (i + 1) * CHUNK)), `EHblob1|${i}|${total}`);
      const hash = b64url(await sha256(sealed));
      await this.db.putBlob(this.id, hash, sealed);
      hashes.push(hash);
    }
    return { k: b64url(fileKeyRaw), h: hashes, size: bytes.length, type, name };
  }

  /**
   * Delete the chunks of a file that no record refers to. Each file has its own random key, so no other file has
   * the same chunks. A node that a sync sent them to first keeps them, unreadable, until the profile is deleted or
   * its operator deletes them.
   */
  discardFile(ref) { return this.db.deleteBlobs(this.id, ref.h); }

  /** `fetchBlob(space, hash)` is called for chunks not on this device (from sync). */
  async readFile(ref, fetchBlob) {
    const key = await aesKey(fromB64url(ref.k));
    const parts = [];
    for (const [i, hash] of ref.h.entries()) {
      let sealed = await this.db.getBlob(this.id, hash);
      if (!sealed && fetchBlob) {
        sealed = await fetchBlob(this.id, hash);
        if (sealed && b64url(await sha256(sealed)) === hash) await this.db.putBlob(this.id, hash, sealed);
        else sealed = null;
      }
      if (!sealed) throw new Error('Part of this file is not on this device yet. Sync and try again.');
      parts.push(unpad(await open(key, sealed, `EHblob1|${i}|${ref.h.length}`)));
    }
    return concat(...parts);
  }
}
