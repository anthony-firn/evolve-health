import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { cp, mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import http from 'node:http';
import { argon2idInline } from '../web/src/lib/kdf.mjs';
import { hex, utf8, fromUtf8, b64url, fromB64url, randomId, randomBytes } from '../web/src/lib/bytes.mjs';
import { aesKey, seal, open as openSealed, sign, pad, boxFor, unbox, generateKem } from '../web/src/lib/crypto.mjs';
import { Vault, MembershipError } from '../web/src/core/vault.mjs';
import { parseKit, kitLink, passphraseStrength, suggestPassphrase, createAccount, mergeKeyrings, adoptKeyring } from '../web/src/core/account.mjs';
import { newMembership, signMembership, checkMembership, newEpochKey, memberOf, validKem, kemText, hasV1Grants, epochKeyCheck, keyCheckCurrent,
  needsKeyUpgrade, grantFor, homeOf } from '../web/src/core/membership.mjs';
import { legacyBoxFor, legacyGrant, legacyProfile, makeV1Account } from './legacy-v1.mjs';
import { Space, Clock } from '../web/src/core/space.mjs';
import { MemoryDB } from '../web/src/core/db.mjs';
import { NodeError, nodeLabel } from '../web/src/core/sync.mjs';
import { parseTranscript, highlights, transcriptText } from '../web/src/health/transcript.mjs';
import { fromResources, toBundle } from '../web/src/health/fhir.mjs';
import { recordTitle, unreadNotice } from '../web/src/health/model.mjs';
import { createServer } from '../node/server.mjs';

const FAST = { alg: 'argon2id', m: 256, t: 1, p: 1 };
let server, url, dir;

before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'eh-node-'));
  server = createServer({ dataDir: dir, rateLimit: 1e6 }); // these tests make many devices sync from one address
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  url = `http://127.0.0.1:${server.address().port}`;
});
after(async () => {
  server.closeAllConnections();
  server.close();
  await rm(dir, { recursive: true, force: true });
});

/** Sync and fail the test if any node reported a problem. */
async function sync(vault) {
  await vault.syncAll();
  for (const [node, st] of vault.nodeStatus) assert.ok(st.ok, `sync with ${node} failed: ${st.error}`);
}

async function account(name) {
  const vault = await Vault.open({ memory: true });
  await vault.create({ name, passphrase: `${name} correct horse battery staple`, kdf: FAST });
  return vault;
}

/** An operation signed by `session` around any plaintext, as a buggy or hostile member's device could write it. */
async function rawOp(session, space, plaintext, { epoch = 1, key = 1, c } = {}) {
  const env = { v: 1, space: space.id, id: randomId(16), epoch, author: session.acct };
  const aad = `EHop1|${env.space}|${env.id}|${env.epoch}|${env.author}`;
  env.c = c ?? b64url(await seal(await aesKey(fromB64url(space.rawKeys[key])), plaintext, aad));
  env.sig = b64url(await sign(session.signer, `${aad}|${env.c}`));
  return env;
}
const opBytes = (op) => pad(utf8(JSON.stringify(op)));

test('Argon2id WebAssembly matches the RFC 9106 test vector', async () => {
  const tag = await argon2idInline(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), { m: 32, t: 3, p: 4 }, 32,
    new Uint8Array(8).fill(3), new Uint8Array(12).fill(4));
  assert.equal(hex(tag), '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
});

test('passphrases: suggestions are strong, short ones are rejected', () => {
  assert.equal(passphraseStrength('hunter2').ok, false);
  assert.equal(passphraseStrength('password123').ok, false);
  const s = suggestPassphrase();
  assert.equal(s.split('-').length, 6);
  assert.equal(passphraseStrength(s).ok, true);
});

test('unlock needs the right passphrase; records survive lock and unlock', async () => {
  const vault = await account('Ada');
  const acct = vault.session.acct;
  const space = await vault.createProfile({ kind: 'person', name: 'Ada Example' });
  await space.put('allergy', { substance: 'Penicillin', reaction: 'Hives', severity: 'moderate' });
  vault.lock();
  await assert.rejects(vault.unlock(acct, 'wrong passphrase entirely'), /decrypt/i);
  await vault.unlock(acct, 'Ada correct horse battery staple');
  const [profile] = vault.profiles();
  assert.equal(profile.name, 'Ada Example');
  assert.equal(profile.space.list('allergy')[0].data.substance, 'Penicillin');
  vault.lock();
});

test('operations are opaque, padded and rejected when tampered with', async () => {
  const vault = await account('Bo');
  const space = await vault.createProfile({ kind: 'person', name: 'Bo' });
  await space.put('condition', { name: 'Asthma' });
  const ops = await vault.db.getOps(space.id);
  for (const op of ops) assert.ok(!JSON.stringify(op).includes('Asthma'));
  const sizes = new Set(ops.map((o) => Buffer.from(o.c, 'base64url').length - 28));
  for (const size of sizes) assert.ok([256, 512, 1024, 2048].includes(size), `bucketed size ${size}`);
  const forged = { ...ops[1], id: 'AAAAAAAAAAAAAAAAAAAAAA', c: ops[1].c.slice(0, -4) + 'AAAA' };
  const before = space.rejected;
  await space.ingest([forged]);
  assert.equal(space.rejected, before + 1);
  vault.lock();
});

test('malformed operations are skipped one by one, and a vault that already holds them opens', async () => {
  const vault = await account('Gus');
  const acct = vault.session.acct;
  const space = await vault.createProfile({ kind: 'person', name: 'Gus' });
  await space.put('allergy', { substance: 'Latex' });
  const hlc = space.get('profile').hlc;
  const s = vault.session;
  const bad = [
    await rawOp(s, space, opBytes({ rid: 'a', kind: 'note', data: {} })), // no clock
    await rawOp(s, space, opBytes(null)),
    await rawOp(s, space, pad(utf8('not json'))),
    await rawOp(s, space, utf8('unpadded')),
    await rawOp(s, space, opBytes({ rid: 'b', kind: 'note', data: null, hlc })), // no data and not a deletion
    await rawOp(s, space, opBytes({ rid: 'c', kind: 'note', data: {}, hlc: '~' })),
    await rawOp(s, space, opBytes({ rid: 'd', kind: 'note', data: {}, hlc: 7 })),
    await rawOp(s, space, opBytes({ rid: 'e', kind: 'note', data: {}, hlc }), { epoch: '__proto__' }),
    await rawOp(s, space, null, { c: 'not base64!' }),
    { ...(await rawOp(s, space, opBytes({ rid: 'f', kind: 'note', data: {}, hlc }))), id: ['AAAAAAAAAAAAAAAAAAAAAA'] },
  ];
  const before = space.rejected;
  await space.ingest(bad);
  assert.equal(space.rejected, before + bad.length);
  await vault.db.addOps(space.id, bad);
  vault.lock();
  await vault.unlock(acct, 'Gus correct horse battery staple');
  const reopened = vault.profiles()[0].space;
  assert.equal(reopened.list('allergy')[0].data.substance, 'Latex');
  assert.equal(reopened.rejected, bad.length);
  for (const rid of ['a', 'b', 'c', 'd', 'e', 'f']) assert.equal(reopened.get(rid), null);
  // A well-formed record with an odd field type must not break the profile list either.
  await vault.createProfile({ kind: 'pet', name: 'Rex' });
  await reopened.put('profile', { name: 42 }, 'profile');
  assert.deepEqual(vault.profiles().map((p) => p.name).sort(), ['42', 'Rex']);
  vault.lock();
});

test('a record with an object or list where text is shown, or a list of the wrong shape, is not used; the profile counts it', async () => {
  const vault = await account('Ivy');
  const acct = vault.session.acct;
  const space = await vault.createProfile({ kind: 'person', name: 'Ivy' });
  await space.put('allergy', { substance: 'Latex', severity: 'mild' }, 'latex');
  const s = vault.session;
  const op = (rid, kind, data) => rawOp(s, space, opBytes({ rid, kind, data, hlc: space.clock.now() }));
  const bad = [
    await op('a', 'allergy', { substance: { class: 'x', style: 'display:none' } }), // would set attributes instead of showing text
    await op('b', 'share', { recipient: ['x'], method: 'hosted' }),
    await op('c', 'condition', { name: 'x'.repeat(1000001) }),
    await rawOp(s, space, pad(utf8(`{"rid":"d","kind":"vital","data":{"type":"weight","value":1e999},"hlc":"${space.clock.now()}"}`))),
    await op('e', 'visit', { date: '2026-01-02', transcript: 'not a list' }),
    await op('f', 'visit', { date: '2026-01-02', transcript: [{ t: 1, text: ['x'] }] }),
    await op('g', 'condition', { name: 'Asthma', codes: ['J45'] }),
    await op('h', 'document', { title: 'Scan', file: { k: 'x', h: 'y' } }),
    await op('i', 'condition', { name: 'Asthma', sensitive: 'mental' }),
    await op('j', 'note', { title: 'Hi', later: { nested: true } }), // fields this version does not know hold plain values only
    await op('k', 'constructor', { name: 'x' }), // nor kinds it does not know
    await op('latex', 'allergy', { substance: 'Latex', severity: ['severe'] }), // a newer change it cannot read: the older one stays, counted
    await op('profile', 'profile', { kind: 'person', name: { class: 'x' } }),
    await op('l', 'visit', { date: '2026-01-02', transcript: [{ t: 1, text: null }] }), // a transcript line needs its text
    await op('m', 'visit', { date: '2026-01-02', transcript: [{ t: 1 }] }),
    await op('n', 'visit', { date: '2026-01-02', transcript: [{ t: 1, text: { toString: 1 } }] }),
  ];
  await space.ingest(bad);
  for (const rid of 'abcdefghijklmn') assert.equal(space.get(rid), null, rid);
  assert.equal(space.get('latex').data.severity, 'mild');
  assert.deepEqual([space.hasUnread('latex'), space.hasUnread('profile'), space.hasUnread('nope')], [true, true, false], 'an older copy shown is marked');
  assert.equal(space.profile.name, 'Ivy');
  assert.equal(space.unreadCount(), bad.length);
  assert.equal(unreadNotice(space.unreadCount()), '16 entries could not be read by this version of Evolve Health. Where an older copy exists, it is shown instead. Updating the app may help.');
  assert.equal(unreadNotice(0), null);
  await vault.db.addOps(space.id, bad);
  vault.lock();
  await vault.unlock(acct, 'Ivy correct horse battery staple');
  const reopened = vault.profiles()[0].space;
  assert.equal(reopened.unreadCount(), bad.length);
  assert.deepEqual(reopened.list().map((r) => [r.kind, r.data.name || r.data.substance]).sort(), [['allergy', 'Latex'], ['profile', 'Ivy']]);
  await reopened.put('allergy', { substance: 'Latex', severity: 'severe' }, 'latex'); // a newer change it can read: no longer counted
  assert.equal(reopened.unreadCount(), bad.length - 1);
  assert.equal(reopened.hasUnread('latex'), false);
  // This device does not write what no device could read, and says which field and why.
  await assert.rejects(reopened.put('allergy', { substance: { class: 'x' } }), { message: 'Not saved: "Allergic to" holds a value this app cannot show.' });
  await assert.rejects(reopened.put('visit', { date: '2026-01-02T09:00', reason: 'x'.repeat(1000001) }), { message: 'Not saved: "Reason" is longer than 1,000,000 characters.' });
  vault.lock();
});

test('records an earlier version wrote open after an update: imports, pastes, transcripts, and the newest edit is the one shown', async () => {
  const vault = await account('Ann');
  const acct = vault.session.acct;
  const space = await vault.createProfile({ kind: 'person', name: 'Ann' });
  // Stored as the version before this one stored them: what its forms and importers produced, through JSON, unchecked.
  const old = (rid, kind, data) => rawOp(vault.session, space, opBytes({ rid, kind, data, del: false, hlc: space.clock.now() }));
  const long = (n) => 'Microscopic description: sections show benign tissue. '.repeat(Math.ceil(n / 54)).slice(0, n);
  const L = 'http://loinc.org';
  const portal = fromResources([
    { resourceType: 'Observation', status: 'final', category: [{ coding: [{ code: 'laboratory' }] }], code: { text: 'Surgical pathology report' }, valueString: long(15000), effectiveDateTime: '2025-03-01' },
    { resourceType: 'Observation', status: 'final', category: [{ coding: [{ code: 'vital-signs' }] }], code: { coding: [{ system: L, code: '29463-7' }] }, valueQuantity: { value: '72.5', unit: 'kg' }, effectiveDateTime: '2025-03-01' },
    { resourceType: 'Immunization', status: 'completed', vaccineCode: { text: 'Rabies' }, occurrenceDateTime: '2025-10-01', lotNumber: 448812 },
    { resourceType: 'AllergyIntolerance', code: { text: 'Peanut' }, reaction: [{ severity: 'Severe' }] },
    { resourceType: 'FamilyMemberHistory', status: 'completed', relationship: { text: 'Mother' }, condition: [{ code: { text: 'Stroke' }, onsetAge: { value: '70' } }] },
    { resourceType: 'MedicationRequest', status: 'active', medicationCodeableConcept: { text: 'Prednisone taper' }, dosageInstruction: [{ text: long(12000) }] },
    { resourceType: 'Encounter', status: 'finished', type: [{ text: 'Hospital Encounter' }], period: { start: '2025-03-01' }, reasonCode: [{ text: long(11000) }] },
    { resourceType: 'Practitioner', name: [{ family: 'Lee' }], telecom: [{ system: 'phone', value: 5550100142 }] },
    { resourceType: 'Coverage', status: 'active', payor: [{ display: 'Plan' }], subscriberId: 123456789 },
    { resourceType: 'Condition', code: { text: 4444 }, onsetDateTime: '2001-05' }, // a title that came in as a number
  ], { type: 'fhir', name: 'portal.json', at: '2026-12-19' });
  const segments = parseTranscript(JSON.stringify({ segments: [{ start: 0, text: 'Hi', speaker: 'Dr. Lee' }, { start: 2, text: 'Take 5 mg', speaker: 2 }] }));
  const ops = [];
  for (const r of portal.records) ops.push(await old(randomId(12), r.kind, r.data));
  ops.push(
    await old('pasted', 'visit', { date: '2026-01-05T09:00', status: 'finished', reason: 'Discharge summary pasted here. '.repeat(400) }), // a one-line form field
    await old('warf', 'medication', { name: 'Warfarin', dose: '5 mg', status: 'active' }),
    await old('warf', 'medication', { name: 'Warfarin', dose: '2.5 mg', status: 'stopped', end: '2026-02-01', reason: 'Stopped after bleed. '.repeat(600) }),
    await old('talk', 'visit', { date: '2026-01-05T09:00', transcript: segments.map((x) => ({ ...x, rec: 0 })) }),
    await old('day', 'visit', { date: '2026-01-06T09:00', transcript: parseTranscript('word '.repeat(240000)).map((x) => ({ ...x, rec: 0 })) }), // one line over 1,000,000 characters
    await old('diar', 'visit', { // the earlier transcript reader kept a JSON file's speakers as they were, objects too
      date: '2026-03-01T09:00', type: 'Specialist', status: 'finished', summary: 'Warfarin stopped.', instructions: 'Come back in 2 weeks.',
      transcript: [{ t: 0, text: 'Stop the warfarin today.', speaker: { id: 1, label: 'Dr. Lee' } }, { t: 4, text: 'Call us right away if you see bleeding.', speaker: { id: 1, label: 'Dr. Lee' } }],
    }),
  );
  await vault.db.addOps(space.id, ops);
  vault.lock();
  await vault.unlock(acct, 'Ann correct horse battery staple');
  const opened = vault.profiles()[0].space;
  assert.equal(portal.records.length, 10);
  assert.equal(opened.rejected, 0);
  assert.equal(opened.unreadCount(), 0);
  assert.equal(opened.list().length, 1 + portal.records.length + 5);
  const warf = opened.get('warf').data;
  assert.deepEqual([warf.status, warf.dose, warf.reason.length], ['stopped', '2.5 mg', 12600]);
  assert.equal(opened.get('pasted').data.reason.length, 12400);
  assert.deepEqual(opened.get('talk').data.transcript.map((x) => x.speaker), ['Dr. Lee', '2']);
  assert.ok(opened.get('day').data.transcript[0].text.length > 1000000);
  const diar = opened.get('diar').data; // the line is kept, the speaker dropped
  assert.deepEqual([diar.summary, diar.transcript.map((x) => [x.speaker, x.text])], ['Warfarin stopped.', [[null, 'Stop the warfarin today.'], [null, 'Call us right away if you see bleeding.']]]);
  assert.deepEqual(highlights(diar.transcript).map((x) => x.type), ['warning']);
  assert.equal(transcriptText(diar.transcript), '[0:00] Stop the warfarin today.\n[0:04] Call us right away if you see bleeding.');
  assert.ok(toBundle({ profile: { name: 'Ann' }, kind: 'person', records: [opened.get('diar')], files: new Map([['diar#transcript', { text: transcriptText(diar.transcript) }]]) }).entry.length > 2);
  // Numbers where text is shown come out as text, so titles sort and search like any other.
  const lot = opened.list('immunization')[0].data.lot;
  assert.equal(lot, '448812');
  assert.equal(opened.list('vital')[0].data.value, '72.5');
  assert.ok(opened.list().map(recordTitle).sort((x, y) => x.localeCompare(y)).includes('4444'));
  vault.lock();
});

test('saving over a change this version cannot read wins, even when that change is stamped ahead of this device', async () => {
  const vault = await account('Lou');
  const space = await vault.createProfile({ kind: 'person', name: 'Lou' });
  await space.put('medication', { name: 'Apixaban', dose: '5 mg', status: 'active' }, 'apx');
  // Written by a later version on a device whose clock runs 5 minutes fast, with a field this version cannot read.
  const ahead = `${(Date.now() + 5 * 60000).toString(36).padStart(9, '0')}.0000.fast`;
  await space.ingest([await rawOp(vault.session, space, opBytes({ rid: 'apx', kind: 'medication', data: { name: 'Apixaban', dose: '2.5 mg', status: 'stopped', tags: ['later'] }, hlc: ahead }))]);
  assert.equal(space.hasUnread('apx'), true);
  await space.put('medication', { ...space.get('apx').data, frequency: 'daily' }, 'apx'); // "Save anyway"
  assert.ok(space.get('apx').hlc > ahead, 'stamped after the change it replaces, so every version, earlier ones too, shows this one');
  assert.deepEqual([space.hasUnread('apx'), space.unreadCount(), space.get('apx').data.frequency], [false, 0, 'daily']);
  vault.lock();
});

test('records as this app writes them pass the field check: forms, imports, recordings, transcripts, shares', async () => {
  const vault = await account('Joy');
  const space = await vault.createProfile({ kind: 'person', name: 'Joy', sex: 'intersex', bloodType: 'A Rh(D) positive' });
  const pet = await vault.createProfile({ kind: 'pet', name: 'Rex', species: 'Dog', sex: 'other' }); // FHIR gender "other"
  const file = await space.saveFile(utf8('hello'), { name: 'a.txt', type: 'text/plain' });
  const transcript = [
    ...parseTranscript('WEBVTT\n\n00:01.000 --> 00:02.000\n<v Dr. Lee>Take one a day.'),
    ...parseTranscript('{"segments":[{"start":3,"text":"Hi","speaker":1},{"start":"soon","text":"Later"}]}'),
    { t: null, text: 'From a FHIR import' },
  ];
  const records = [
    ['vital', { type: 'blood-pressure', value: 120, value2: NaN, unit: 'mmHg', date: '2026-01-02' }], // C-CDA without a diastolic
    ['result', {
      test: 'A1c', value: 5.4, unit: '%', flag: 'normal', date: '2026-01-02', codes: [{ system: 'http://loinc.org', code: '4548-4', display: 'A1c' }],
      source: { type: 'smart-health-card', name: 'card', at: '2026-01-02', issuer: 'https://issuer.example', issuedAt: null, verified: false },
    }],
    ['immunization', { vaccine: 'Flu', date: '2026-01-02', dose: 2, lot: 'A1' }],
    ['document', { title: 'Scan', type: 'Lab report', file, sensitive: ['genetic'] }],
    ['visit', {
      date: '2026-01-02T10:00', type: 'Dentist', status: 'finished', transcript: transcript.map((x) => ({ ...x, rec: 0 })),
      recordings: [{ file, duration: 12, type: 'audio/webm', markers: [{ t: 1.5, type: 'medication', label: 'Medicine' }], consent: { statement: 'Everyone agreed.', at: '2026-01-02T10:00:00.000Z' }, at: '2026-01-02T10:00:00.000Z' }],
    }],
    ['share', { recipient: '', preset: 'dentist', presetLabel: 'Dentist', purpose: '', createdAt: 1, expiresAt: 2, count: 3, files: 0, kinds: { allergy: 3 }, method: 'hosted', node: 'https://node.example', nodeId: 'abc', link: 'https://app.example/share/#x', pin: null, code: null, shareId: 'id', withdrawn: true, withdrawnAt: 3 }],
    ['note', { title: 'A field from a later version', body: 'x', mood: 'fine' }],
  ];
  for (const [kind, data] of records) await space.put(kind, data);
  assert.equal(space.rejected + pet.rejected, 0);
  assert.equal(space.list().length, records.length + 1);
  assert.equal(space.list('vital')[0].data.value2, null);
  assert.equal(pet.profile.sex, 'other');
  vault.lock();
});

test('clock readings far ahead wait until their time, and every record can be overwritten', async () => {
  const vault = await account('Kit');
  const space = await vault.createProfile({ kind: 'person', name: 'Kit' });
  const at = (ms, counter = '0000') => `${ms.toString(36).padStart(9, '0')}.${counter}.zz`;
  const s = vault.session;
  const far = await rawOp(s, space, opBytes({ rid: 'a', kind: 'allergy', data: { substance: 'far' }, hlc: at(Date.now() + 86400000) }));
  const max = await rawOp(s, space, opBytes({ rid: 'b', kind: 'allergy', data: { substance: 'max' }, hlc: at(Date.now() + 60000, 'zzzz') }));
  await space.ingest([far, max]);
  assert.equal(space.get('a'), null, 'a day ahead is held back');
  assert.equal(space.seen.has(far.id), false, 'and read again later');
  assert.equal(space.get('b').data.substance, 'max');
  await space.put('allergy', { substance: 'fixed' }, 'b');
  assert.equal(space.get('b').data.substance, 'fixed', 'a full counter is still overtaken');
  vault.lock();
});

test('files are chunked, encrypted and readable again', async () => {
  const vault = await account('Cy');
  const space = await vault.createProfile({ kind: 'person', name: 'Cy' });
  const bytes = new Uint8Array(600000).map((_, i) => i % 251);
  const ref = await space.saveFile(bytes, { name: 'scan.pdf', type: 'application/pdf' });
  assert.equal(ref.h.length, 3);
  assert.deepEqual(await vault.readFile(space, ref), bytes);
  vault.lock();
});

test('two devices of one account sync through a node; Emergency Kit signs in', async () => {
  const phone = await account('Dee');
  const space = await phone.createProfile({ kind: 'pet', name: 'Biscuit', species: 'Dog' });
  await phone.addNode(url); // added after the profile existed
  await space.put('immunization', { vaccine: 'Rabies', date: '2026-03-01' });
  const file = await space.saveFile(utf8('vaccine certificate'), { name: 'cert.txt', type: 'text/plain' });
  await space.put('document', { title: 'Rabies certificate', file });
  await sync(phone);

  const kit = parseKit(kitLink('https://example.test/app/', phone.session.record, [url]));
  const laptop = await Vault.open({ memory: true });
  await assert.rejects(laptop.signInWithKit(kit, 'not the passphrase at all'), /passphrase/);
  await laptop.signInWithKit(kit, 'Dee correct horse battery staple');
  await sync(laptop);
  const pet = laptop.profiles()[0];
  assert.equal(pet.name, 'Biscuit');
  assert.equal(pet.space.list('immunization')[0].data.vaccine, 'Rabies');
  const doc = pet.space.list('document')[0];
  assert.equal(new TextDecoder().decode(await laptop.readFile(pet.space, doc.data.file)), 'vaccine certificate');

  // Concurrent edits converge: the later write wins on both devices.
  const rid = pet.space.list('immunization')[0].rid;
  await pet.space.put('immunization', { vaccine: 'Rabies', date: '2026-03-01', lot: 'A1' }, rid);
  await new Promise((r) => setTimeout(r, 5));
  await space.put('immunization', { vaccine: 'Rabies', date: '2026-03-01', lot: 'B2' }, rid);
  await sync(laptop); await sync(phone); await sync(laptop);
  assert.equal(pet.space.get(rid).data.lot, 'B2');
  assert.equal(space.get(rid).data.lot, 'B2');
  phone.lock(); laptop.lock();
});

test('Emergency Kit sign-in refuses key-stretching settings out of range from a node, at once', async () => {
  const phone = await account('Uma');
  const rec = phone.session.record;
  phone.lock();
  // A hostile or broken node's answer (m = 8 KiB keeps an unchecked run to seconds, not minutes).
  const answer = { acct: rec.acct, signPub: rec.signPub, boxPub: rec.boxPub, kdf: { ...rec.kdf, m: 8, t: 1000000 }, header: rec.header };
  const fake = http.createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(answer)); });
  await new Promise((r) => fake.listen(0, '127.0.0.1', r));
  try {
    const laptop = await Vault.open({ memory: true });
    const started = Date.now();
    await assert.rejects(laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', rec, [`http://127.0.0.1:${fake.address().port}`])), 'Uma correct horse battery staple'),
      /Key-stretching settings out of range; this account was not opened/);
    assert.ok(Date.now() - started < 2000, `refused within 2 s, not after ${Date.now() - started} ms`);
    assert.equal(laptop.session, null);
  } finally {
    fake.closeAllConnections();
    fake.close();
  }
});

/** Make `vault` see `served()` whenever it asks a node for profile `id`'s membership. */
function lieAbout(vault, id, served) {
  const real = vault.client.bind(vault);
  vault.client = (u) => ({ request: (m, p, o) => (m === 'GET' && p === `/v1/spaces/${id}` ? Promise.resolve({ membership: served(), seq: 0 }) : real(u).request(m, p, o)) });
}

test('a new device refuses a membership document that swaps the owner, the profile or rolls back', async () => {
  const phone = await account('Ivy');
  await phone.addNode(url);
  const space = await phone.createProfile({ kind: 'person', name: 'Ivy' });
  const other = await phone.createProfile({ kind: 'pet', name: 'Ivy pet' });
  await sync(phone);
  const v1 = space.membership;
  await phone.updateMembership(space, (doc) => doc); // version 2
  await sync(phone);
  const attacker = (await createAccount({ passphrase: 'p', kdf: FAST })).session;
  const forged = await newMembership(attacker, space.id, 'person', [url]);
  let served = forged;
  const laptop = await Vault.open({ memory: true });
  lieAbout(laptop, space.id, () => served);
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url])), 'Ivy correct horse battery staple');
  await laptop.syncAll();
  assert.equal(laptop.space(space.id), null, 'forged owner refused');
  assert.match(laptop.nodeStatus.get(url).error, /membership/, 'and shown as a sync problem');
  for (const doc of [v1, other.membership]) {
    served = doc;
    await laptop.syncAll();
    assert.equal(laptop.space(space.id), null, `refused ${doc === v1 ? 'rollback' : 'another profile'}`);
    assert.equal(laptop.nodeStatus.get(url).ok, false);
  }
  served = space.membership;
  await sync(laptop);
  assert.equal(laptop.space(space.id)?.membership.version, 2);
  assert.equal(laptop.space(space.id).profile.name, 'Ivy');
  phone.lock(); laptop.lock();
});

test('keyrings from before membership pinning take pins from a node, not from this device', async () => {
  const vault = await account('Jade');
  const acct = vault.session.acct;
  const pass = 'Jade correct horse battery staple';
  const space = await vault.createProfile({ kind: 'pet', name: 'Pip' });
  await vault.addNode(url);
  await sync(vault);
  const entry = vault.keyring.spaces[space.id];
  delete entry.version; delete entry.epoch; // as written by 0.1.0
  await vault.persistKeyring();
  vault.lock();
  await vault.unlock(acct, pass);
  const pins = () => [vault.keyring.spaces[space.id].version, vault.keyring.spaces[space.id].epoch];
  assert.ok(vault.space(space.id), 'the profile opens');
  assert.deepEqual(pins(), [undefined, undefined], 'nothing pinned from the copy on this device');
  await sync(vault);
  assert.deepEqual(pins(), [2, 1], 'pinned once the node holds the document');
  const saved = (await vault.db.getAccount(acct)).header.version;
  await sync(vault);
  assert.equal((await vault.db.getAccount(acct)).header.version, saved, 'saved once');
  // A document stored on this device that names another owner is not loaded.
  const attacker = (await createAccount({ passphrase: 'p', kdf: FAST })).session;
  await vault.db.setMeta(`membership:${space.id}`, await newMembership(attacker, space.id, 'pet', []));
  vault.lock();
  await vault.unlock(acct, pass);
  assert.equal(vault.space(space.id), null);
  vault.lock();
});

const at = (ms) => `${ms.toString(36).padStart(9, '0')}.0000.zz`;

test('a membership change no node accepted changes nothing, so a new device still opens the profile', async () => {
  const phone = await account('Dot');
  await phone.addNode(url);
  const space = await phone.createProfile({ kind: 'person', name: 'Dot' });
  await space.put('allergy', { substance: 'Penicillin' });
  await sync(phone);
  const real = phone.client.bind(phone);
  phone.client = (u) => ({ request: (m, p, o) => (m === 'PUT' && p.startsWith(`/v1/spaces/${space.id}?`) ? Promise.reject(new NodeError(507, 'Storage quota reached on this node')) : real(u).request(m, p, o)) });
  await assert.rejects(phone.updateMembership(space, (doc) => doc), /refused the change, so nothing changed \(Storage quota reached on this node\)/);
  assert.equal(space.membership.version, 1, 'version 2 never reached the node, so it is not used here either');
  const kit = parseKit(kitLink('https://example.test/app/', phone.session.record, [url]));
  phone.lock(); // the phone is lost
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(kit, 'Dot correct horse battery staple');
  await sync(laptop);
  assert.equal(laptop.space(space.id)?.list('allergy')[0]?.data.substance, 'Penicillin');
  laptop.lock();
});

test('viewers and removed members cannot add records dated after their write access ended', async () => {
  const [owner, viewer, gone] = await Promise.all([1, 2, 3].map(async () => (await createAccount({ passphrase: 'p', kdf: FAST })).session));
  const id = randomId(16), keys = { 1: newEpochKey(), 2: newEpochKey() };
  const removedAt = Date.now() - 60000;
  let doc = await newMembership(owner, id, 'person', []);
  doc.members.push({ acct: viewer.acct, role: 'viewer', signPub: viewer.signPub, boxPub: viewer.boxPub, since: 1 });
  doc.former = [{ acct: gone.acct, signPub: gone.signPub, removed: removedAt }];
  doc.version = 2; doc.epoch = 2;
  doc = await signMembership(owner, doc);
  const space = new Space({ id, db: new MemoryDB(), session: owner, clock: new Clock('d'), membership: doc, keys });
  const op = (who, rid, ms, epoch) => rawOp(who, { id, rawKeys: keys }, opBytes({ rid, kind: 'note', data: { title: rid }, hlc: at(ms) }), { epoch, key: epoch });
  await space.ingest([
    await op(viewer, 'viewer-now', Date.now() + 1000, 2),
    await op(gone, 'removed-now', Date.now(), 1),
    await op(gone, 'removed-before', removedAt - 1000, 1),
    await op(viewer, 'viewer-before', doc.updatedAt - 1000, 2),
  ]);
  assert.equal(space.get('viewer-now'), null);
  assert.equal(space.get('removed-now'), null);
  assert.ok(space.get('removed-before'), 'history from before the removal stays');
  assert.ok(space.get('viewer-before'), 'older documents: a viewer keeps what was written before the last membership change');
});

/** Holds the next call of `obj[method]` (a method on its prototype) until `gate` settles; resolves once that call has begun. */
function holdNext(obj, method, gate) {
  const original = obj[method];
  return new Promise((begun) => {
    obj[method] = async function (...args) {
      delete obj[method]; // only this call waits
      begun();
      await gate;
      return original.apply(this, args);
    };
  });
}

// A record written while the profile key changes (as removing someone does) is sealed with the new key: never left
// unsaved for want of a key, never labelled with the new epoch but sealed with the old key (which no one could open),
// and never sealed with the old key, which a removed member holds. Each case holds one step of the write open while
// the key changes.
for (const [step, hold] of Object.entries({
  'importing the key': (profile, gate) => { profile.setKeys(profile.rawKeys); return holdNext(crypto.subtle, 'importKey', gate); },
  'looking the key up': (profile, gate) => holdNext(profile, 'key', gate),
  'sealing the record': (profile, gate) => holdNext(crypto.subtle, 'encrypt', gate),
  'signing the record': (profile, gate) => holdNext(crypto.subtle, 'sign', gate),
})) {
  test(`a record written while the profile key changes is sealed with the new key (key changed while ${step})`, async () => {
    const vault = await account('Ivy');
    try {
      const profile = await vault.createProfile({ kind: 'person', name: 'Ivy' });
      let release;
      const gate = new Promise((resolve) => { release = resolve; });
      const begun = hold(profile, gate);
      const saving = profile.put('note', { title: step });
      await begun;
      await vault.rotateKeys(profile);
      assert.equal(profile.epoch, 2);
      release();
      const rid = await saving;
      assert.equal((await vault.db.getOps(profile.id)).at(-1).epoch, 2, 'sealed for the new epoch');
      assert.equal(profile.get(rid)?.data.title, step, 'and readable');
    } finally { vault.lock(); }
  });
}

test('a record written while another key becomes the one to write with for the same epoch is sealed with that key', async () => {
  const vault = await account('Joy');
  try {
    const profile = await vault.createProfile({ kind: 'person', name: 'Joy' });
    const old = profile.rawKeys[1], next = newEpochKey();
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const begun = holdNext(crypto.subtle, 'sign', gate);
    const saving = profile.put('note', { title: 'same epoch' });
    await begun;
    profile.setKeys({ 1: next }, { 1: [old] }); // what a keyring merge does when the keyCheck names a key it brought (chooseKeys)
    release();
    const rid = await saving;
    const env = (await vault.db.getOps(profile.id)).at(-1);
    assert.equal(env.epoch, 1);
    await openSealed(await aesKey(fromB64url(next)), fromB64url(env.c), `EHop1|${env.space}|${env.id}|${env.epoch}|${env.author}`); // throws if not
    assert.equal(profile.get(rid)?.data.title, 'same epoch');
  } finally { vault.lock(); }
});

test('a write says it stored nothing only when it failed before storing anything', async () => {
  const vault = await account('Uma');
  try {
    const profile = await vault.createProfile({ kind: 'person', name: 'Uma' });
    const failure = (promise) => promise.then(() => assert.fail('it was written'), (err) => err);
    const stored = async () => (await vault.db.getOps(profile.id)).length;
    const before = await stored();
    profile.canWrite = () => false;
    assert.equal((await failure(profile.put('note', { title: 'viewer' }))).unwritten, true, 'refused before sealing');
    delete profile.canWrite;
    crypto.subtle.encrypt = async () => { delete crypto.subtle.encrypt; throw new DOMException('The operation failed', 'OperationError'); };
    assert.equal((await failure(profile.put('note', { title: 'seal' }))).unwritten, true, 'failed while sealing');
    profile.sealOp = async () => { delete profile.sealOp; throw 'not an Error'; };
    assert.equal(await failure(profile.put('note', { title: 'text' })), 'not an Error', 'passed on unchanged');
    profile.sealOp = async () => { delete profile.sealOp; throw null; };
    assert.equal(await failure(profile.put('note', { title: 'null' })), null);
    assert.equal(await stored(), before, 'none of these stored anything');
    vault.db.addOps = async () => { delete vault.db.addOps; throw new Error('The disk is full'); };
    assert.equal((await failure(profile.put('note', { title: 'store' }))).unwritten, undefined, 'storing may have begun');
    profile.ingest = async () => { delete profile.ingest; throw new Error('A listener failed'); };
    assert.equal((await failure(profile.put('note', { title: 'after' }))).unwritten, undefined, 'stored, then failed');
    assert.equal(await stored(), before + 1);
  } finally { vault.lock(); }
});

test('a record that is not written takes the files saved for it along, and only then', async () => {
  const vault = await account('Vic');
  try {
    const profile = await vault.createProfile({ kind: 'person', name: 'Vic' });
    const chunks = async () => (await vault.db.blobHashes(profile.id)).length;
    const scan = await profile.saveFile(new Uint8Array(300000), { name: 'scan.pdf', type: 'application/pdf' });
    assert.equal(await chunks(), 2);
    profile.canWrite = () => false;
    await assert.rejects(profile.put('document', { title: 'Scan', file: scan }, undefined, [scan]), /view this profile/);
    delete profile.canWrite;
    assert.equal(await chunks(), 0, 'nothing could refer to them');
    const letter = await profile.saveFile(utf8('a letter'), { name: 'letter.pdf', type: 'application/pdf' });
    vault.db.addOps = async () => { delete vault.db.addOps; throw new Error('The disk is full'); };
    await assert.rejects(profile.put('document', { title: 'Letter', file: letter }, undefined, [letter]), /disk is full/);
    assert.equal(await chunks(), 1, 'kept when the record may have been stored');
    profile.write = async () => { delete profile.write; throw null; };
    await assert.rejects(profile.put('document', { title: 'Letter', file: letter }, undefined, [letter]), (err) => err === null);
    assert.equal(await chunks(), 1);
  } finally { vault.lock(); }
});

test('a demoted, then removed, helper keeps their history but cannot add to it', async () => {
  const rue = await account('Rue');
  await rue.addNode(url);
  const profile = await rue.createProfile({ kind: 'person', name: 'Rue' });
  await sync(rue);
  const { code } = await rue.createInvite(profile, { role: 'contributor', label: 'Sid' });
  const sid = await account('Sid');
  await sid.acceptInvite(code);
  await sync(rue);
  await rue.approveRequest(rue.requests()[0].id);
  await sync(rue); await sync(sid); await sync(sid);
  const shared = sid.space(profile.id);
  await shared.put('note', { title: 'written as a helper' }, 'helper-note');
  await sync(sid); await sync(rue);
  const keys = { ...shared.rawKeys };
  const forge = async (rid) => rawOp(sid.session, { id: profile.id, rawKeys: keys }, opBytes({ rid, kind: 'note', data: { title: rid }, hlc: at(Date.now() + 1000) }));
  await rue.changeRole(profile, sid.session.acct, 'viewer');
  await profile.ingest([await forge('as-viewer')]);
  assert.equal(profile.get('as-viewer'), null);
  await rue.removeMember(profile, sid.session.acct);
  await profile.ingest([await forge('after-removal')]);
  assert.equal(profile.get('after-removal'), null);
  rue.lock();
  await rue.unlock(profile.session.acct, 'Rue correct horse battery staple');
  assert.equal(rue.space(profile.id).get('helper-note').data.title, 'written as a helper');
  rue.lock(); sid.lock();
});

test('caregiver access: invite, approve, contribute, remove with key rotation', async () => {
  const rosa = await account('Rosa');
  await rosa.addNode(url);
  const profile = await rosa.createProfile({ kind: 'person', name: 'Rosa Rivera' });
  await profile.put('medication', { name: 'Apixaban', dose: '5 mg', frequency: 'twice a day' });
  await sync(rosa);

  const { code } = await rosa.createInvite(profile, { role: 'contributor', label: 'Jordan' });
  const jordan = await account('Jordan');
  const accepted = await jordan.acceptInvite(code, { name: 'Jordan (child)' });
  assert.match(accepted.code, /^\d{4} \d{4} \d{4}$/);

  await sync(rosa);
  const [request] = rosa.requests();
  assert.equal(request.name, 'Jordan (child)');
  assert.equal(request.kemPub, jordan.session.kemPub, 'the reply carried Jordan’s signed ML-KEM key');
  assert.equal(request.code, accepted.code, 'both sides show the same safety code');
  await rosa.approveRequest(request.id);
  assert.equal(profile.membership.grants[jordan.session.acct].v, 2, 'a hybrid grant');
  await sync(rosa);

  await sync(jordan);
  await sync(jordan);
  const shared = jordan.profiles().find((p) => p.id === profile.id);
  assert.ok(shared, 'Jordan sees Rosa’s profile');
  assert.equal(shared.role, 'contributor');
  assert.equal(shared.space.list('medication')[0].data.name, 'Apixaban');
  await shared.space.put('visit', { date: '2026-11-20', type: 'Primary care', summary: 'BP looks good' });
  await sync(jordan);
  await sync(rosa);
  assert.equal(profile.list('visit')[0].data.summary, 'BP looks good');
  const names = (await rosa.members(profile)).map((m) => m.name);
  assert.deepEqual(names.sort(), ['Jordan (child)', 'Rosa'].sort());

  // Viewer cannot write
  await rosa.changeRole(profile, jordan.session.acct, 'viewer');
  await sync(jordan);
  await assert.rejects(shared.space.put('note', { title: 'x' }), /view this profile/);

  // Removal rotates the key; new records are not readable by the removed person.
  await rosa.removeMember(profile, jordan.session.acct);
  assert.equal(profile.membership.epoch, 2);
  await profile.put('condition', { name: 'Osteoporosis' });
  await sync(rosa);
  await sync(jordan);
  assert.equal(jordan.profiles().find((p) => p.id === profile.id), undefined);
  rosa.lock(); jordan.lock();
});

/** Owner `name` with a synced profile, and a second account that joined it as a helper. */
async function sharedProfile(name, helperName) {
  const owner = await account(name);
  await owner.addNode(url);
  const profile = await owner.createProfile({ kind: 'person', name });
  await profile.put('allergy', { substance: 'Sulfa' });
  await sync(owner);
  const { code } = await owner.createInvite(profile, { role: 'contributor', label: helperName });
  const helper = await account(helperName);
  await helper.acceptInvite(code);
  await sync(owner);
  await owner.approveRequest(owner.requests()[0].id);
  await sync(owner); await sync(helper); await sync(helper);
  assert.ok(helper.space(profile.id), `${helperName} joined`);
  return { owner, profile, helper };
}

test('a node answering 403 does not delete a shared profile; a signed removal does', async () => {
  const { owner, profile, helper } = await sharedProfile('Uma', 'Vic');
  const real = helper.client.bind(helper);
  helper.client = (u) => ({ request: (m, p, o) => (m === 'GET' && p === `/v1/spaces/${profile.id}` ? Promise.reject(new NodeError(403, 'Not a member with that access')) : real(u).request(m, p, o)) });
  await helper.syncAll();
  assert.equal(helper.nodeStatus.get(url).ok, false, 'shown as a sync problem');
  assert.equal(helper.space(profile.id)?.list('allergy')[0].data.substance, 'Sulfa', 'the profile stays');
  assert.ok(!helper.keyring.spaces[profile.id].removed);
  helper.client = real;
  await owner.removeMember(profile, helper.session.acct);
  await sync(owner);
  await sync(helper);
  assert.equal(helper.space(profile.id), null, 'the removal, signed by the owner, is verified and applied');
  assert.ok(helper.keyring.spaces[profile.id].removed);
  owner.lock(); helper.lock();
});

test('accepting an invite does not make the inviter\'s node a default for your own profiles', async () => {
  const { owner, profile, helper } = await sharedProfile('Wren', 'Xan');
  assert.deepEqual(helper.keyring.nodes, []);
  const own = await helper.createProfile({ kind: 'pet', name: 'Xan cat' });
  assert.deepEqual(own.membership.nodes, []);
  await helper.space(profile.id).put('note', { title: 'from the helper' });
  await sync(helper); await sync(owner);
  assert.equal(profile.list('note')[0].data.title, 'from the helper', 'the shared profile still syncs');
  owner.lock(); helper.lock();
});

test('a node refusing one profile does not stop the other profiles on it from syncing', async () => {
  const { owner, profile, helper } = await sharedProfile('Ada', 'Bea');
  await helper.addNode(url);
  const own = await helper.createProfile({ kind: 'pet', name: 'Bea cat' });
  await sync(helper);
  const real = helper.client.bind(helper);
  helper.client = (u) => ({ request: (m, p, o) => (m === 'GET' && p === `/v1/spaces/${profile.id}` ? Promise.reject(new NodeError(403, 'Not a member with that access')) : real(u).request(m, p, o)) });
  await own.put('note', { title: 'written after the refusals started' });
  await helper.syncAll();
  assert.equal(helper.nodeStatus.get(url).ok, false, 'the refusal is still reported');
  const ops = await helper.db.getOps(own.id);
  assert.equal(await helper.db.getMeta(`push:${url}:${own.id}`), ops.at(-1).lseq, 'the other profile synced');
  owner.lock(); helper.lock();
});

test('a node rejects writes from people who are not members and forged membership', async () => {
  const owner = await account('Eve');
  await owner.addNode(url);
  const space = await owner.createProfile({ kind: 'person', name: 'Eve' });
  await sync(owner);
  const stranger = await account('Mallory');
  await stranger.addNode(url);
  const client = stranger.client(url);
  await assert.rejects(client.request('GET', `/v1/spaces/${space.id}/ops?after=0`, { session: stranger.session }), /member/);
  const forged = { ...space.membership, version: 99, members: [...space.membership.members, { acct: stranger.session.acct, role: 'manager', signPub: stranger.session.signPub, boxPub: stranger.session.boxPub }] };
  await assert.rejects(client.request('PUT', `/v1/spaces/${space.id}`, { session: stranger.session, body: forged }), /rejected|signed/);
  owner.lock(); stranger.lock();
});

test('hosted shares expire, count opens and can be withdrawn', async () => {
  const vault = await account('Fay');
  await vault.addNode(url);
  const id = await vault.publishShare(url, utf8('sealed bytes'), Date.now() + 60000);
  const anon = vault.client(url);
  const got = await anon.request('GET', `/v1/shares/${id}`, { raw: true });
  assert.equal(new TextDecoder().decode(got.bytes), 'sealed bytes');
  const log = await vault.shareLog(url, id);
  assert.equal(log.opens.length, 1);
  await vault.withdrawShare(url, id);
  await assert.rejects(anon.request('GET', `/v1/shares/${id}`), /expired or was withdrawn/);
  await assert.rejects(vault.publishShare(url, utf8('x'), Date.now() + 400 * 86400000), /expire within/);
  vault.lock();
});

// ---- post-quantum key wrapping: hybrid grants, keyrings from before ML-KEM, v1 grants ----

const passphraseOf = (name) => `${name} correct horse battery staple`;

test('a keyring from before ML-KEM gains a key pair when unlocked, saved on the device and published to nodes', async () => {
  const vault = await account('Zed');
  const acct = vault.session.acct;
  await makeV1Account(vault);
  const profile = await vault.createProfile({ kind: 'pet', name: 'Zed cat' });
  await profile.put('note', { title: 'before' });
  const version = (await vault.db.getAccount(acct)).header.version;
  vault.lock();
  const session = await vault.unlock(acct, passphraseOf('Zed'));
  assert.equal(session.migrated, true);
  assert.equal(session.keyring.v, 2);
  assert.equal(session.keyring.kems.length, 1);
  assert.equal(session.record.header.version, version + 1, 'sealed again as a new keyring version');
  assert.equal(await validKem(acct, session.signPub, session.kemPub, session.kemSig), true);
  const stored = await vault.db.getAccount(acct);
  assert.equal(stored.kemPub, session.kemPub);
  assert.equal(stored.header.version, version + 1);
  assert.equal(vault.space(profile.id).list('note')[0].data.title, 'before', 'nothing else changed');
  vault.lock();
  const again = await vault.unlock(acct, passphraseOf('Zed'));
  assert.equal(again.migrated, undefined);
  assert.equal(again.kemPub, session.kemPub, 'only once');
  await vault.addNode(url);
  await sync(vault);
  const pub = await vault.client(url).request('GET', `/v1/accounts/${acct}/public`);
  assert.equal(pub.kemPub, session.kemPub);
  assert.equal(await validKem(acct, pub.signPub, pub.kemPub, pub.kemSig), true);
  vault.lock();
});

test('merging keyrings keeps the other device’s changes whichever is newer', () => {
  const older = { updatedAt: 1, spaces: { a: { keys: { 1: 'ka' }, version: 1, epoch: 1 } }, invites: { i: { id: 'i' } }, nodes: ['n1'] };
  const newer = { updatedAt: 2, spaces: { b: { keys: { 1: 'kb' }, version: 1, epoch: 1 } }, invites: {}, nodes: ['n2'] };
  for (const merged of [mergeKeyrings(newer, older), mergeKeyrings(older, newer)]) {
    assert.deepEqual(Object.keys(merged.spaces).sort(), ['a', 'b']);
    assert.deepEqual(Object.keys(merged.invites), ['i']);
    assert.deepEqual([...merged.nodes].sort(), ['n1', 'n2']);
  }
  assert.deepEqual(Object.keys(newer.spaces), ['b'], 'the inputs are not changed');
});

test('two devices that each added an ML-KEM key keep both and settle on the older one', async () => {
  const phone = await account('Vee');
  const acct = phone.session.acct;
  await phone.addNode(url);
  await makeV1Account(phone);
  await sync(phone); // the node now holds the version 1 keyring
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url])), passphraseOf('Vee'));
  assert.equal(laptop.session.migrated, true, 'the new device adds a key to the keyring it fetched');
  await new Promise((r) => setTimeout(r, 5));
  phone.lock();
  await phone.unlock(acct, passphraseOf('Vee'));
  assert.equal(phone.session.migrated, true, 'so does the phone, before it has synced');
  const [laptopKey, phoneKey] = [laptop.session.kemPub, phone.session.kemPub];
  assert.notEqual(laptopKey, phoneKey);
  await sync(laptop); await sync(phone);
  await laptop.persistKeyring(); // a device merges when it next saves its keyring
  await sync(laptop);
  for (const v of [phone, laptop]) {
    assert.deepEqual(v.keyring.kems.map((k) => k.pub), [laptopKey, phoneKey]);
    assert.equal(v.session.kemPub, laptopKey, 'the older key is the published one');
    assert.equal(v.session.record.kemPub, laptopKey);
    assert.equal(v.session.kemKeys.length, 2);
  }
  assert.equal((await phone.client(url).request('GET', `/v1/accounts/${acct}/public`)).kemPub, laptopKey);
  const box = await boxFor({ boxPub: phone.session.boxPub, kemPub: phoneKey }, utf8('sealed to the other key'), 'test');
  for (const v of [phone, laptop]) assert.equal(fromUtf8(await unbox(v.session, box, 'test')), 'sealed to the other key');
  phone.lock(); laptop.lock();
});

/** Add `member` as an app from before hybrid wrapping did: an entry without an ML-KEM key, and a v1 grant. */
async function joinAsV1(owner, profile, member, role = 'contributor') {
  const s = member.session;
  const entry = { acct: s.acct, role, signPub: s.signPub, boxPub: s.boxPub, since: Date.now() };
  await owner.updateMembership(profile, async (doc) => {
    doc.members = [...doc.members, entry];
    doc.grants = { ...doc.grants, [s.acct]: await legacyGrant(doc.space, entry, profile.rawKeys) };
    return doc;
  });
  member.keyring.pending = [{ space: profile.id, owner: owner.session.acct, inviter: owner.session.acct, inviterSign: owner.session.signPub,
    inviterBox: owner.session.boxPub, nodes: [url], inviteId: 'v1', label: '', from: '', role, at: Date.now(), code: '' }];
  await member.persistKeyring();
  await sync(member); // not the owner: its next sync upgrades the profile once nobody is waiting
}

test('profiles shared before hybrid wrapping: v1 grants still open, and the owner’s device replaces the key by itself, removing them from the node', async () => {
  const owner = await account('Oda');
  await owner.addNode(url);
  const profile = await legacyProfile(owner, { kind: 'person', name: 'Oda' });
  await profile.put('allergy', { substance: 'Latex' });
  await sync(owner);
  const helper = await account('Pia');
  await joinAsV1(owner, profile, helper);
  const shared = helper.space(profile.id);
  assert.ok(shared, 'the helper opened a v1 grant');
  assert.equal(shared.list('allergy')[0].data.substance, 'Latex');
  assert.equal(hasV1Grants(profile.membership), true);
  const v1Grant = profile.membership.grants[helper.session.acct].c;
  assert.deepEqual(await owner.keyUpgrade(profile), { waiting: [], invalid: [] }, 'the helper’s app has published an ML-KEM key');

  await sync(owner); // nobody is waiting, so the owner's device upgrades during sync
  assert.equal(profile.membership.epoch, 2, 'a new profile key');
  assert.equal(profile.membership.grantsV, 2);
  assert.equal(hasV1Grants(profile.membership), false);
  assert.equal(profile.membership.grants[owner.session.acct].v, 2, 'the owner’s device keeps a grant of the new key in the document too');
  assert.equal(memberOf(profile.membership, helper.session.acct).kemPub, helper.session.kemPub);
  const { membership: stored } = await owner.client(url).request('GET', `/v1/spaces/${profile.id}`, { session: owner.session });
  assert.ok(Object.values(stored.grants).every((g) => g.v === 2 && fromB64url(g.k).length === 1568), 'the node holds hybrid grants only');
  assert.ok(!JSON.stringify(stored).includes(v1Grant), 'the v1 grant is gone from the node');

  await profile.put('note', { title: 'after the upgrade' });
  await sync(owner); await sync(helper);
  assert.equal(shared.membership.epoch, 2);
  assert.equal(shared.list('note')[0]?.data.title, 'after the upgrade', 'the helper reads records under the new key');
  assert.equal(shared.list('allergy')[0].data.substance, 'Latex', 'and the earlier ones');
  assert.equal(await owner.keyUpgrade(profile), null);
  assert.equal(await owner.upgradeSharing(profile), false, 'nothing left to upgrade');

  // An app from before hybrid wrapping (which keeps fields it does not know) cannot add a v1 grant again or drop the marker.
  const late = await account('Pio');
  const entry = { acct: late.session.acct, role: 'viewer', signPub: late.session.signPub, boxPub: late.session.boxPub, since: Date.now(), writeUntil: 0 };
  const next = async (doc) => signMembership(owner.session, { ...doc, version: profile.membership.version + 1 });
  const withV1 = structuredClone(profile.membership);
  withV1.members.push(entry);
  withV1.grants[entry.acct] = await legacyGrant(profile.id, entry, profile.rawKeys);
  const { grantsV, ...unmarked } = structuredClone(profile.membership);
  for (const [doc, why] of [[withV1, /grant from before hybrid wrapping: update Evolve Health/], [unmarked, /hybrid grants undone: update Evolve Health/]]) {
    const signed = await next(doc);
    assert.match(await checkMembership(signed, profile.membership), why);
    await assert.rejects(owner.client(url).request('PUT', `/v1/spaces/${profile.id}?base=${profile.membership.sig}`, { session: owner.session, body: signed }), why);
    await assert.rejects(owner.client(url).request('PUT', `/v1/spaces/${profile.id}`, { session: owner.session, body: signed }), /update Evolve Health to change this profile/, 'from an app that sends no base');
  }
  owner.lock(); helper.lock(); late.lock();
});

test('a member without an ML-KEM key holds up the upgrade; a removal leaves them out until their app publishes one', async () => {
  const owner = await account('Quin');
  await owner.addNode(url);
  const profile = await legacyProfile(owner, { kind: 'person', name: 'Quin' });
  await sync(owner);
  const ray = await account('Ray');
  const acct = ray.session.acct;
  await makeV1Account(ray); // an app from before ML-KEM: no key on the device or the node
  await joinAsV1(owner, profile, ray);
  const sol = await account('Sol');
  await joinAsV1(owner, profile, sol);
  assert.ok(ray.space(profile.id) && sol.space(profile.id));
  assert.deepEqual(await owner.keyUpgrade(profile), { waiting: [acct], invalid: [] });
  await assert.rejects(owner.upgradeSharing(profile), /One person needs to open Evolve Health once first/);
  assert.equal(profile.membership.epoch, 1);

  // Removing someone still replaces the key at once. Ray gets no grant (nothing is written in v1) and keeps the keys he had.
  await owner.removeMember(profile, sol.session.acct);
  assert.equal(profile.membership.epoch, 2);
  assert.equal(hasV1Grants(profile.membership), false, 'the rotation dropped every v1 grant');
  assert.equal(profile.membership.grants[acct], undefined);
  await profile.put('note', { title: 'under the new key' });
  await sync(owner); await sync(ray);
  assert.equal(ray.space(profile.id).list('note').length, 0, 'not readable for him yet');

  // Ray opens an updated app: unlocking adds an ML-KEM key, and sync publishes it.
  ray.lock();
  assert.equal((await ray.unlock(acct, passphraseOf('Ray'))).migrated, true);
  await sync(ray);
  owner.kemCache.clear(); // the owner's device asked a moment ago, and would otherwise ask again in 5 minutes
  await sync(owner);
  assert.equal(memberOf(profile.membership, acct).kemPub, ray.session.kemPub);
  assert.equal(profile.membership.grants[acct].v, 2, 'caught up with a hybrid grant');
  await sync(ray);
  assert.equal(ray.space(profile.id).list('note')[0]?.data.title, 'under the new key');
  owner.lock(); ray.lock(); sol.lock();
});

test('a reply sealed by an app from before hybrid wrapping is still read; approving it waits for their ML-KEM key', async () => {
  const owner = await account('Tess');
  await owner.addNode(url);
  const profile = await owner.createProfile({ kind: 'person', name: 'Tess' });
  await profile.put('allergy', { substance: 'Peanut' });
  await sync(owner);
  const { code } = await owner.createInvite(profile, { role: 'viewer', label: 'Uri' });
  const p = Vault.parseInvite(code);
  assert.match(p.oq, /^[A-Za-z0-9_-]{43}$/, 'the link names the inviter’s ML-KEM key by its hash');

  const uri = await account('Uri');
  const acct = uri.session.acct;
  await makeV1Account(uri);
  await uri.syncAccount(url);
  const me = { acct, signPub: uri.session.signPub, boxPub: uri.session.boxPub, name: 'Uri' };
  const message = { type: 'invite-accept', invite: p.i, space: p.s, ...me, mac: b64url(await uri.inviteMac(p, me)) };
  await uri.client(url).request('POST', `/v1/accounts/${p.o}/inbox`, { body: await legacyBoxFor(p.ob, JSON.stringify(message), `inbox|${p.o}`) });
  uri.keyring.pending = [{ space: p.s, owner: p.w, inviter: p.o, inviterSign: p.os, inviterBox: p.ob, nodes: [url], inviteId: p.i, label: p.l, from: p.f, role: p.r, at: Date.now(), code: '' }];
  await uri.persistKeyring();

  await sync(owner);
  const [request] = owner.requests();
  assert.equal(request.acct, acct);
  assert.equal(request.kemPub, undefined);
  await owner.approveRequest(request.id);
  assert.ok(memberOf(profile.membership, acct), 'a member');
  assert.equal(profile.membership.grants[acct], undefined, 'with no grant until they have an ML-KEM key');
  await sync(owner); await sync(uri);
  assert.equal(uri.space(profile.id), null, 'still waiting');

  uri.lock();
  await uri.unlock(acct, passphraseOf('Uri'));
  await sync(uri);
  owner.kemCache.clear();
  await sync(owner);
  assert.equal(profile.membership.grants[acct]?.v, 2);
  await sync(uri);
  assert.equal(uri.space(profile.id)?.list('allergy')[0].data.substance, 'Peanut');
  owner.lock(); uri.lock();
});

test('invites check the inviter’s ML-KEM key against the link, and need a node that stores hybrid messages', async () => {
  const owner = await account('Abe');
  await owner.addNode(url);
  const profile = await owner.createProfile({ kind: 'person', name: 'Abe' });
  await sync(owner);
  const { code } = await owner.createInvite(profile, { role: 'viewer', label: 'Bo' });
  const bo = await account('Bo');
  const p = Vault.parseInvite(code);
  const otherKey = b64url(utf8(JSON.stringify({ ...p, oq: b64url(new Uint8Array(32)) })));
  await assert.rejects(bo.acceptInvite(otherKey), /does not have the keys this invite names/);
  const real = bo.client.bind(bo);
  bo.client = (u) => {
    const c = real(u);
    return { request: (...args) => c.request(...args), info: async () => ({ ...(await c.info()), features: ['share-pin'] }) };
  };
  await assert.rejects(bo.acceptInvite(code), /node needs an update/);
  bo.client = real;
  await bo.acceptInvite(code);
  await sync(owner);
  assert.equal(owner.requests()[0].acct, bo.session.acct);
  owner.lock(); bo.lock();
});

test('a membership document naming an ML-KEM key its member did not sign is refused', async () => {
  const { owner, profile, helper } = await sharedProfile('Wim', 'Xia');
  assert.equal(memberOf(profile.membership, helper.session.acct).kemPub, helper.session.kemPub);
  const stranger = await account('Yul');
  await assert.rejects(owner.updateMembership(profile, (doc) => {
    Object.assign(doc.members.find((m) => m.acct === helper.session.acct), { kemPub: stranger.session.kemPub, kemSig: stranger.session.kemSig });
    return doc;
  }), /member key mismatch/);
  owner.lock(); helper.lock(); stranger.lock();
});

test('a member’s signed ML-KEM key that fails the FIPS 203 check is refused: removals, the upgrade and catch-up go on without them', async () => {
  const owner = await account('Cy');
  await owner.addNode(url);
  const profile = await legacyProfile(owner, { kind: 'person', name: 'Cy' });
  await profile.put('allergy', { substance: 'Iodine' });
  await sync(owner);
  const dee = await account('Dee');
  const acct = dee.session.acct;
  await makeV1Account(dee);
  await joinAsV1(owner, profile, dee);
  const eli = await account('Eli');
  await joinAsV1(owner, profile, eli);
  // A node answers for Dee with a key Dee signed whose first coefficient is 4095, not below q = 3329.
  const bad = fromB64url(owner.session.kemPub);
  bad[0] = 0xff; bad[1] |= 0x0f;
  const badKem = { kemPub: b64url(bad), kemSig: b64url(await sign(dee.session.signer, kemText(acct, b64url(bad)))) };
  assert.equal(await validKem(acct, dee.session.signPub, badKem.kemPub, badKem.kemSig), false, 'signed, but not a valid key');
  const real = owner.client.bind(owner);
  owner.client = (u) => {
    const c = real(u);
    return { request: async (method, path, opts) => {
      const res = await c.request(method, path, opts);
      return path === `/v1/accounts/${acct}/public` ? { ...res, ...badKem } : res;
    }, info: () => c.info() };
  };

  assert.deepEqual(await owner.keyUpgrade(profile), { waiting: [acct], invalid: [acct] }, 'Dee is named as waiting, with a key that does not work');
  await sync(owner); // catch-up and the automatic upgrade pass over Dee without failing
  assert.equal(memberOf(profile.membership, acct).kemPub, undefined);
  assert.equal(memberOf(profile.membership, eli.session.acct).kemPub, eli.session.kemPub, 'Eli was caught up');
  assert.equal(profile.membership.epoch, 1, 'no upgrade by itself while Dee waits');
  await assert.rejects(owner.upgradeSharing(profile), /One person needs to open Evolve Health once first/);
  assert.equal(await owner.upgradeSharing(profile, { anyway: true }), true);
  assert.equal(profile.membership.epoch, 2);
  assert.equal(hasV1Grants(profile.membership), false);
  assert.equal(profile.membership.grants[acct], undefined, 'no grant for Dee');
  await owner.removeMember(profile, eli.session.acct);
  assert.equal(profile.membership.epoch, 3, 'a removal goes on too');
  await profile.put('note', { title: 'after the upgrade' });
  owner.kemCache.clear();
  await sync(owner);
  assert.equal(memberOf(profile.membership, acct).kemPub, undefined, 'catch-up refuses the key as well');

  // Dee's updated app publishes a usable key: the owner's device catches her up.
  owner.client = real;
  dee.lock();
  await dee.unlock(acct, passphraseOf('Dee'));
  await sync(dee);
  owner.kemCache.clear();
  await sync(owner);
  assert.equal(profile.membership.grants[acct]?.v, 2);
  await sync(dee);
  assert.equal(dee.space(profile.id).list('note')[0]?.data.title, 'after the upgrade');
  assert.equal(dee.space(profile.id).list('allergy')[0]?.data.substance, 'Iodine');
  owner.lock(); dee.lock(); eli.lock();
});

test('a new profile key is used only once a node has taken it, so two devices replacing it at once agree', async () => {
  const { owner: phone, profile, helper } = await sharedProfile('Flo', 'Gus');
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url])), passphraseOf('Flo'));
  await sync(laptop);
  const onLaptop = laptop.space(profile.id);
  assert.ok(onLaptop);
  const state = (v, s) => ({ epoch: s.membership.epoch, version: s.membership.version, keys: { ...s.rawKeys }, kept: { ...v.keyring.spaces[s.id].keys } });
  const before = state(phone, profile);

  // No node takes it: nothing changes, and records go on under the current key.
  const real = phone.client.bind(phone);
  phone.client = (u) => {
    const c = real(u);
    return { request: (method, ...rest) => (method === 'PUT' ? Promise.reject(new Error('offline')) : c.request(method, ...rest)), info: () => c.info() };
  };
  await assert.rejects(phone.removeMember(profile, helper.session.acct), /No answer from the profile’s home sync node, so nothing changed here/);
  assert.deepEqual(state(phone, profile), before);
  assert.ok(memberOf(profile.membership, helper.session.acct));
  phone.client = real;

  // Both of the owner's devices replace the key at the same moment: the node takes one, the other keeps the old key.
  const results = await Promise.allSettled([phone.rotateKeys(profile), laptop.rotateKeys(onLaptop)]);
  assert.deepEqual(results.map((r) => r.status).sort(), ['fulfilled', 'rejected']);
  await sync(phone); await sync(laptop); await sync(helper);
  const epoch = before.epoch + 1;
  for (const s of [profile, onLaptop, helper.space(profile.id)]) {
    assert.equal(s.membership.epoch, epoch);
    assert.equal(s.rawKeys[epoch], profile.rawKeys[epoch], 'one key for the new epoch everywhere');
  }
  await onLaptop.put('note', { title: 'from the laptop' });
  await sync(laptop); await sync(phone); await sync(helper);
  assert.equal(profile.list('note')[0]?.data.title, 'from the laptop');
  assert.equal(helper.space(profile.id).list('note')[0]?.data.title, 'from the laptop');
  phone.lock(); laptop.lock(); helper.lock();
});

test('a keyring that lost its published ML-KEM key gets it back from a node before making another', async () => {
  const phone = await account('Hal');
  const acct = phone.session.acct;
  await phone.addNode(url);
  await sync(phone);
  const published = phone.session.kemPub;
  // An app version that dropped `kems` while merging keyrings saved this on the device; the node still has the key.
  const { kems, ...dropped } = phone.session.keyring;
  phone.session.keyring = dropped;
  await phone.persistKeyring();
  assert.equal((await phone.db.getAccount(acct)).kemPub, published);
  phone.lock();
  const session = await phone.unlock(acct, passphraseOf('Hal'));
  assert.equal(session.kemPub, published, 'the same key, from the node’s copy of the keyring');
  assert.equal(session.keyring.kems.length, 1);
  assert.equal(session.migrated, true, 'and saved on the device again');
  await sync(phone);
  assert.equal((await phone.client(url).request('GET', `/v1/accounts/${acct}/public`)).kemPub, published);
  phone.lock();
});

test('a member’s other ML-KEM key replaces the one in their entry, and a device without it gets it from the keyring on a node', async () => {
  const { owner, profile, helper } = await sharedProfile('Ivy', 'Jon');
  const acct = helper.session.acct;
  const tablet = await Vault.open({ memory: true });
  await tablet.signInWithKit(parseKit(kitLink('https://example.test/app/', helper.session.record, [url])), passphraseOf('Jon'));
  await sync(tablet);
  // The tablet holds a key older than the phone's (as after merging with a device that had it), so it is the one published.
  const { seed, pub } = await generateKem();
  const older = { seed: b64url(seed), pub: b64url(pub), at: 0, sig: b64url(await sign(tablet.session.signer, kemText(acct, b64url(pub)))) };
  adoptKeyring(tablet.session, { ...tablet.session.keyring, kems: [...tablet.session.keyring.kems, older] });
  await tablet.persistKeyring();
  await sync(tablet);
  assert.equal((await owner.client(url).request('GET', `/v1/accounts/${acct}/public`)).kemPub, older.pub);

  owner.kemCache.clear();
  await sync(owner); // catch-up: the entry takes the published key, and the grant is sealed to it
  assert.equal(memberOf(profile.membership, acct).kemPub, older.pub);
  await owner.rotateKeys(profile); // a new profile key, wrapped to it
  await profile.put('note', { title: 'under the new key' });
  await sync(owner);

  assert.equal(helper.session.kemKeys.length, 1, 'the phone does not have that key yet');
  await sync(helper);
  assert.equal(helper.session.kemKeys.length, 2, 'it merged the keyring from the node to open its grant');
  assert.equal(helper.space(profile.id).list('note')[0]?.data.title, 'under the new key');
  const saved = helper.keyring.spaces[profile.id].keys[2];
  owner.lock(); helper.lock(); tablet.lock();
  assert.ok(saved, 'and the new profile key is in the keyring it took, which it saves');
});

/** Hold back a device's own membership changes during sync (autoUpgrade and catch-up) until `release`. */
function holdBack(vault, id) {
  vault.catchUpGrants = async () => {};
  vault.upgradeTried.set(id, Date.now() + 1e9);
  return () => { delete vault.catchUpGrants; vault.upgradeTried.delete(id); };
}

test('a device that loses a race with the automatic key upgrade takes the winner’s document instead of forking, and no record becomes unreadable', async () => {
  const phone = await account('Kai');
  await phone.addNode(url);
  const profile = await legacyProfile(phone, { kind: 'person', name: 'Kai' });
  const releasePhone = holdBack(phone, profile.id);
  await profile.put('allergy', { substance: 'Pollen' });
  await sync(phone);
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url])), passphraseOf('Kai'));
  const releaseLaptop = holdBack(laptop, profile.id);
  const helper = await account('Lou');
  await joinAsV1(phone, profile, helper); // Lou's entry has no ML-KEM key, though her app published one: catch-up is due
  await sync(laptop);
  const onLaptop = laptop.space(profile.id);
  const stale = onLaptop.membership;
  assert.equal(stale.sig, profile.membership.sig, 'both devices hold version N');

  // The phone's automatic upgrade lands first: version N+1, a new epoch and key.
  releasePhone();
  await sync(phone);
  const epoch = stale.epoch + 1;
  assert.equal(profile.membership.epoch, epoch);
  assert.ok(keyCheckCurrent(profile.membership));
  await profile.put('note', { title: 'from the phone under the new key' });
  await sync(phone);

  // The laptop, still on N, catches up Lou's grant: the node refuses it (409), so the laptop changes nothing of its
  // own and loads the phone's document instead of going on with a fork of N+1.
  delete laptop.catchUpGrants;
  await laptop.catchUpGrants(onLaptop);
  assert.equal(onLaptop.membership.sig, profile.membership.sig, 'the node’s document, not a fork');
  assert.equal(onLaptop.rawKeys[epoch], profile.rawKeys[epoch], 'and its key');
  await onLaptop.put('note', { title: 'from the laptop' });

  // Its own upgrade comes due later: there is nothing left to upgrade, so the phone's key stays.
  releaseLaptop();
  await sync(laptop); await sync(phone); await sync(helper); await sync(laptop);
  const onHelper = helper.space(profile.id);
  for (const [s, who] of [[profile, 'phone'], [onLaptop, 'laptop'], [onHelper, 'Lou']]) {
    assert.equal(s.membership.epoch, epoch, who);
    assert.equal(s.rawKeys[epoch], profile.rawKeys[epoch], `one key for the epoch on the ${who}`);
    assert.deepEqual(s.list('note').map((r) => r.data.title).sort(), ['from the laptop', 'from the phone under the new key'], `every note reads on the ${who}`);
    assert.equal(s.list('allergy')[0]?.data.substance, 'Pollen');
  }
  phone.lock(); laptop.lock(); helper.lock();
});

test('a grant that brings another key for an epoch a device holds is taken: both keys open records, and the key fingerprint decides which writes', async () => {
  const { owner, profile, helper } = await sharedProfile('Mae', 'Ned');
  const { membership: doc } = profile;
  assert.ok(keyCheckCurrent(doc), 'new profiles carry a fingerprint of their key');
  const e = doc.epoch;
  const original = profile.rawKeys[e];
  assert.equal(doc.keyCheck, await epochKeyCheck(profile.id, e, original));
  const otherKey = newEpochKey();
  const check = (key) => epochKeyCheck(profile.id, e, key);
  // An app from before the fingerprint keeps the field through its own rotation: allowed, and it names no current key.
  const next = (n, change) => signMembership(owner.session, { ...structuredClone(doc), version: doc.version + n, ...change });
  const oldApp = await next(1, { epoch: e + 1 });
  assert.equal(await checkMembership(oldApp, doc), null);
  assert.equal(keyCheckCurrent(oldApp), false);
  assert.equal(await checkMembership(await next(1, { keyCheck: `${e + 1}.${doc.keyCheck.split('.')[1]}` }), doc), 'malformed', 'never for a later epoch');
  assert.equal(await checkMembership(await next(1, { keyCheck: await check(otherKey) }), doc), null, 'another key for the epoch is no rule break: devices keep both');

  const onHelper = helper.space(profile.id);
  const member = memberOf(doc, helper.session.acct);
  const withGrant = async (n, keyCheck) => next(n, { keyCheck, grants: { ...doc.grants, [member.acct]: await grantFor(profile.id, member, { ...profile.rawKeys, [e]: otherKey }) } });
  await helper.applyMembership(onHelper, await withGrant(1, doc.keyCheck));
  assert.equal(onHelper.rawKeys[e], original, 'the fingerprint names the key held: it keeps writing with it');
  assert.deepEqual(onHelper.otherKeys[e], [otherKey], 'and keeps the other for reading');
  await helper.applyMembership(onHelper, await withGrant(2, await check(otherKey)));
  assert.equal(onHelper.rawKeys[e], otherKey, 'the fingerprint names the other key: it writes with that one');
  assert.deepEqual(onHelper.otherKeys[e], [original]);
  await helper.applyMembership(onHelper, await withGrant(3, await check(newEpochKey())));
  assert.equal(onHelper.rawKeys[e], undefined, 'a key it does not have: nothing to write with');
  assert.deepEqual([...onHelper.otherKeys[e]].sort(), [original, otherKey].sort(), 'and nothing dropped');
  await assert.rejects(onHelper.put('note', { title: 'x' }), /does not have the profile’s current key yet/);
  const acct = helper.session.acct;
  helper.lock();
  await helper.unlock(acct, passphraseOf('Ned'));
  assert.equal(helper.space(profile.id).list('allergy')[0]?.data.substance, 'Sulfa', 'records sealed with the first key still open');
  owner.lock(); helper.lock();
});

test('merging keyrings never replaces a profile key: this device’s stays in use and the other still opens records', async () => {
  const a = { updatedAt: 1, spaces: { s: { keys: { 1: 'k1', 2: 'kA' }, version: 3, epoch: 2 } }, invites: {}, nodes: [] };
  const b = { updatedAt: 2, spaces: { s: { keys: { 1: 'k1', 2: 'kB' }, version: 3, epoch: 2, otherKeys: { 1: ['k0'] } } }, invites: {}, nodes: [] };
  assert.deepEqual(mergeKeyrings(a, b).spaces.s.keys, { 1: 'k1', 2: 'kA' }, 'the older keyring’s key when it is this device’s');
  assert.deepEqual(mergeKeyrings(a, b).spaces.s.otherKeys, { 1: ['k0'], 2: ['kB'] });
  assert.deepEqual(mergeKeyrings(b, a).spaces.s.keys, { 1: 'k1', 2: 'kB' });
  assert.deepEqual(mergeKeyrings(b, a).spaces.s.otherKeys, { 1: ['k0'], 2: ['kA'] });
  assert.equal(mergeKeyrings(a, structuredClone(a)).spaces.s.otherKeys, undefined);
  // This device set both keys aside (the document names a third it does not have yet): the other device's is not promoted.
  const asideHere = { updatedAt: 3, spaces: { s: { keys: { 1: 'k1' }, otherKeys: { 2: ['kA', 'kB'] }, version: 4, epoch: 2 } }, invites: {}, nodes: [] };
  assert.equal(mergeKeyrings(asideHere, b).spaces.s.keys[2], undefined);
  assert.deepEqual(mergeKeyrings(asideHere, b).spaces.s.otherKeys[2], ['kA', 'kB']);

  const vault = await account('Oli');
  const profile = await vault.createProfile({ kind: 'person', name: 'Oli' });
  await profile.put('note', { title: 'sealed with the other key' });
  const copy = new Space({ id: profile.id, db: vault.db, session: vault.session, clock: new Clock(), membership: profile.membership, keys: { 1: newEpochKey() } });
  await copy.load();
  assert.equal(copy.list('note').length, 0);
  copy.setKeys(copy.rawKeys, { 1: [profile.rawKeys[1]] });
  await copy.ingest(await vault.db.getOps(profile.id));
  assert.equal(copy.list('note')[0]?.data.title, 'sealed with the other key');
  vault.lock();
});

test('a membership change no node took leaves nothing changed, and says why', async () => {
  const { owner, profile, helper } = await sharedProfile('Pam', 'Quy');
  const before = { sig: profile.membership.sig, keys: { ...profile.rawKeys } };
  const real = owner.client.bind(owner);
  const failPut = (err) => { owner.client = (u) => { const c = real(u); return { request: (m, ...rest) => (m === 'PUT' ? Promise.reject(err) : c.request(m, ...rest)), info: () => c.info() }; }; };
  const unchanged = () => { assert.equal(profile.membership.sig, before.sig); assert.deepEqual(profile.rawKeys, before.keys); };
  failPut(new Error('offline'));
  await assert.rejects(owner.changeRole(profile, helper.session.acct, 'viewer'), (err) => err instanceof MembershipError && err.reason === 'unreachable' && /No answer from the profile’s home sync node/.test(err.message));
  unchanged();
  failPut(new NodeError(403, 'Not a member with that access'));
  await assert.rejects(owner.removeMember(profile, helper.session.acct), /home sync node refused the change, so nothing changed \(Not a member with that access\)/);
  unchanged();
  // The account's node list changes only when every profile could follow.
  await assert.rejects(owner.removeNode(url), /refused the change/);
  assert.deepEqual(owner.keyring.nodes, [url], 'still in use');
  const nowhere = 'http://127.0.0.1:9';
  owner.client = (u) => (u === nowhere ? { info: async () => ({ software: 'evolve-health-node' }), request: () => Promise.reject(new Error('offline')) } : real(u));
  await assert.rejects(owner.addNode(nowhere), /offline/);
  assert.deepEqual(owner.keyring.nodes, [url], 'not added when the account could not register there');
  owner.client = real;

  // Another device changed it first, so that this change no longer fits: this one loads that change and changes
  // nothing of its own.
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', owner.session.record, [url])), passphraseOf('Pam'));
  await sync(laptop);
  await laptop.removeMember(laptop.space(profile.id), helper.session.acct);
  await assert.rejects(owner.changeRole(profile, helper.session.acct, 'viewer'), /Someone changed who has access at the same moment/);
  assert.equal(profile.membership.sig, laptop.space(profile.id).membership.sig, 'it has their change now');
  assert.equal(memberOf(profile.membership, helper.session.acct), null);
  owner.lock(); helper.lock(); laptop.lock();
});

test('catch-up replaces a member’s usable ML-KEM key at most once a day, and a grant retry saves nothing when the keyring on the node adds nothing', async () => {
  const { owner, profile, helper } = await sharedProfile('Rex', 'Sam');
  const acct = helper.session.acct;
  const publishOther = async () => {
    const { seed, pub } = await generateKem();
    const kem = { seed: b64url(seed), pub: b64url(pub), at: 0, sig: b64url(await sign(helper.session.signer, kemText(acct, b64url(pub)))) };
    adoptKeyring(helper.session, { ...helper.session.keyring, kems: [...helper.session.keyring.kems, kem] }); // older: the one published
    await helper.persistKeyring();
    await sync(helper);
    owner.kemCache.clear();
    return kem.pub;
  };
  const first = await publishOther();
  await sync(owner);
  assert.equal(memberOf(profile.membership, acct).kemPub, first, 'the first replacement goes ahead');
  const version = profile.membership.version;
  await publishOther();
  await sync(owner);
  assert.equal(memberOf(profile.membership, acct).kemPub, first, 'another one the same day waits');
  assert.equal(profile.membership.version, version, 'and nothing was written');

  // A grant this device cannot open: it merges the keyring on the node once, and saves nothing if that adds nothing.
  const onHelper = helper.space(profile.id);
  const stray = b64url((await generateKem()).pub);
  const sealedElsewhere = await signMembership(owner.session, { ...structuredClone(profile.membership), version: profile.membership.version + 1,
    grants: { ...profile.membership.grants, [acct]: await grantFor(profile.id, { ...memberOf(profile.membership, acct), kemPub: stray }, profile.rawKeys) } });
  const header = helper.session.record.header.version;
  let fetched = 0;
  const real = helper.client.bind(helper);
  helper.client = (u) => { const c = real(u); return { request: (m, p, o) => { if (p.endsWith('/header')) fetched++; return c.request(m, p, o); }, info: () => c.info() }; };
  for (let i = 0; i < 2; i++) await assert.rejects(helper.openMyGrant(sealedElsewhere));
  assert.equal(fetched, 1, 'once, not at every sync');
  assert.equal(helper.session.record.header.version, header, 'the keyring was not saved again');
  helper.client = real;
  assert.equal(onHelper.membership.version, version, 'the document it could not open was not taken');
  owner.lock(); helper.lock();
});

test('every way in gets the ML-KEM key back: a backup whose keyring lost it, and invites fail clearly without one', async () => {
  const phone = await account('Tia');
  const acct = phone.session.acct;
  await phone.addNode(url);
  await sync(phone);
  const published = phone.session.kemPub;
  const { kems, ...dropped } = phone.session.keyring;
  phone.session.keyring = dropped;
  await phone.persistKeyring();
  const backup = await phone.exportBackup();
  const { secretKey } = phone.session.record;
  phone.lock();
  const restored = await Vault.open({ memory: true });
  const session = await restored.restoreBackup(backup, secretKey, passphraseOf('Tia'));
  assert.equal(session.kemPub, published, 'from the node’s copy of the keyring');
  assert.equal((await restored.db.getAccount(acct)).kemPub, published);
  const profile = await restored.createProfile({ kind: 'person', name: 'Tia' });
  await sync(restored);
  restored.session.kemPub = undefined; // as a session from before this fix would have been
  await assert.rejects(restored.createInvite(profile, { role: 'viewer', label: 'Ugo' }), /This device has no ML-KEM key yet/);
  restored.lock();
});

test('an invite reply whose ML-KEM key fails the check is kept as a reply without a key', async () => {
  const owner = await account('Val');
  await owner.addNode(url);
  const profile = await owner.createProfile({ kind: 'person', name: 'Val' });
  await sync(owner);
  const { code } = await owner.createInvite(profile, { role: 'viewer', label: 'Wes' });
  const p = Vault.parseInvite(code);
  const wes = await account('Wes');
  const stranger = await account('Xan');
  const me = { acct: wes.session.acct, signPub: wes.session.signPub, boxPub: wes.session.boxPub, name: 'Wes', kemPub: stranger.session.kemPub, kemSig: stranger.session.kemSig };
  const message = { type: 'invite-accept', invite: p.i, space: p.s, ...me, mac: b64url(await wes.inviteMac(p, me)) };
  await wes.client(url).request('POST', `/v1/accounts/${p.o}/inbox`, { body: await legacyBoxFor(p.ob, JSON.stringify(message), `inbox|${p.o}`) });
  await sync(owner);
  const [request] = owner.requests();
  assert.equal(request?.acct, wes.session.acct, 'not dropped');
  assert.equal(request.kemPub, undefined, 'without the key someone else signed');
  owner.lock(); wes.lock(); stranger.lock();
});

test('an old profile that lost its only v1 grant still needs the key upgrade; a device zeroes ML-KEM seeds it no longer holds', async () => {
  const members = [{ acct: 'a', role: 'owner' }, { acct: 'b', role: 'viewer' }];
  assert.equal(needsKeyUpgrade({ members, grants: {} }), true, 'more than one member, no grants left, no marker');
  assert.equal(needsKeyUpgrade({ members: members.slice(0, 1), grants: {} }), false);
  assert.equal(needsKeyUpgrade({ members, grants: {}, grantsV: 2 }), false);

  const vault = await account('Yan');
  const { session } = vault;
  const held = session.kemKeys[0];
  const { seed, pub } = await generateKem();
  const other = { seed: b64url(seed), pub: b64url(pub), at: Date.now(), sig: 'x' };
  adoptKeyring(session, { ...session.keyring, kems: [...session.keyring.kems, other] });
  assert.equal(session.kemKeys.find((k) => k.pub === held.pub).seed, held.seed, 'the same bytes, not a copy');
  const added = session.kemKeys.find((k) => k.pub === other.pub);
  adoptKeyring(session, { ...session.keyring, kems: session.keyring.kems.filter((k) => k.pub !== other.pub) });
  assert.ok(added.seed.every((b) => b === 0), 'the dropped seed is zeroed');
  vault.lock();
  assert.ok(held.seed.every((b) => b === 0), 'and lock zeroes the rest');
});

test('a v1 grant an old app wrote through a node from before 0.3.0 after the upgrade: the owner’s device takes that change and replaces the key at once', async () => {
  const { owner, profile, helper } = await sharedProfile('Zed', 'Ama');
  // The home node is from before 0.3.0: documents do not name it by id, and it takes copies.
  owner.nodeId = async () => undefined;
  await owner.updateMembership(profile, (doc) => { delete doc.homeId; doc.homeMoved = doc.version + 1; return doc; });
  await sync(helper);
  const late = await account('Bea');
  await makeV1Account(late);
  const entry = { acct: late.session.acct, role: 'viewer', signPub: late.session.signPub, boxPub: late.session.boxPub, since: Date.now(), writeUntil: 0 };
  const withV1 = structuredClone(profile.membership);
  withV1.members.push(entry);
  withV1.grants[entry.acct] = await legacyGrant(profile.id, entry, profile.rawKeys);
  const exposed = await signMembership(owner.session, { ...withV1, version: profile.membership.version + 1 });
  const epoch = profile.membership.epoch;
  // This node refuses it, so each device is shown it once, as an old node would serve it.
  const serveOnce = (vault) => {
    const real = vault.client.bind(vault);
    let served = false;
    vault.client = (u) => { const c = real(u); return { request: (m, p, o) => (m === 'GET' && p === `/v1/spaces/${profile.id}` && !served ? (served = true, Promise.resolve({ membership: exposed }))
      : c.request(m, p.replace(`?base=${exposed.sig}`, '?copy=1'), o)), info: () => c.info() }; }; // an old node holds it, and ignores `base`
    return () => { vault.client = real; };
  };
  const restoreHelper = serveOnce(helper);
  await helper.syncAll();
  assert.match(helper.nodeStatus.get(url).error, /does not verify/, 'a helper refuses it');
  restoreHelper();

  const restoreOwner = serveOnce(owner);
  await sync(owner);
  restoreOwner();
  assert.equal(profile.membership.version, exposed.version + 1, 'the key replaced on top of that change');
  assert.equal(profile.membership.epoch, epoch + 1);
  assert.ok(memberOf(profile.membership, late.session.acct), 'the change itself is kept');
  assert.equal(hasV1Grants(profile.membership), false);
  assert.equal(profile.membership.grants[late.session.acct], undefined, 'no grant until their app has an ML-KEM key');
  await profile.put('note', { title: 'under a key never in a v1 grant' });
  await sync(owner); await sync(helper);
  assert.equal(helper.space(profile.id).list('note')[0]?.data.title, 'under a key never in a v1 grant');
  owner.lock(); helper.lock(); late.lock();
});

test('a document of the same version that no node took gives way to the one on the profile’s first node, and what this device wrote stays readable here', async () => {
  const { owner: phone, profile, helper } = await sharedProfile('Cal', 'Dov');
  clearTimeout(phone.syncSoon);
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url])), passphraseOf('Cal'));
  await sync(laptop);
  const onLaptop = laptop.space(profile.id);
  await laptop.changeRole(onLaptop, helper.session.acct, 'viewer'); // the node takes the laptop's version N+1

  // The phone, on an app from before changes waited for a node, replaced the key in its own N+1 and wrote under it.
  const epoch = profile.membership.epoch + 1;
  const forkKey = newEpochKey();
  const fork = await phone.prepareMembership(profile, async (doc) => ({ ...doc, epoch, keyCheck: await epochKeyCheck(doc.space, epoch, forkKey) }));
  assert.equal(fork.version, onLaptop.membership.version);
  const entry = phone.keyring.spaces[profile.id];
  entry.keys = { ...entry.keys, [epoch]: forkKey };
  profile.setKeys(entry.keys);
  profile.membership = fork;
  await phone.db.setMeta(`membership:${profile.id}`, fork);
  await profile.put('note', { title: 'written under the forked key' });

  await sync(phone);
  assert.equal(profile.membership.sig, onLaptop.membership.sig, 'the node’s document');
  assert.equal(memberOf(profile.membership, helper.session.acct).role, 'viewer');
  assert.equal(profile.epoch, epoch - 1, 'records are written under the node’s epoch, not the forked key');
  await profile.put('note', { title: 'after' });
  await sync(phone); await sync(helper);
  assert.ok(helper.space(profile.id).list('note').some((r) => r.data.title === 'after'));
  const acct = phone.session.acct;
  phone.lock();
  await phone.unlock(acct, passphraseOf('Cal')); // read again from storage, with the keys the keyring kept
  assert.deepEqual(phone.space(profile.id).list('note').map((r) => r.data.title).sort(), ['after', 'written under the forked key'], 'and still opens what it sealed with the forked key');
  phone.lock(); laptop.lock(); helper.lock();
});

test('signing in with the Emergency Kit notices a keyring that lost its ML-KEM key, and gets it from another node', async () => {
  const dir2 = await mkdtemp(join(tmpdir(), 'eh-node-'));
  const server2 = createServer({ dataDir: dir2 });
  await new Promise((r) => server2.listen(0, '127.0.0.1', r));
  const url2 = `http://127.0.0.1:${server2.address().port}`;
  try {
    const phone = await account('Eve');
    await phone.addNode(url);
    await phone.addNode(url2);
    await sync(phone); // both nodes hold the keyring with its ML-KEM key
    const published = phone.session.kemPub;
    const { kems, ...dropped } = phone.session.keyring;
    phone.session.keyring = dropped;
    await phone.persistKeyring();
    const real = phone.client.bind(phone);
    phone.client = (u) => (u === url2 ? { request: () => Promise.reject(new Error('offline')), info: () => Promise.reject(new Error('offline')) } : real(u));
    await phone.syncAll(); // only the first node gets the keyring without it
    phone.client = real;
    const kit = parseKit(kitLink('https://example.test/app/', phone.session.record, [url]));
    phone.lock();
    const laptop = await Vault.open({ memory: true });
    const session = await laptop.signInWithKit(kit, passphraseOf('Eve'));
    assert.equal(session.kemPub, published, 'the published key, from the other node’s copy, not a new one');
    laptop.lock();
  } finally {
    server2.closeAllConnections();
    server2.close();
    await rm(dir2, { recursive: true, force: true });
  }
});

/** A second node for one test; `fn(url2)`. */
async function withSecondNode(fn) {
  const dir2 = await mkdtemp(join(tmpdir(), 'eh-node-'));
  const server2 = createServer({ dataDir: dir2, rateLimit: 1e6 });
  await new Promise((r) => server2.listen(0, '127.0.0.1', r));
  try { await fn(`http://127.0.0.1:${server2.address().port}`); } finally {
    server2.closeAllConnections();
    server2.close();
    await rm(dir2, { recursive: true, force: true });
  }
}

/** Let `vault` reach only `urls` (all again with null). */
function reach(vault, urls) {
  vault.realClient ??= vault.client.bind(vault);
  const real = vault.realClient;
  const offline = { request: () => Promise.reject(new Error('offline')), info: () => Promise.reject(new Error('offline')) };
  vault.client = urls ? (u) => (urls.includes(u) ? real(u) : offline) : real;
}

const docAt = async (vault, node, id) => (await vault.client(node).request('GET', `/v1/spaces/${id}`, { session: vault.session })).membership;

/** Invite `name` to `profile` on all its nodes as `role`, approve, and sync until they are in. */
async function invite(owner, profile, name, role = 'contributor') {
  const { code } = await owner.createInvite(profile, { role, label: name });
  const member = await account(name);
  await member.acceptInvite(code);
  await owner.syncAll();
  await owner.approveRequest(owner.requests().find((r) => r.acct === member.session.acct).id);
  await owner.syncAll(); await member.syncAll(); await member.syncAll();
  assert.ok(member.space(profile.id), `${name} joined`);
  return member;
}

const titles = (s) => s.list('note').map((r) => r.data.title).sort();

test('two devices rotating at once through different nodes: the home node takes one, nothing splits, and every record stays readable', async () => {
  await withSecondNode(async (url2) => {
    const phone = await account('Gil');
    await phone.addNode(url2);
    await phone.addNode(url);
    const profile = await phone.createProfile({ kind: 'person', name: 'Gil' });
    assert.equal(homeOf(profile.membership), url2, 'the first node is the home node');
    await profile.put('allergy', { substance: 'Dust' });
    await sync(phone);
    const helper = await invite(phone, profile, 'Hob');
    const laptop = await Vault.open({ memory: true });
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url2])), passphraseOf('Gil'));
    reach(laptop, [url2]); // the laptop reaches only the home node; the phone reaches both
    await laptop.syncAll();
    const onLaptop = laptop.space(profile.id);
    const before = profile.membership;
    assert.equal(onLaptop.membership.sig, before.sig);

    // The phone's change reaches the home node just after the laptop's (and the other node would have taken it).
    let release;
    const gate = new Promise((r) => { release = r; });
    const real = phone.client.bind(phone);
    phone.client = (u) => { const c = real(u); return { request: async (m, path, o) => { if (m === 'PUT' && u === url2 && path.startsWith(`/v1/spaces/${profile.id}?`)) await gate; return c.request(m, path, o); }, info: () => c.info() }; };
    const results = await Promise.allSettled([laptop.rotateKeys(onLaptop).finally(release), phone.rotateKeys(profile)]);
    phone.client = real;
    assert.equal(results[0].status, 'fulfilled', 'the laptop’s rotation reached the home node first');
    assert.equal(results[1].reason?.reason, 'conflict', 'the phone’s was refused there, so it changed nothing');
    const won = onLaptop.membership;
    const epoch = before.epoch + 1;
    const winKey = onLaptop.rawKeys[epoch];
    assert.equal(profile.membership.sig, won.sig, 'the phone loaded the winner');
    assert.equal((await docAt(phone, url2, profile.id)).sig, won.sig);
    assert.ok([before.sig, won.sig].includes((await docAt(phone, url, profile.id)).sig), 'the other node never took the phone’s');

    await profile.put('note', { title: 'phone' });
    await onLaptop.put('note', { title: 'laptop' });
    await helper.space(profile.id).put('note', { title: 'helper' });
    for (const v of [phone, laptop, helper, phone, laptop, helper]) await v.syncAll();
    for (const [s, who] of [[profile, 'phone'], [onLaptop, 'laptop'], [helper.space(profile.id), 'helper']]) {
      assert.equal(s.membership.sig, won.sig, who);
      assert.equal(s.rawKeys[epoch], winKey, `one key for the epoch on the ${who}`);
      assert.deepEqual(titles(s), ['helper', 'laptop', 'phone'], `every note reads on the ${who}`);
      assert.equal(s.list('allergy')[0]?.data.substance, 'Dust');
    }
    phone.lock(); laptop.lock(); helper.lock();
  });
});

test('a change whose answer was lost, tried again: the home node keeps the first, the device takes it, and nothing splits', async () => {
  await withSecondNode(async (url2) => {
    const phone = await account('Jo');
    await phone.addNode(url);
    await phone.addNode(url2);
    const profile = await phone.createProfile({ kind: 'person', name: 'Jo' });
    await profile.put('allergy', { substance: 'Wheat' });
    await sync(phone);
    const before = profile.membership;
    // The home node takes the rotation but its answer is lost, and the other node cannot be reached.
    const real = phone.client.bind(phone);
    phone.client = (u) => { const c = real(u); return { request: async (m, path, o) => {
      if (m !== 'PUT' || !path.startsWith(`/v1/spaces/${profile.id}?`)) return c.request(m, path, o);
      if (u === url2) throw new Error('offline');
      await c.request(m, path, o);
      throw new Error('connection reset');
    }, info: () => c.info() }; };
    await assert.rejects(phone.rotateKeys(profile), (err) => err.reason === 'unreachable');
    assert.equal(profile.membership.sig, before.sig, 'nothing changed here');
    phone.client = real;

    // Tried again with both nodes reachable: the home node refuses it, holding the first.
    await assert.rejects(phone.rotateKeys(profile), (err) => err.reason === 'conflict');
    const atHome = await docAt(phone, url, profile.id);
    assert.equal(profile.membership.sig, atHome.sig, 'the device took the change the home node kept');
    assert.equal(profile.membership.epoch, before.epoch + 1);
    assert.equal(await epochKeyCheck(profile.id, before.epoch + 1, profile.rawKeys[before.epoch + 1]), atHome.keyCheck, 'with its key, from its own grant');
    await profile.put('note', { title: 'after' });
    await sync(phone);
    assert.equal((await docAt(phone, url2, profile.id)).sig, atHome.sig, 'the other node holds the same document');
    const laptop = await Vault.open({ memory: true });
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url2])), passphraseOf('Jo'));
    await sync(laptop);
    assert.deepEqual(titles(laptop.space(profile.id)), ['after']);
    assert.equal(laptop.space(profile.id).list('allergy')[0]?.data.substance, 'Wheat');
    phone.lock(); laptop.lock();
  });
});

test('a one-node profile whose node is gone: the owner adds a new node as home, with a new key, and can remove someone again', async () => {
  await withSecondNode(async (url2) => {
    const owner = await account('Kit');
    await owner.addNode(url);
    const profile = await owner.createProfile({ kind: 'person', name: 'Kit' });
    await profile.put('allergy', { substance: 'Latex' });
    await sync(owner);
    const helper = await invite(owner, profile, 'Lev');
    const laptop = await Vault.open({ memory: true });
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', owner.session.record, [url])), passphraseOf('Kit'));
    await sync(laptop);
    laptop.lock(); // put away with the current document

    // The only node goes away: nobody can be removed, until the owner adds another node as the home node.
    reach(owner, [url2]); reach(helper, []);
    await assert.rejects(owner.removeMember(profile, helper.session.acct), /No answer from the profile’s home sync node/);
    const epoch = profile.membership.epoch;
    await owner.addNode(url2, { home: true });
    assert.equal(homeOf(profile.membership), url2);
    assert.equal(profile.membership.epoch, epoch + 1, 'with a new profile key');
    assert.deepEqual(profile.membership.nodes, [url, url2], 'the old home stays listed');
    await owner.removeMember(profile, helper.session.acct);
    assert.ok(!memberOf(profile.membership, helper.session.acct));
    assert.equal((await docAt(owner, url2, profile.id)).sig, profile.membership.sig, 'the new home holds the removal');
    await profile.put('note', { title: 'after the removal' });
    await owner.syncAll();

    // The old node answers again: the owner's sync passes the change on. A device still on the old home takes it
    // instead of changing anything there, and the helper's device learns it was removed.
    reach(owner, null); reach(helper, null);
    await owner.syncAll();
    assert.equal((await docAt(owner, url, profile.id)).sig, profile.membership.sig, 'the old home holds it too');
    await laptop.unlock(owner.session.acct, passphraseOf('Kit'));
    clearTimeout(laptop.syncSoon);
    const onLaptop = laptop.space(profile.id);
    assert.equal(onLaptop.membership.epoch, epoch);
    await assert.rejects(laptop.changeRole(onLaptop, helper.session.acct, 'viewer'), (err) => err.reason === 'conflict');
    assert.equal(onLaptop.membership.sig, profile.membership.sig, 'no split');
    await sync(laptop);
    assert.deepEqual(titles(onLaptop), ['after the removal']);
    assert.equal(onLaptop.list('allergy')[0]?.data.substance, 'Latex');
    await helper.syncAll();
    assert.equal(helper.space(profile.id), null, 'the helper is out');
    owner.lock(); helper.lock(); laptop.lock();
  });
});

test('a removal made on the old home while the owner moved it does not hold: a manager is asked, and nothing written after it reaches the person removed', async () => {
  await withSecondNode(async (url2) => {
    const owner = await account('Ida');
    await owner.addNode(url);
    await owner.addNode(url2);
    const profile = await owner.createProfile({ kind: 'person', name: 'Ida' });
    assert.equal(homeOf(profile.membership), url, 'the first node is the home node');
    await profile.put('allergy', { substance: 'Mold' });
    await sync(owner);
    const manager = await invite(owner, profile, 'Mio', 'manager');
    const helper = await invite(owner, profile, 'Ned');
    const leaving = await invite(owner, profile, 'Xyl');
    for (const v of [manager, helper, leaving]) await v.syncAll();
    const onManager = manager.space(profile.id), onHelper = helper.space(profile.id);

    // Only the owner moves the home node: a manager's move is refused (422), not "try again".
    const moved = await signMembership(manager.session, { ...structuredClone(onManager.membership), version: onManager.membership.version + 1, home: url2 });
    assert.equal(await checkMembership(moved, onManager.membership), 'only the owner can change the home node');
    await assert.rejects(manager.client(url).request('PUT', `/v1/spaces/${profile.id}?base=${onManager.membership.sig}`, { session: manager.session, body: moved }),
      (err) => err.status === 422 && /only the owner can change the home node/.test(err.message));

    // The owner cannot reach the home node and makes the other node home; at the same time the manager, who reaches
    // only the old home, removes Xyl there. Each node takes the change that reached it.
    reach(owner, [url2]); reach(manager, [url]); reach(helper, [url]); reach(leaving, [url2]);
    await owner.addNode(url2, { home: true });
    await manager.removeMember(onManager, leaving.session.acct);
    const epoch = profile.membership.epoch;
    assert.equal(onManager.membership.epoch, epoch, 'each side replaced the key once');
    const removedKey = onManager.rawKeys[epoch];
    assert.notEqual(removedKey, profile.rawKeys[epoch]);
    await profile.put('note', { title: 'owner, new home' });
    await onManager.put('note', { title: 'manager, after the removal' });
    for (const v of [owner, manager, helper, leaving]) await v.syncAll();
    await onHelper.put('note', { title: 'helper, after the removal' });
    await leaving.space(profile.id).put('note', { title: 'Xyl, new home' });
    for (const v of [helper, leaving]) await v.syncAll();

    // Everyone reaches both nodes again. The owner's next change passes the move on to the old home, and the
    // manager's device sees that Xyl, whom its side removed, is listed again.
    let undone = null;
    manager.on((what) => { if (what === 'undone') undone = manager.undone; });
    for (const v of [owner, manager, helper, leaving]) reach(v, null);
    await owner.updateMembership(profile, (doc) => doc);
    for (const v of [helper, leaving, manager, owner, helper, leaving]) await v.syncAll();
    for (const [s, who] of [[onManager, 'manager'], [onHelper, 'helper'], [leaving.space(profile.id), 'Xyl']]) assert.equal(s.membership.sig, profile.membership.sig, who);
    assert.deepEqual(undone?.accts, [leaving.session.acct], 'the manager is asked whether to remove Xyl again');
    assert.ok(memberOf(profile.membership, leaving.session.acct), 'until then Xyl is a member');
    assert.equal(onManager.rawKeys[epoch], profile.rawKeys[epoch], 'the home node’s side writes with its key');
    assert.deepEqual(onManager.otherKeys[epoch], [removedKey], 'and the manager keeps the other for reading');
    assert.ok(profile.otherKeys[epoch]?.includes(removedKey), 'which its device gives everyone else at once');

    // Meanwhile no grant the manager's device writes carries its side's key, a key rotation included.
    await manager.rotateKeys(onManager);
    for (const v of [owner, helper, leaving]) await v.syncAll();
    const xylHolds = () => JSON.stringify(leaving.keyring.spaces[profile.id] ?? {}).includes(removedKey);
    assert.equal(xylHolds(), false, 'Xyl never gets the key of the manager’s side');
    assert.deepEqual(titles(leaving.space(profile.id)), ['Xyl, new home', 'owner, new home']);

    // Xyl is removed again (here by the owner).
    await owner.removeMember(profile, leaving.session.acct);
    for (const v of [manager, helper, owner, manager, helper, owner, leaving]) await v.syncAll();
    assert.equal(leaving.space(profile.id), null, 'Xyl is out');
    assert.equal(xylHolds(), false);
    const all = ['Xyl, new home', 'helper, after the removal', 'manager, after the removal', 'owner, new home'];
    for (const [s, who] of [[profile, 'owner'], [onManager, 'manager'], [onHelper, 'helper']]) {
      assert.deepEqual(titles(s), all, `every note reads on the ${who}`);
      assert.equal(s.list('allergy')[0]?.data.substance, 'Mold');
    }
    for (const node of [url, url2]) assert.equal((await docAt(owner, node, profile.id)).sig, profile.membership.sig, 'both nodes hold one document');
    owner.lock(); manager.lock(); helper.lock(); leaving.lock();
  });
});

test('changes come from the home node: a newer document only another node holds (an old app through an old node) is not taken, so it never reaches the home node', async () => {
  await withSecondNode(async (url2) => {
    const owner = await account('Uli');
    await owner.addNode(url);
    await owner.addNode(url2);
    const profile = await owner.createProfile({ kind: 'person', name: 'Uli' });
    await sync(owner);
    const manager = await invite(owner, profile, 'Vin', 'manager');
    const before = profile.membership;
    reach(owner, [url]);
    await owner.changeRole(profile, manager.session.acct, 'viewer');
    const demoted = profile.membership;
    // An app from before 0.3.0, still on the document from before, changes it twice through the other node, which
    // takes whatever is newer (as a node from before 0.3.0 would).
    const stale1 = await signMembership(owner.session, { ...structuredClone(before), version: before.version + 1 });
    const stale2 = await signMembership(owner.session, { ...structuredClone(stale1), version: stale1.version + 1 });
    reach(owner, null);
    const put2 = (doc) => owner.client(url2).request('PUT', `/v1/spaces/${profile.id}?copy=1`, { session: owner.session, body: doc });
    await put2(stale1); // the same version as the home node's document
    await owner.syncMembership(profile, url2);
    assert.equal(profile.membership.sig, demoted.sig, 'another document of the same version is not taken from another node either');
    await put2(stale2);
    await owner.syncAll(); await owner.syncAll();
    assert.equal(profile.membership.sig, demoted.sig, 'this device keeps the home node’s document');
    const atHome = await docAt(owner, url, profile.id);
    assert.equal(atHome.sig, demoted.sig, 'and the home node keeps the demotion');
    assert.equal(memberOf(atHome, manager.session.acct).role, 'viewer');
    owner.lock(); manager.lock();
  });
});

test('a device that missed a change cannot undo it: the home node takes only the next version of the document it holds, so a removal stays', async () => {
  const phone = await account('Kim');
  await phone.addNode(url);
  const profile = await phone.createProfile({ kind: 'person', name: 'Kim' });
  await sync(phone);
  const pat = await invite(phone, profile, 'Pat');
  const quinn = await invite(phone, profile, 'Quinn');
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url])), passphraseOf('Kim'));
  await sync(laptop);
  laptop.lock(); // put away
  const max = await invite(phone, profile, 'Max', 'manager'); // the owner certifies a manager
  await max.removeMember(max.space(profile.id), pat.session.acct); // who removes Pat, with a new key
  await sync(phone);
  const removal = await docAt(phone, url, profile.id);
  assert.ok(!memberOf(removal, pat.session.acct));

  // The laptop comes back with a document from before Max was a manager, so it cannot check Max's change. Its own
  // change, on top of the document it holds, is refused instead of replacing the removal.
  await laptop.unlock(phone.session.acct, passphraseOf('Kim'));
  clearTimeout(laptop.syncSoon);
  await laptop.syncAll();
  const onLaptop = laptop.space(profile.id);
  assert.ok(onLaptop.membership.version < removal.version);
  await assert.rejects(laptop.removeMember(onLaptop, quinn.session.acct), (err) => err.reason === 'conflict');
  const atHome = await docAt(phone, url, profile.id);
  assert.equal(atHome.sig, removal.sig, 'the removal stays');
  assert.equal(memberOf(atHome, max.session.acct)?.role, 'manager');
  assert.equal(atHome.grants[pat.session.acct], undefined, 'and Pat has no grant');

  // The owner's next change is one the laptop can check: it takes it, and then its own change goes through.
  await phone.changeRole(profile, quinn.session.acct, 'viewer');
  await sync(laptop);
  assert.equal(onLaptop.membership.sig, profile.membership.sig);
  await laptop.removeMember(onLaptop, quinn.session.acct);
  const after = await docAt(phone, url, profile.id);
  assert.ok(!memberOf(after, pat.session.acct) && !memberOf(after, quinn.session.acct), 'Pat stays removed, and Quinn is removed');
  assert.equal(memberOf(after, max.session.acct)?.role, 'manager');
  for (const v of [phone, laptop, pat, quinn, max]) v.lock();
});

test('versions are whole numbers a change can follow, so a node serving any document cannot freeze membership', async () => {
  const owner = await account('Ann');
  await owner.addNode(url);
  const profile = await owner.createProfile({ kind: 'person', name: 'Ann' });
  await sync(owner);
  clearTimeout(owner.syncSoon);
  const mal = await account('Mal');
  const theirs = (await mal.createProfile({ kind: 'person', name: 'M' })).membership;
  const resigned = (change) => signMembership(mal.session, { ...structuredClone(theirs), ...change });
  for (const change of [{ version: 2 ** 53 }, { version: 0 }, { version: 1.5 }, { epoch: 2 ** 53 }, { epoch: 0 }]) {
    assert.equal(await checkMembership(await resigned(change), null), 'malformed', JSON.stringify(change));
  }
  // A listed node serves another profile's document, with the highest version there is.
  const evil = await resigned({ version: Number.MAX_SAFE_INTEGER });
  assert.equal(await checkMembership(evil, null), null, 'valid for its own profile');
  const real = owner.client.bind(owner);
  owner.client = (u) => { const c = real(u); return { request: (m, p, o) => (m === 'GET' && p === `/v1/spaces/${profile.id}` ? Promise.resolve({ membership: evil, seq: 0 }) : c.request(m, p, o)), info: () => c.info() }; };
  await owner.syncAll();
  owner.client = real;
  assert.match(owner.nodeStatus.get(url).error, /does not verify/);
  await owner.updateMembership(profile, (doc) => doc);
  await owner.updateMembership(profile, (doc) => doc);
  assert.equal((await docAt(owner, url, profile.id)).version, 3, 'each change is the next version');
  owner.lock(); mal.lock();
});

test('the home node takes a change only on top of the document it holds, and no copies but the owner’s; an app from before 0.3.0 is told to update', async () => {
  const { owner, profile, helper } = await sharedProfile('Ora', 'Pia');
  clearTimeout(owner.syncSoon);
  const held = profile.membership;
  const put = (doc, query = '') => owner.client(url).request('PUT', `/v1/spaces/${profile.id}${query}`, { session: owner.session, body: doc });
  const next = async (from, extra = {}) => { await new Promise((r) => setTimeout(r, 2)); return signMembership(owner.session, { ...structuredClone(from), version: from.version + 1, ...extra }); };
  const first = await next(held), second = await next(held);
  assert.equal((await put(first, `?base=${held.sig}`)).version, first.version);
  assert.equal((await put(first, `?base=${held.sig}`)).version, first.version, 'the same change again (its answer was lost) is answered');
  await assert.rejects(put(second, `?base=${held.sig}`), (err) => err.status === 409 && /built on an older document/.test(err.message), 'built on a document the node no longer holds');
  await assert.rejects(put(await next(first, { version: first.version + 2 }), `?base=${first.sig}`), (err) => err.status === 422 && /not the next version/.test(err.message));
  await assert.rejects(put(await next(first)), (err) => err.status === 422 && /update Evolve Health to change this profile/.test(err.message), 'no base: an app from before 0.3.0');
  const theirs = await signMembership(helper.session, { ...structuredClone(first), version: first.version + 1 });
  await assert.rejects(helper.client(url).request('PUT', `/v1/spaces/${profile.id}?copy=1`, { session: helper.session, body: theirs }),
    (err) => err.status === 422 && /the home node takes changes, not copies/.test(err.message));
  const mine = await next(first);
  assert.equal((await put(mine, '?copy=1')).version, mine.version, 'the owner’s copy is taken: a home node restored from a backup catches up');
  const far = await signMembership(owner.session, { ...structuredClone(mine), version: mine.version + 100 });
  assert.equal((await put(far, '?copy=1')).version, far.version, 'however far behind it is');
  owner.lock(); helper.lock();
});

test('a device without the profile’s current key changes no grants and writes nothing, and a merged keyring does not change that', async () => {
  const { owner, profile, helper } = await sharedProfile('Rae', 'Sol');
  clearTimeout(owner.syncSoon);
  const doc = profile.membership, e = doc.epoch, key = profile.rawKeys[e];
  // The document names a key this device does not hold, as after a split.
  const unknown = await signMembership(owner.session, { ...structuredClone(doc), version: doc.version + 1, keyCheck: await epochKeyCheck(profile.id, e, newEpochKey()) });
  await owner.client(url).request('PUT', `/v1/spaces/${profile.id}?base=${doc.sig}`, { session: owner.session, body: unknown });
  await sync(owner);
  assert.equal(profile.rawKeys[e], undefined);
  assert.deepEqual(profile.otherKeys[e], [key], 'the key it had is kept for reading');
  await assert.rejects(profile.put('note', { title: 'x' }), /Not saved: this device does not have the profile’s current key yet/);
  await assert.rejects(owner.changeRole(profile, helper.session.acct, 'viewer'), /does not have the profile’s current key yet/);
  await assert.rejects(owner.removeMember(profile, helper.session.acct), /does not have the profile’s current key yet/);
  owner.keyring.requests = [{ id: 'r1', space: profile.id, acct: 'a'.repeat(22), role: 'viewer' }];
  await assert.rejects(owner.approveRequest('r1'), /does not have the profile’s current key yet/);
  // With another key to share, catch-up still changes nothing: every grant it rewrote would lose the current key.
  const entry = owner.keyring.spaces[profile.id];
  entry.otherKeys[e].push(newEpochKey());
  profile.setKeys(entry.keys, entry.otherKeys);
  assert.equal(await owner.keysToShare(profile), true);
  await owner.catchUpGrants(profile);
  assert.equal((await docAt(owner, url, profile.id)).sig, unknown.sig);

  // Another device of this account holds some other key for the epoch: after merging keyrings, this one still has
  // none to write with, since the document's fingerprint names neither.
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', owner.session.record, [url])), passphraseOf('Rae'));
  clearTimeout(laptop.syncSoon);
  const wrong = newEpochKey();
  laptop.keyring.spaces[profile.id].keys = { ...laptop.keyring.spaces[profile.id].keys, [e]: wrong };
  await laptop.persistKeyring();
  await laptop.syncAccount(url);
  await owner.mergeRemoteKeyring(owner.client(url));
  assert.equal(profile.rawKeys[e], undefined, 'not written with');
  assert.ok(profile.otherKeys[e].includes(wrong), 'but kept for reading');
  owner.lock(); helper.lock(); laptop.lock();
});

test('copies never change the home node’s document, and a copy cannot jump far ahead: a removal stays and membership never freezes', async () => {
  await withSecondNode(async (url2) => {
    const owner = await account('Dot');
    await owner.addNode(url);
    await owner.addNode(url2);
    const profile = await owner.createProfile({ kind: 'person', name: 'Dot' });
    await sync(owner);
    const pip = await invite(owner, profile, 'Pip');
    const mel = await invite(owner, profile, 'Mel', 'manager');
    const before = structuredClone(mel.space(profile.id).membership);
    await owner.removeMember(profile, pip.session.acct);
    const held = await docAt(owner, url, profile.id);
    assert.equal(held.homeId, (await owner.client(url).info()).id, 'the document names its home node by the id the node gives itself');
    assert.equal((await docAt(owner, url2, profile.id)).sig, held.sig);
    const copy = (vault, node, doc) => vault.client(node).request('PUT', `/v1/spaces/${profile.id}?copy=1`, { session: vault.session, body: doc });
    const refused = (reason) => (err) => err.status === 422 && reason.test(err.message);

    // A manager's copy built on the document from before the removal, sent straight to the home node: refused,
    // the next version too (which would pass as a change), and one at the last whole number.
    for (const version of [held.version + 1, held.version + 3, 2 ** 53 - 1]) {
      const forged = await signMembership(mel.session, { ...structuredClone(before), version, epoch: held.epoch });
      await assert.rejects(copy(mel, url, forged), refused(/the home node takes changes, not copies/));
    }
    // Other than at the home node, a copy more than 64 versions ahead must be the owner's and bring a new key.
    const far = await signMembership(mel.session, { ...structuredClone(held), version: held.version + 65 });
    await assert.rejects(copy(mel, url2, far), refused(/too far ahead/));
    const frozen = await signMembership(owner.session, { ...structuredClone(held), version: 2 ** 53 - 1 });
    await assert.rejects(copy(owner, url2, frozen), refused(/too far ahead/));
    for (const node of [url, url2]) assert.equal((await docAt(owner, node, profile.id)).sig, held.sig, 'neither node took any of them');

    // Membership still changes, and a node that missed changes catches up from a manager's copy.
    reach(owner, [url]);
    await owner.updateMembership(profile, (doc) => doc);
    await owner.updateMembership(profile, (doc) => doc);
    reach(owner, null);
    assert.equal((await docAt(owner, url2, profile.id)).sig, held.sig, 'the other node missed both');
    await mel.syncAll();
    await mel.updateMembership(mel.space(profile.id), (doc) => doc);
    const now = await docAt(owner, url, profile.id);
    assert.equal(now.version, held.version + 3);
    assert.equal((await docAt(owner, url2, profile.id)).sig, now.sig, 'a manager’s copy brings it up to date');
    assert.ok(!memberOf(now, pip.session.acct), 'Pip stays removed');

    // Only the owner names the home node's id, also where a document has none; a manager's device leaves it out.
    const named = await signMembership(mel.session, { ...structuredClone(now), version: now.version + 1, homeId: randomId(16) });
    assert.equal(await checkMembership(named, now), 'only the owner can change the home node');
    const { homeId, ...unnamed } = structuredClone(now);
    const naming = await signMembership(mel.session, { ...structuredClone(unnamed), version: now.version + 1, homeId });
    assert.equal(await checkMembership(naming, unnamed), 'only the owner can change the home node');
    owner.nodeId = async () => undefined; // as with a node from before ids
    await owner.syncAll();
    await owner.updateMembership(profile, (doc) => { delete doc.homeId; return doc; });
    await mel.syncAll();
    await mel.updateMembership(mel.space(profile.id), (doc) => doc);
    assert.equal((await docAt(owner, url, profile.id)).homeId, undefined, 'a manager’s change does not name it');
    owner.lock(); pip.lock(); mel.lock();
  });
});

test('a new device takes a profile only from its home node: what another node serves is neither taken nor pinned, and the profile waits', async () => {
  await withSecondNode(async (url2) => {
    const owner = await account('Ola');
    await owner.addNode(url);
    await owner.addNode(url2);
    const profile = await owner.createProfile({ kind: 'person', name: 'Ola' });
    await sync(owner);
    const moe = await invite(owner, profile, 'Moe', 'manager');
    await sync(owner);
    const onMoe = moe.space(profile.id);
    // A manager's document far ahead, naming the second node as home: that node refuses it as a copy...
    let planted = await signMembership(moe.session, { ...structuredClone(onMoe.membership), version: 2 ** 53 - 1, home: url2 });
    await assert.rejects(moe.client(url2).request('PUT', `/v1/spaces/${profile.id}?copy=1`, { session: moe.session, body: planted }), (err) => err.status === 422);

    // ...so here it serves it as a lying node would, while the home node does not answer a new laptop.
    const laptop = await Vault.open({ memory: true });
    const real = laptop.client.bind(laptop);
    const down = () => Promise.reject(new Error('offline'));
    laptop.client = (u) => {
      const c = real(u);
      if (u === url) return { request: down, info: down };
      return { request: (m, p, o) => (m === 'GET' && p === `/v1/spaces/${profile.id}` ? Promise.resolve({ membership: planted, seq: 0 }) : c.request(m, p, o)), info: () => c.info() };
    };
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', owner.session.record, [url, url2])), passphraseOf('Ola'));
    clearTimeout(laptop.syncSoon);
    assert.equal(laptop.keyring.spaces[profile.id].home, url, 'the keyring names the home node');
    await laptop.syncAll();
    assert.equal(laptop.space(profile.id), null, 'not taken');
    assert.ok(laptop.keyring.spaces[profile.id].version <= profile.membership.version, 'nor pinned');
    assert.match(laptop.nodeStatus.get(url2).error, /names a home node this device cannot confirm yet/);
    // Nor a manager's document claiming a later move, nor an owner's naming another home without a later move (as
    // the far side of a race could).
    const doc = profile.membership, later = doc.version + 5;
    for (const [session, extra] of [[moe.session, { homeMoved: later }], [owner.session, {}]]) {
      planted = await signMembership(session, { ...structuredClone(doc), version: later, home: url2, ...extra });
      await laptop.syncAll();
      assert.equal(laptop.space(profile.id), null, 'not taken either');
      assert.match(laptop.nodeStatus.get(url2).error, /names a home node this device cannot confirm yet/);
    }

    // The keyring's home serving a document whose home is a node this device does not use: that node is not
    // contacted, as it would be for the owner's move since the pins.
    const ghost = 'http://127.0.0.1:9', asked = new Set();
    laptop.client = (u) => {
      asked.add(u);
      const c = real(u);
      return { request: (m, p, o) => (m === 'GET' && p === `/v1/spaces/${profile.id}` && u === url ? Promise.resolve({ membership: planted, seq: 0 }) : c.request(m, p, o)), info: () => c.info() };
    };
    for (const session of [moe.session, owner.session]) {
      planted = await signMembership(session, { ...structuredClone(doc), version: later, nodes: [...doc.nodes, ghost], home: ghost });
      await laptop.syncAll();
      assert.equal(laptop.space(profile.id), null, 'not taken');
      assert.ok(!asked.has(ghost), 'nor is that node contacted');
      assert.match(laptop.nodeStatus.get(url2).error, /The home node \(.+\) of a profile on this node holds a membership document this device cannot follow/);
    }

    // Once the home node answers, its document is taken, and the pins the account shares stay real.
    laptop.client = real;
    await sync(laptop);
    const onLaptop = laptop.space(profile.id);
    assert.equal(onLaptop?.membership.sig, profile.membership.sig);
    await sync(owner);
    assert.equal(owner.keyring.spaces[profile.id].version, profile.membership.version);
    await owner.changeRole(profile, moe.session.acct, 'viewer');
    await sync(laptop);
    assert.equal(onLaptop.membership.sig, profile.membership.sig, 'and membership still changes');
    owner.lock(); moe.lock(); laptop.lock();
  });
});

test('a home move holds: a device that missed it cannot move the home back by changing the old home', async () => {
  await withSecondNode(async (url2) => {
    const phone = await account('Rio');
    await phone.addNode(url);
    await phone.addNode(url2);
    const profile = await phone.createProfile({ kind: 'person', name: 'Rio' });
    await sync(phone);
    const pax = await invite(phone, profile, 'Pax');
    const qua = await invite(phone, profile, 'Qua');
    const laptop = await Vault.open({ memory: true });
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url, url2])), passphraseOf('Rio'));
    clearTimeout(laptop.syncSoon);
    await sync(laptop);
    const onLaptop = laptop.space(profile.id);

    // The phone, reaching only the second node, makes it home (a new key); the laptop, reaching only the old home,
    // removes Pax there (a new key too) and then changes Qua's role.
    reach(phone, [url2]); reach(laptop, [url]);
    await phone.addNode(url2, { home: true });
    const move = profile.membership;
    assert.equal(phone.keyring.spaces[profile.id].homeMoved, move.homeMoved, 'the keyring records the move');
    await laptop.removeMember(onLaptop, pax.session.acct);
    await laptop.changeRole(onLaptop, qua.session.acct, 'viewer');
    assert.equal(onLaptop.membership.epoch, move.epoch);
    assert.ok(onLaptop.membership.version > move.version);

    reach(phone, null); reach(laptop, null);
    await phone.syncAll(); await laptop.syncAll(); await phone.syncAll();
    assert.equal(profile.membership.sig, move.sig, 'the phone keeps the move');
    assert.match(phone.nodeStatus.get(url).error, /cannot follow \(home moved back\)/);
    assert.equal((await docAt(phone, url2, profile.id)).sig, move.sig, 'and so does the new home node');
    phone.lock(); laptop.lock(); pax.lock(); qua.lock();
  });
});

test('a home node that lost its data: devices register there again, and the owner confirms re-linking it, not to an id another node has, at most once a day', async () => {
  const [A, B] = [await restartableNode(), await restartableNode()];
  const owner = await account('Uma');
  quiet(owner);
  try {
    await owner.addNode(A.url);
    await owner.addNode(B.url);
    let profile = await owner.createProfile({ kind: 'person', name: 'Uma' });
    await sync(owner);
    const named = profile.membership.homeId;
    // The device registers its account there again by itself; the owner is asked, and nothing changes until then.
    await A.wipe();
    await owner.syncAll();
    assert.match(owner.nodeStatus.get(A.url).error, /Your home node \(.+\) seems to have lost its data: confirm to re-link it/);
    assert.equal(profile.membership.homeId, named, 'not re-linked by itself');
    // A change made meanwhile puts the document back there under the old id: the next unlock still asks.
    await owner.updateMembership(profile, (doc) => doc);
    const rec = owner.session.record;
    owner.lock();
    await owner.unlock(rec.acct, passphraseOf('Uma'));
    quiet(owner);
    profile = owner.space(profile.id);
    await owner.syncAll();
    assert.match(owner.nodeStatus.get(A.url).error, /seems to have lost its data: confirm to re-link it/);
    // Not while the account cannot register there (here the node came back needing a registration code).
    await A.wipe({ registration: 'code', registrationCodes: ['not-shared'] });
    await owner.syncAll();
    assert.match(owner.nodeStatus.get(A.url).error, /no longer knows this account and needs a registration code from its operator to take it again\. If it is gone for good, use “Add as home node”/);
    await assert.rejects(owner.relinkHome(profile), /does not take this account again .*Add as home node/);
    // Not to an id another of the profile's nodes reports.
    await A.wipe();
    await owner.syncAll();
    const fresh = await owner.nodeId(A.url);
    owner.nodeId = async (u) => (u === B.url ? fresh : Vault.prototype.nodeId.call(owner, u));
    await assert.rejects(owner.relinkHome(profile), /reports the same id as the home node/);
    delete owner.nodeId;
    await owner.relinkHome(profile);
    assert.equal(profile.membership.homeId, fresh);
    assert.equal((await docAt(owner, A.url, profile.id)).homeId, fresh, 'written at the home node');
    await sync(owner);
    // A second loss the same day is not re-linked.
    await A.wipe();
    await owner.syncAll();
    await assert.rejects(owner.relinkHome(profile), /re-linked less than a day ago/);
    // A node that is not the home of a profile this account owns: no "Add as home node".
    await B.wipe({ registration: 'code', registrationCodes: ['not-shared'] });
    await owner.syncAll();
    assert.match(owner.nodeStatus.get(B.url).error, /no longer knows this account and needs a registration code from its operator to take it again\.$/);
    // Only over https (or on this computer): over plain http anyone on the way could give the new id.
    const plain = 'http://health.example.test';
    profile.membership = await signMembership(owner.session, { ...structuredClone(profile.membership), nodes: [plain], home: plain });
    owner.homeLost.set(profile.id, { url: plain, id: randomId(16) });
    await assert.rejects(owner.relinkHome(profile), /is re-linked only over https/);
  } finally {
    owner.lock();
    for (const n of [A, B]) await n.close();
  }
});

test('an invitee follows a home move only if it is newer than the invite link: a replayed old move is not followed, nor its node contacted', async () => {
  await withSecondNode(async (url2) => {
    const owner = await account('Ida');
    await owner.addNode(url);
    await owner.addNode(url2);
    const profile = await owner.createProfile({ kind: 'person', name: 'Ida' });
    await sync(owner);
    // An old move of the owner's, to a node since given up, and then the real one, before the invites.
    const ghost = 'http://127.0.0.1:9', first = profile.membership;
    const old = await signMembership(owner.session, { ...structuredClone(first), nodes: [...first.nodes, ghost], home: ghost, homeMoved: first.version });
    await owner.addNode(url2, { home: true });
    await sync(owner);
    for (const link of ['new', 'old']) {
      const { code } = await owner.createInvite(profile, { role: 'contributor', label: link });
      const guest = await account(`Gus ${link}`);
      quiet(guest);
      await guest.acceptInvite(code);
      if (link === 'old') { const { version, homeMoved, ...p } = guest.keyring.pending[0]; guest.keyring.pending = [p]; } // from before links had pins
      const real = guest.client.bind(guest), asked = new Set();
      guest.client = (u) => {
        asked.add(u);
        const c = real(u);
        return { request: (m, p, o) => (m === 'GET' && p === `/v1/spaces/${profile.id}` && u === url ? Promise.resolve({ membership: old, seq: 0 }) : c.request(m, p, o)), info: () => c.info() };
      };
      await guest.syncAll();
      assert.ok(!asked.has(ghost), `${link} link: the old home is not contacted`);
      assert.equal(guest.space(profile.id), null);
      guest.client = real;
      await owner.syncAll();
      await owner.approveRequest(owner.requests().find((r) => r.acct === guest.session.acct).id);
      await owner.syncAll();
      await guest.syncAll();
      assert.equal(guest.space(profile.id)?.membership.sig, profile.membership.sig, `${link} link: joined from the home node`);
      guest.lock();
    }
    owner.lock();
  });
});

/** A node at a fixed address that can stop, lose everything (and with it its id) or go back to a backup of its data. */
async function restartableNode() {
  const dir = await mkdtemp(join(tmpdir(), 'eh-node-'));
  let server = null, port = 0, config = {};
  const up = async () => {
    if (server) return;
    server = createServer({ dataDir: dir, rateLimit: 1e6, ...config });
    await new Promise((r) => server.listen(port, '127.0.0.1', r));
    port = server.address().port;
  };
  const down = async () => { if (!server) return; server.closeAllConnections(); await new Promise((r) => server.close(r)); server = null; };
  await up();
  const copies = [];
  return {
    url: `http://127.0.0.1:${port}`, up, down,
    backup: async () => { const to = await mkdtemp(join(tmpdir(), 'eh-backup-')); copies.push(to); await cp(dir, to, { recursive: true }); return to; },
    restore: async (from) => { await down(); await rm(dir, { recursive: true, force: true }); await cp(from, dir, { recursive: true }); await up(); },
    wipe: async (settings = {}) => { await down(); await rm(dir, { recursive: true, force: true }); await mkdir(dir); config = settings; await up(); },
    close: async () => { await down(); for (const d of [dir, ...copies]) await rm(d, { recursive: true, force: true }); },
  };
}

const syncTwice = async (v) => { await v.syncAll(); await v.syncAll(); };
/** Only the test syncs this device: no scheduled or periodic syncs that would race the steps. */
const quiet = (v) => { v.scheduleSync = () => {}; clearTimeout(v.syncSoon); clearInterval(v.timer); };
const problems = (v) => [...v.nodeStatus.values()].filter((s) => !s.ok).map((s) => s.error).join(' | ');

/**
 * One row of the table below: the owner changes the home node (or not) while Pat's phone is put away and Quinn
 * waits for approval, the home node is then up, down, wiped or restored from a backup, and each way a device gets
 * the profile is tried: Pat's new laptop (Emergency Kit), the phone (a device that missed the change), a device
 * restored from Pat's backup file, and Quinn (an invitee). Returns what each device ended with.
 */
async function homeChangeRow(change, state) {
  const [A, B, C] = [await restartableNode(), await restartableNode(), await restartableNode()];
  const vaults = [];
  try {
    const owner = await account('Ola'); vaults.push(owner);
    quiet(owner);
    await owner.addNode(A.url);
    await owner.addNode(B.url);
    const profile = await owner.createProfile({ kind: 'person', name: 'Ola' });
    await profile.put('note', { title: 'before' });
    await sync(owner);
    const pat = await invite(owner, profile, 'Pat', 'manager'); vaults.push(pat); // a manager: its devices copy to nodes
    quiet(pat);
    await pat.syncAll(); // its keyring, with the pins, reaches the nodes
    const rec = pat.session.record, file = await pat.exportBackup();
    const { code } = await owner.createInvite(profile, { role: 'contributor', label: 'Quinn' });
    const quinn = await account('Quinn'); vaults.push(quinn);
    quiet(quinn);
    await quinn.acceptInvite(code);
    await owner.syncAll();
    const H = { none: A, removeNode: B, hatch: C }[change];
    let saved = change === 'hatch' ? null : await H.backup(); // the escape hatch's new home has nothing before it
    const old = pat.space(profile.id).membership;
    pat.lock(); // put away

    if (change === 'removeNode') await owner.removeNode(A.url);
    if (change === 'hatch') { await A.down(); await owner.addNode(C.url, { home: true }); }
    await owner.syncAll();
    saved ??= await H.backup();
    await owner.approveRequest(owner.requests().find((r) => r.acct === quinn.session.acct).id);
    await owner.syncAll();
    assert.equal(homeOf(profile.membership), H.url);
    const docs = { D: profile.membership.sig, old: old.sig, M: change === 'removeNode' ? (await docAt(owner, A.url, profile.id)).sig : undefined };
    const named = profile.membership.homeId;
    if (state === 'down') await H.down();
    if (state === 'wiped') await H.wipe();
    if (state === 'restored') await H.restore(saved);

    const laptop = await Vault.open({ memory: true }); vaults.push(laptop);
    quiet(laptop);
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', rec, [A.url, B.url])), passphraseOf('Pat'));
    await pat.unlock(rec.acct, passphraseOf('Pat'));
    quiet(pat);
    const restored = await Vault.open({ memory: true }); vaults.push(restored);
    quiet(restored);
    await restored.restoreBackup(file, rec.secretKey, passphraseOf('Pat'));
    quiet(restored); quiet(laptop);
    const devices = { new: laptop, stale: pat, backup: restored, invitee: quinn };
    const before = {};
    for (const [kind, d] of Object.entries(devices)) {
      await syncTwice(d);
      const sig = d.space(profile.id)?.membership.sig;
      before[kind] = { doc: sig ? Object.keys(docs).find((k) => docs[k] === sig) ?? 'other' : null, problems: problems(d) };
    }

    // Repair: the home node answers again; the owner's device brings a restored one up to date, and asks the owner
    // to confirm re-linking a wiped one (it does not do that by itself).
    if (state === 'down') await H.up();
    await syncTwice(owner);
    const asked = owner.homeLost.get(profile.id)?.url === H.url && profile.membership.homeId === named;
    if (asked) { await owner.relinkHome(profile); await syncTwice(owner); }
    const latest = profile.membership.sig, atHome = await docAt(owner, H.url, profile.id);
    const after = { asked, home: atHome.sig === latest && atHome.homeId === (await owner.client(H.url).info()).id };
    for (const [kind, d] of Object.entries(devices)) { await syncTwice(d); after[kind] = d.space(profile.id)?.membership.sig === latest; }
    return { before, after, nodes: { A: A.url, B: B.url, C: C.url } };
  } finally {
    for (const v of vaults) v.lock();
    for (const n of [A, B, C]) await n.close();
  }
}

/** A profile from before home nodes (no `home`), whose lowest-addressed node, its home, is gone. */
async function mainProfileRow() {
  const [A, B] = [await restartableNode(), await restartableNode()];
  const [low, other] = [A, B].sort((x, y) => (x.url < y.url ? -1 : 1));
  const vaults = [];
  try {
    const owner = await account('Ola'); vaults.push(owner);
    quiet(owner);
    await owner.addNode(A.url);
    await owner.addNode(B.url);
    const profile = await owner.createProfile({ kind: 'person', name: 'Ola' });
    const { grantsV, home, homeId, ...v1 } = profile.membership;
    profile.membership = await signMembership(owner.session, v1);
    await owner.db.setMeta(`membership:${profile.id}`, profile.membership);
    await sync(owner);
    const [pat, quinn] = [await account('Pat'), await account('Quinn')]; vaults.push(pat, quinn);
    quiet(pat); quiet(quinn);
    // As an app from before home nodes adds someone: a v1 grant, written to the nodes without a base.
    const add = async (doc, v, version) => {
      const s = v.session, entry = { acct: s.acct, role: 'contributor', signPub: s.signPub, boxPub: s.boxPub, since: Date.now() };
      v.keyring.pending = [{ space: profile.id, owner: owner.session.acct, inviter: owner.session.acct, inviterSign: owner.session.signPub,
        inviterBox: owner.session.boxPub, nodes: [A.url, B.url], inviteId: 'v1', label: '', from: '', role: 'contributor', at: Date.now(), code: '' }];
      await v.persistKeyring();
      return signMembership(owner.session, { ...structuredClone(doc), version, members: [...doc.members, entry],
        grants: { ...doc.grants, [s.acct]: await legacyGrant(profile.id, entry, profile.rawKeys) } });
    };
    const oldApp = async (doc, nodes) => { for (const n of nodes) await owner.client(n.url).request('PUT', `/v1/spaces/${profile.id}`, { session: owner.session, body: doc }); };
    const joined = await add(profile.membership, pat, 2);
    await oldApp(joined, [A, B]);
    await syncTwice(pat);
    assert.ok(pat.space(profile.id), 'Pat joined the profile from before home nodes');
    const rec = pat.session.record, file = await pat.exportBackup();
    pat.lock();
    await low.down();
    const later = await add(joined, quinn, 3);
    await oldApp(later, [other]);

    const laptop = await Vault.open({ memory: true }); vaults.push(laptop);
    quiet(laptop);
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', rec, [A.url, B.url])), passphraseOf('Pat'));
    await pat.unlock(rec.acct, passphraseOf('Pat'));
    quiet(pat);
    const restored = await Vault.open({ memory: true }); vaults.push(restored);
    quiet(restored);
    await restored.restoreBackup(file, rec.secretKey, passphraseOf('Pat'));
    quiet(restored); quiet(laptop);
    const devices = { new: laptop, stale: pat, backup: restored, invitee: quinn };
    const before = {}, after = {};
    for (const [kind, d] of Object.entries(devices)) {
      await syncTwice(d);
      before[kind] = { doc: d.space(profile.id)?.membership.sig === later.sig ? 'D' : 'other', problems: problems(d) };
    }
    await low.up();
    for (const [kind, d] of Object.entries(devices)) { await syncTwice(d); after[kind] = d.space(profile.id)?.membership.sig === later.sig; }
    return { before, after };
  } finally {
    for (const v of vaults) v.lock();
    for (const n of [A, B]) await n.close();
  }
}

test('every way a device gets a profile, across home changes and home node states: the home node’s document, or a specific sync problem', async (t) => {
  const waits = (url) => [null, `waits for its home node (${url})`];
  const behind = (url) => [null, `The home node (${url}) of a profile on this node holds a membership document this device cannot follow`];
  const unreachable = (url) => [null, `Could not reach ${new URL(url).host}`];
  const restoredHome = 'holds an older membership document (restored from a backup?)';
  const lostData = 'The profile’s home node lost its data (it has a new id)';
  // What each device has before the repair: [document, sync problem it shows]. D: the latest (it adds Quinn); old:
  // the one before the change; M: the old home's document that moves the home (removeNode). The node restored from a
  // backup goes back to before the change, or for the escape hatch, to just after it. Quinn without a document
  // listing Quinn (one only the lost or unreachable home held) still waits for approval: [null].
  const table = ({ A, B, C }) => ({
    none: {
      up: { new: ['D'], stale: ['D'], backup: ['D'], invitee: ['D'] },
      down: { new: waits(A), stale: ['old'], backup: ['old'], invitee: waits(A) },
      wiped: { new: waits(A), stale: ['old', lostData], backup: ['old', lostData], invitee: waits(A) },
      restored: { new: ['old'], stale: ['old'], backup: ['old'], invitee: waits(A) },
    },
    removeNode: {
      up: { new: ['D'], stale: ['D'], backup: ['D'], invitee: ['D'] },
      down: { new: waits(B), stale: ['M'], backup: ['M'], invitee: unreachable(B) },
      wiped: { new: waits(B), stale: ['M', lostData], backup: ['M', lostData], invitee: [null] },
      restored: { new: behind(B), stale: ['M', restoredHome], backup: ['M', restoredHome], invitee: [null] },
    },
    hatch: {
      up: { new: ['D'], stale: ['D'], backup: ['D'], invitee: ['D'] },
      down: { new: waits(C), stale: ['D'], backup: ['D'], invitee: waits(C) },
      wiped: { new: waits(C), stale: ['D', lostData], backup: ['D', lostData], invitee: waits(C) },
      restored: { new: behind(C), stale: ['D', restoredHome], backup: ['D', restoredHome], invitee: waits(C) },
    },
  });
  const failures = [];
  for (const change of ['none', 'removeNode', 'hatch']) {
    for (const state of ['up', 'down', 'wiped', 'restored']) {
      const row = `${change}/${state}`;
      let result;
      try { result = await homeChangeRow(change, state); } catch (err) { failures.push(`${row}: ${err.stack}`); continue; }
      const want = table(result.nodes)[change][state];
      for (const [kind, [doc, problem]] of Object.entries(want)) {
        const got = result.before[kind];
        const ok = got.doc === doc && (!problem || got.problems.includes(problem)) && result.after[kind];
        t.diagnostic(`${ok ? 'ok ' : 'BAD'} ${row} ${kind}: ${got.doc ?? 'not open'}${got.problems ? ` (${got.problems})` : ''}; after repair ${result.after[kind] ? 'latest' : 'NOT latest'}`);
        if (!ok) failures.push(`${row} ${kind}: wanted ${doc ?? 'not open'}${problem ? ` + "${problem}"` : ''}, got ${JSON.stringify(got)}, after repair ${result.after[kind]}`);
      }
      if (!result.after.home) failures.push(`${row}: after the repair the home node does not hold the latest, naming its id`);
      if (result.after.asked !== (state === 'wiped')) failures.push(`${row}: the owner was ${result.after.asked ? '' : 'not '}asked to re-link the home node`);
    }
  }
  try {
    const result = await mainProfileRow();
    for (const kind of ['new', 'stale', 'backup', 'invitee']) {
      const ok = result.before[kind].doc === 'D' && result.after[kind];
      t.diagnostic(`${ok ? 'ok ' : 'BAD'} main/lowest-dead ${kind}: ${result.before[kind].doc} (${result.before[kind].problems})`);
      if (!ok) failures.push(`main/lowest-dead ${kind}: ${JSON.stringify(result.before[kind])}, after ${result.after[kind]}`);
    }
  } catch (err) { failures.push(`main/lowest-dead: ${err.stack}`); }
  assert.deepEqual(failures, []);
});

test('Emergency Kit sign-in opens the newest keyring the Kit nodes hold: a node that was away when a helper was removed cannot hand them back', async () => {
  const [A, B] = [await restartableNode(), await restartableNode()];
  const vaults = [];
  try {
    const owner = await account('Lia'); vaults.push(owner);
    quiet(owner);
    await owner.addNode(B.url); // the home node
    await owner.addNode(A.url);
    const profile = await owner.createProfile({ kind: 'person', name: 'Lia' });
    await sync(owner);
    const helper = await invite(owner, profile, 'Hal'); vaults.push(helper);
    await owner.syncAll(); // both nodes hold the keyring and the document that list the helper
    await B.down();
    await owner.addNode(A.url, { home: true }); // while B is away, A becomes the home node
    await owner.removeMember(profile, helper.session.acct);
    await owner.syncAll();
    const current = profile.membership;
    assert.equal(homeOf(current), A.url);
    assert.ok(!memberOf(current, helper.session.acct));
    assert.equal(owner.keyring.spaces[profile.id].version, current.version, 'pinned in the keyring A holds');
    const rec = owner.session.record;
    owner.lock();
    await B.up(); // back, with the keyring and document from before

    const laptop = await Vault.open({ memory: true }); vaults.push(laptop);
    quiet(laptop);
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', rec, [B.url, A.url])), passphraseOf('Lia'));
    quiet(laptop);
    assert.equal(laptop.keyring.spaces[profile.id].version, current.version, 'the pins of the newer keyring, from A');
    reach(laptop, [B.url]);
    await laptop.syncAll();
    assert.equal(laptop.space(profile.id), null, 'the older document B holds, which lists the helper, is refused');
    reach(laptop, null);
    await syncTwice(laptop);
    const doc = laptop.space(profile.id)?.membership;
    assert.equal(doc?.version, current.version, 'A\u2019s document');
    assert.ok(!memberOf(doc, helper.session.acct));
    assert.equal(doc.grants[helper.session.acct], undefined, 'the helper gets no grant');
  } finally {
    for (const v of vaults) v.lock();
    for (const n of [A, B]) await n.close();
  }
});

test('Emergency Kit sign-in opens no older keyring when the newest does not open: it names the node, and the person may leave it out', async () => {
  const [A, B] = [await restartableNode(), await restartableNode()];
  const vaults = [];
  const fake = http.createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(fake.answer)); });
  await new Promise((r) => fake.listen(0, '127.0.0.1', r));
  try {
    const phone = await account('Ned'); vaults.push(phone);
    quiet(phone);
    await phone.addNode(A.url);
    await phone.addNode(B.url);
    await sync(phone);
    await B.down();
    await phone.changePassphrase(`${passphraseOf('Ned')} again`);
    await phone.syncAll(); // only A gets the keyring sealed under the new passphrase
    const rec = structuredClone(phone.session.record);
    phone.lock();
    await B.up();
    const kit = (nodes) => parseKit(kitLink('https://example.test/app/', rec, nodes));

    const laptop = await Vault.open({ memory: true }); vaults.push(laptop);
    quiet(laptop);
    await assert.rejects(laptop.signInWithKit(kit([B.url, A.url]), passphraseOf('Ned')),
      (err) => err.message.includes(nodeLabel(A.url)) && /changed on another device/.test(err.message) && !err.message.includes(nodeLabel(B.url)));
    assert.equal(laptop.session, null, 'the older keyring B holds is not opened instead');
    await laptop.signInWithKit(kit([B.url]), passphraseOf('Ned')); // the person left A out
    assert.ok(laptop.session.record.header.version < rec.header.version, 'B\u2019s older keyring, by choice');
    laptop.lock();

    // A node answering with the newest version and a keyring that does not open does not stop it either.
    fake.answer = { acct: rec.acct, signPub: rec.signPub, boxPub: rec.boxPub, kdf: rec.kdf, header: { version: rec.header.version, c: b64url(randomBytes(200)) } };
    const tablet = await Vault.open({ memory: true }); vaults.push(tablet);
    quiet(tablet);
    await tablet.signInWithKit(kit([`http://127.0.0.1:${fake.address().port}`, B.url, A.url]), `${passphraseOf('Ned')} again`);
    assert.equal(tablet.session.record.header.version, rec.header.version);
  } finally {
    for (const v of vaults) v.lock();
    fake.closeAllConnections();
    fake.close();
    for (const n of [A, B]) await n.close();
  }
});

test('Emergency Kit sign-in passes over a node in the Kit that never answers, and stops asking it', { timeout: 10000 }, async () => {
  const phone = await account('Mai');
  await phone.addNode(url);
  await sync(phone);
  const hung = http.createServer(() => {});
  let stopped = false;
  hung.on('connection', (socket) => socket.on('close', () => { stopped = true; }));
  await new Promise((r) => hung.listen(0, '127.0.0.1', r));
  try {
    const laptop = await Vault.open({ memory: true });
    const started = Date.now();
    await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [`http://127.0.0.1:${hung.address().port}`, url])), passphraseOf('Mai'), { wait: 300 });
    assert.ok(Date.now() - started < 5000);
    assert.equal(laptop.session.acct, phone.session.acct);
    for (let i = 0; i < 50 && !stopped; i++) await new Promise((r) => setTimeout(r, 20));
    assert.ok(stopped, 'the request to it was aborted, not left open');
    laptop.lock();
  } finally {
    phone.lock();
    hung.closeAllConnections();
    hung.close();
  }
});

test('Emergency Kit sign-in stops reading a node\u2019s answer once it is larger than a sealed keyring can be', async () => {
  const phone = await account('Noa');
  const rec = phone.session.record;
  phone.lock();
  const body = JSON.stringify({ acct: rec.acct, signPub: rec.signPub, boxPub: rec.boxPub, kdf: rec.kdf, header: { version: 9, c: 'A'.repeat(3 * 1024 * 1024) } });
  for (const length of [true, false]) { // with a Content-Length, and sent in chunks without one
    const big = http.createServer((req, res) => {
      res.setHeader('content-type', 'application/json');
      if (length) return res.end(body);
      for (let i = 0; i < body.length; i += 65536) res.write(body.slice(i, i + 65536));
      res.end();
    });
    await new Promise((r) => big.listen(0, '127.0.0.1', r));
    try {
      const laptop = await Vault.open({ memory: true });
      await assert.rejects(laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', rec, [`http://127.0.0.1:${big.address().port}`])), passphraseOf('Noa')),
        /larger than expected/, length ? 'with a length' : 'in chunks');
    } finally {
      big.closeAllConnections();
      big.close();
    }
  }
});

test('a keyring that lost its ML-KEM key is recovered at Kit sign-in past a node that never answers', { timeout: 10000 }, async () => {
  const hung = http.createServer(() => {});
  await new Promise((r) => hung.listen(0, '127.0.0.1', r));
  const hungUrl = `http://127.0.0.1:${hung.address().port}`;
  try {
    await withSecondNode(async (url2) => {
      const phone = await account('Pia');
      quiet(phone);
      await phone.addNode(url);
      await phone.addNode(url2);
      await sync(phone); // both nodes hold the keyring with its ML-KEM key
      const published = phone.session.kemPub;
      const { kems, ...dropped } = phone.session.keyring;
      phone.session.keyring = { ...dropped, nodes: [hungUrl, url, url2] }; // the hung node is asked first
      await phone.persistKeyring();
      reach(phone, [url]);
      await phone.syncAll(); // only the first node gets the keyring without it
      const kit = parseKit(kitLink('https://example.test/app/', phone.session.record, [url]));
      phone.lock();
      const laptop = await Vault.open({ memory: true });
      quiet(laptop);
      const started = Date.now();
      const session = await laptop.signInWithKit(kit, passphraseOf('Pia'), { wait: 300 });
      assert.ok(Date.now() - started < 5000);
      assert.equal(session.kemPub, published, 'the published key, from the other node\u2019s copy');
      laptop.lock();
    });
  } finally {
    hung.closeAllConnections();
    hung.close();
  }
});

/** Argon2id runs while `fn` runs (each instantiates the module and calls eh_argon2id); `fail`: each run returns an error. */
async function argon2Runs(fn, { fail = false } = {}) {
  const real = WebAssembly.instantiate;
  let runs = 0;
  WebAssembly.instantiate = async (...args) => {
    const instance = await real.apply(WebAssembly, args);
    const run = instance.exports?.eh_argon2id;
    return run ? { exports: { ...instance.exports, eh_argon2id: (...a) => { runs++; return fail ? 1 : run(...a); } } } : instance;
  };
  try { await fn(); } finally { WebAssembly.instantiate = real; }
  return runs;
}

test('Emergency Kit sign-in stretches the passphrase once per settings, never for a malformed answer, and asks at most 8 nodes', async () => {
  const phone = await account('Oli');
  await phone.addNode(url);
  await sync(phone);
  const rec = structuredClone(phone.session.record);
  phone.lock();
  const fake = http.createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(fake.answer)); });
  await new Promise((r) => fake.listen(0, '127.0.0.1', r));
  const fakeUrl = `http://127.0.0.1:${fake.address().port}`;
  const kit = (nodes) => parseKit(kitLink('https://example.test/app/', rec, nodes));
  const signIn = async (nodes) => { const v = await Vault.open({ memory: true }); try { await v.signInWithKit(kit(nodes), passphraseOf('Oli')); return v.session?.acct; } finally { v.lock(); } };
  const answer = (header) => ({ acct: rec.acct, signPub: rec.signPub, boxPub: rec.boxPub, kdf: rec.kdf, header });
  try {
    for (const header of [{ version: rec.header.version + 1, c: 'AAAA' }, { version: 0, c: rec.header.c }, { version: rec.header.version + 1, c: 7 }, { version: rec.header.version + 1, c: `${rec.header.c}!` }]) {
      fake.answer = answer(header);
      let error;
      assert.equal(await argon2Runs(() => signIn([fakeUrl]).catch((err) => { error = err; })), 0, JSON.stringify(header).slice(0, 60));
      assert.match(error?.message || '', /did not send a keyring/);
    }
    // The same version and settings on two nodes, the first not opening: one stretching opens the second.
    fake.answer = answer({ version: rec.header.version, c: b64url(randomBytes(200)) });
    let acct;
    assert.equal(await argon2Runs(async () => { acct = await signIn([fakeUrl, url]); }), 1);
    assert.equal(acct, rec.acct);
    // A stretching that fails (not a wrong passphrase) is not run again for the next node with the same settings.
    let error;
    assert.equal(await argon2Runs(() => signIn([fakeUrl, url]).catch((err) => { error = err; }), { fail: true }), 1);
    assert.match(error?.message || '', /Argon2id failed/);
    const many = Array.from({ length: 10 }, (_, i) => `http://127.0.0.1:${i + 1}`); // nothing listens there
    assert.deepEqual(kit(many).nodes, many, 'a Kit link naming more keeps them all: the person leaves some out');
    await assert.rejects((await Vault.open({ memory: true })).signInWithKit(kit([...many.slice(0, 8), url]), passphraseOf('Oli')), /at most 8 nodes: leave some out/);
  } finally {
    fake.closeAllConnections();
    fake.close();
  }
});

/**
 * The owner's phone and laptop, on a profile whose home node is `url`, with a manager and two contributors (helper,
 * other). Nothing syncs by itself (quiet), so each test decides what lands where, and when.
 */
async function ownerTwoDevices(name) {
  const phone = await account(name);
  await phone.addNode(url);
  const profile = await phone.createProfile({ kind: 'person', name });
  await profile.put('allergy', { substance: 'Pollen' });
  await sync(phone);
  const manager = await invite(phone, profile, `${name} M`, 'manager');
  const helper = await invite(phone, profile, `${name} H`);
  const other = await invite(phone, profile, `${name} O`);
  const laptop = await Vault.open({ memory: true });
  await laptop.signInWithKit(parseKit(kitLink('https://example.test/app/', phone.session.record, [url])), passphraseOf(name));
  const all = [phone, laptop, manager, helper, other];
  for (const v of all) quiet(v);
  for (const v of all) await sync(v); // and any sync started before is over
  return { phone, laptop, profile, onLaptop: laptop.space(profile.id), manager, helper, other, all };
}
const gated = () => { let release; const gate = new Promise((resolve) => { release = resolve; }); return { gate, release }; };

// A change takes the document it changes once, at its start: one built on the document from before another device's
// change landed is refused by the home node, then made again on top of that change, which stays. Each case holds the
// laptop's change open (in sealing the names, after it copied the document) while the phone's change lands on it.
for (const [what, land] of Object.entries({
  'a manager demoted': async ({ phone, profile, manager }) => {
    await phone.changeRole(profile, manager.session.acct, 'contributor');
    return (doc) => assert.equal(memberOf(doc, manager.session.acct)?.role, 'contributor', 'the demotion stays');
  },
  'someone just approved': async ({ phone, profile, all }) => {
    const { code } = await phone.createInvite(profile, { role: 'contributor', label: 'Newcomer' });
    const newcomer = await account('Nell');
    all.push(newcomer);
    await newcomer.acceptInvite(code);
    await phone.syncAll();
    await phone.approveRequest(phone.requests()[0].id);
    return (doc) => assert.ok(memberOf(doc, newcomer.session.acct), 'the person just approved stays');
  },
})) {
  test(`a change made while another device's change lands is made on top of it (${what})`, async () => {
    const s = await ownerTwoDevices('Ada');
    try {
      const { gate, release } = gated();
      const begun = holdNext(crypto.subtle, 'encrypt', gate);
      const changing = s.laptop.changeRole(s.onLaptop, s.helper.session.acct, 'viewer');
      await begun;
      const check = await land(s);
      await sync(s.laptop);
      release();
      await changing;
      const doc = await docAt(s.laptop, url, s.profile.id);
      assert.equal(s.onLaptop.membership.sig, doc.sig, 'the laptop uses what the home node holds');
      assert.equal(memberOf(doc, s.helper.session.acct)?.role, 'viewer', 'with the laptop\u2019s change');
      check(doc);
    } finally { for (const v of s.all) v.lock(); }
  });
}

test('a change that no longer fits once another device\u2019s change landed is refused as one made at the same moment, and nothing changed', async () => {
  const s = await ownerTwoDevices('Ike');
  try {
    const { gate, release } = gated();
    const begun = holdNext(crypto.subtle, 'encrypt', gate);
    const changing = s.laptop.changeRole(s.onLaptop, s.helper.session.acct, 'viewer');
    await begun;
    await s.phone.removeMember(s.profile, s.helper.session.acct);
    await sync(s.laptop);
    const removal = s.profile.membership;
    release();
    await assert.rejects(changing, (err) => err instanceof MembershipError && err.reason === 'conflict');
    assert.equal((await docAt(s.laptop, url, s.profile.id)).sig, removal.sig, 'the removal stays as it was');
    assert.equal(s.onLaptop.membership.sig, removal.sig);
  } finally { for (const v of s.all) v.lock(); }
});

test('a removal made while another device replaced the profile key is made on top of it: the grants it writes have that key too', async () => {
  const s = await ownerTwoDevices('Bea');
  try {
    const { gate, release } = gated();
    const begun = holdNext(s.laptop, 'memberKems', gate);
    const removing = s.laptop.removeMember(s.onLaptop, s.other.session.acct);
    await begun;
    await s.phone.rotateKeys(s.profile); // epoch 2, from the phone
    await s.profile.put('note', { title: 'epoch 2' });
    await sync(s.phone);
    await sync(s.laptop);
    release();
    await removing;
    const doc = await docAt(s.laptop, url, s.profile.id);
    assert.equal(s.onLaptop.membership.sig, doc.sig);
    assert.equal(doc.epoch, 3);
    assert.equal(memberOf(doc, s.other.session.acct), null, 'removed');
    // The helper syncs for the first time since epoch 2: its keys come from the grant the laptop wrote.
    await sync(s.helper); await sync(s.helper);
    assert.deepEqual(titles(s.helper.space(s.profile.id)), ['epoch 2'], 'what was written at epoch 2 opens for the other members');
    assert.ok(s.onLaptop.rawKeys[2] && s.laptop.keyring.spaces[s.profile.id].keys[2], 'the laptop keeps the key of epoch 2');
  } finally { for (const v of s.all) v.lock(); }
});

test('a removal made while another device removed someone else keeps both removals, and neither person gets the new key', async () => {
  const s = await ownerTwoDevices('Cy');
  try {
    const { gate, release } = gated();
    // Held inside the change, after it copied the document: at its first hash (the new key's keyCheck).
    const begun = new Promise((ready) => {
      s.laptop.memberKems = async function (...args) {
        delete s.laptop.memberKems;
        const found = await Vault.prototype.memberKems.apply(this, args);
        ready(holdNext(crypto.subtle, 'digest', gate));
        return found;
      };
    });
    const removing = s.laptop.removeMember(s.onLaptop, s.helper.session.acct);
    await begun;
    await s.phone.removeMember(s.profile, s.other.session.acct);
    await sync(s.laptop);
    release();
    await removing;
    const doc = await docAt(s.laptop, url, s.profile.id);
    assert.equal(s.onLaptop.membership.sig, doc.sig);
    for (const v of [s.helper, s.other]) {
      assert.equal(memberOf(doc, v.session.acct), null, 'removed');
      assert.equal(doc.grants[v.session.acct], undefined, 'and no grant');
    }
    assert.ok(memberOf(doc, s.manager.session.acct) && doc.grants[s.manager.session.acct], 'the manager stays, with a grant');
  } finally { for (const v of s.all) v.lock(); }
});

test('without a node, a change made while another change on the device is made goes on top of it', async () => {
  const owner = await account('Dot');
  const helpers = [];
  try {
    await owner.addNode(url);
    const profile = await owner.createProfile({ kind: 'person', name: 'Dot' });
    await sync(owner);
    helpers.push(await invite(owner, profile, 'Eda'), await invite(owner, profile, 'Fay'));
    await owner.removeNode(url);
    assert.equal(homeOf(profile.membership), null, 'the profile has no node');
    quiet(owner);
    const [eda, fay] = helpers.map((v) => v.session.acct);
    const { gate, release } = gated();
    const begun = holdNext(crypto.subtle, 'encrypt', gate);
    const first = owner.changeRole(profile, eda, 'viewer');
    await begun;
    await owner.changeRole(profile, fay, 'viewer');
    release();
    await first;
    assert.equal(memberOf(profile.membership, eda)?.role, 'viewer');
    assert.equal(memberOf(profile.membership, fay)?.role, 'viewer', 'the other change stays');
  } finally { owner.lock(); for (const v of helpers) v.lock(); }
});

test('without a node, a key replacement started before another one on the device is refused, and every key stays', async () => {
  const owner = await account('Dee');
  try {
    const profile = await owner.createProfile({ kind: 'person', name: 'Dee' });
    assert.equal(homeOf(profile.membership), null, 'the profile has no node');
    const { gate, release } = gated();
    const begun = holdNext(owner, 'memberKems', gate);
    const rotating = owner.rotateKeys(profile);
    await begun;
    await owner.rotateKeys(profile);
    await profile.put('note', { title: 'epoch 2' });
    release();
    await assert.rejects(rotating, (err) => err.reason === 'conflict');
    assert.equal(profile.epoch, 2, 'nothing changed');
    assert.ok(profile.rawKeys[2] && owner.keyring.spaces[profile.id].keys[2], 'the key of epoch 2 stays');
    assert.deepEqual(titles(profile), ['epoch 2']);
  } finally { owner.lock(); }
});

test('a key replacement while a keyring merge brings another key keeps that key, in the keyring the merge took', async () => {
  const s = await ownerTwoDevices('Gus');
  try {
    const id = s.profile.id, extra = newEpochKey();
    holdBack(s.phone, id); // no catch-up grants from the phone: the key stays only in its keyring
    s.phone.keyring.spaces[id].otherKeys = { 1: [extra] }; // as from the other side of a split
    await s.phone.persistKeyring();
    await sync(s.phone);
    const { gate, release } = gated();
    const begun = holdNext(s.laptop, 'memberKems', gate);
    const rotating = s.laptop.rotateKeys(s.onLaptop);
    await begun;
    await s.laptop.mergeRemoteKeyring(s.laptop.client(url));
    assert.ok(s.onLaptop.otherKeys[1]?.includes(extra), 'the merge brought it');
    release();
    await rotating;
    const entry = s.laptop.keyring.spaces[id];
    for (const [keys, others, where] of [[s.onLaptop.rawKeys, s.onLaptop.otherKeys, 'in use'], [entry.keys, entry.otherKeys, 'in the keyring']]) {
      assert.ok(keys[2], `the new key, ${where}`);
      assert.ok(others?.[1]?.includes(extra), `and the merged one, ${where}`);
    }
  } finally { for (const v of s.all) v.lock(); }
});

test('a keyring merge going on while a key replacement finishes keeps the new key', async () => {
  const phone = await account('Hal');
  try {
    await phone.addNode(url);
    const profile = await phone.createProfile({ kind: 'person', name: 'Hal' });
    await phone.rotateKeys(profile); // a keyCheck for the epoch: taking keys checks it, and waits for that
    await sync(phone);
    quiet(phone);
    const { gate, release } = gated();
    const real = phone.client(url);
    let node;
    const begun = new Promise((ready) => { // held at the merge's first hash after it fetched the keyring: the keyCheck
      node = { request: async (...args) => { const answer = await real.request(...args); ready(holdNext(crypto.subtle, 'digest', gate)); return answer; } };
    });
    const merging = phone.mergeRemoteKeyring(node);
    await begun;
    await phone.rotateKeys(profile);
    release();
    await merging;
    assert.equal(profile.epoch, 3);
    assert.ok(profile.rawKeys[3] && phone.keyring.spaces[profile.id].keys[3], 'the new key stays, in use and in the keyring');
    await profile.put('note', { title: 'epoch 3' });
    assert.equal((await phone.db.getOps(profile.id)).at(-1).epoch, 3);
  } finally { phone.lock(); }
});

// After the home node takes a change, the device copies it to its other nodes, and one may be slow. A sync meanwhile
// can load a newer change built on it (here a manager's removal, with a new key): the device keeps that one, and does
// not go back to its own change and to a key the person removed holds.
for (const [what, make] of Object.entries({
  'a role change': (phone, profile, acct) => phone.changeRole(profile, acct, 'viewer'),
  'a key replacement': (phone, profile) => phone.rotateKeys(profile),
})) {
  test(`${what} that is slow to reach another node does not undo a newer change loaded meanwhile`, async () => {
    await withSecondNode(async (url2) => {
      const phone = await account('Ola');
      const vaults = [phone];
      try {
        await phone.addNode(url);
        await phone.addNode(url2);
        const profile = await phone.createProfile({ kind: 'person', name: 'Ola' });
        await sync(phone);
        vaults.push(await invite(phone, profile, 'Pia', 'manager'), await invite(phone, profile, 'Rue'));
        const [manager, helper] = vaults.slice(1);
        for (const v of vaults) quiet(v);
        assert.equal(homeOf(profile.membership), url);
        const { gate, release } = gated();
        let begun;
        const copying = new Promise((resolve) => { begun = resolve; });
        const real = phone.client.bind(phone);
        phone.client = (u) => { // the first copy to the other node waits
          const c = real(u);
          return { request: async (m, path, o) => {
            if (begun && u === url2 && m === 'PUT' && path.endsWith('?copy=1')) { const started = begun; begun = null; started(); await gate; }
            return c.request(m, path, o);
          }, info: () => c.info() };
        };
        const changing = make(phone, profile, helper.session.acct);
        await copying;
        const onManager = manager.space(profile.id);
        await manager.syncAll(); // the other node lacks the change yet, and takes no copy from the manager (not the signer)
        assert.equal(onManager.membership.version, profile.membership.version + 1, 'the manager has the change');
        const mine = onManager.membership;
        await manager.removeMember(onManager, helper.session.acct);
        const removal = onManager.membership;
        await phone.syncAll();
        assert.equal(profile.membership.sig, removal.sig, 'the sync loaded the removal');
        release();
        await changing;
        phone.client = real;
        assert.equal(profile.membership.sig, removal.sig, 'the newer document stays');
        assert.equal(await epochKeyCheck(profile.id, mine.epoch, profile.rawKeys[mine.epoch]), mine.keyCheck, 'the key of its own change is kept');
        await profile.put('note', { title: 'after' });
        assert.equal((await phone.db.getOps(profile.id)).at(-1).epoch, removal.epoch, 'written with the key the removed person never had');
      } finally { for (const v of vaults) v.lock(); }
    });
  });
}

test('a keyring merge that puts its own entry in place while a device takes a newer document\u2019s keys keeps those keys, and the pin, in the entry it saves', async () => {
  const s = await ownerTwoDevices('Ray');
  try {
    await s.phone.rotateKeys(s.profile); // epoch 2, with a keyCheck: taking its keys checks it, and waits for that
    await sync(s.phone);
    const id = s.profile.id, onHelper = s.helper.space(id);
    const doc = await docAt(s.helper, url, id);
    const { gate, release } = gated();
    const begun = new Promise((ready) => { // held in taking the keys, after the grant was opened: at the keyCheck
      s.helper.openMyGrant = async function (...args) {
        delete s.helper.openMyGrant;
        const granted = await Vault.prototype.openMyGrant.apply(this, args);
        ready(holdNext(crypto.subtle, 'digest', gate));
        return granted;
      };
    });
    const applying = s.helper.applyMembership(onHelper, doc);
    await begun;
    await s.helper.mergeRemoteKeyring(s.helper.client(url)); // its keyring from the node, from before epoch 2
    release();
    await applying;
    const entry = s.helper.keyring.spaces[id];
    assert.ok(entry.keys[2] && onHelper.rawKeys[2], 'the key of epoch 2, in the keyring and in use');
    assert.equal(entry.version, doc.version, 'and the pin');
    await onHelper.put('note', { title: 'epoch 2' });
    assert.equal((await s.helper.db.getOps(id)).at(-1).epoch, 2);
  } finally { for (const v of s.all) v.lock(); }
});

/** A request to join the profile of ownerTwoDevices `s`, on both of the owner's devices. */
async function requestOnBoth(s, name) {
  const { code } = await s.phone.createInvite(s.profile, { role: 'contributor', label: 'Newcomer' });
  const newcomer = s.all.find((v) => v.keyring?.name === name) || await account(name);
  if (!s.all.includes(newcomer)) s.all.push(newcomer);
  await newcomer.acceptInvite(code);
  await s.phone.syncAll(); await s.phone.syncAll(); // takes the reply, then saves its keyring on the node
  await s.laptop.mergeRemoteKeyring(s.laptop.client(url)); // as when the laptop next saves its keyring
  const req = s.laptop.requests().find((r) => r.acct === newcomer.session.acct && r.invite !== s.lastInvite);
  assert.ok(req && s.phone.requests().some((r) => r.id === req.id), 'both devices have the request');
  s.lastInvite = req.invite;
  return { newcomer, req };
}

const approve = async (s, req) => { await s.phone.approveRequest(req.id); };
const approveAndRemove = async (s, req) => { await approve(s, req); await s.phone.removeMember(s.profile, req.acct); };

// An approval refused because another device changed the document first is not made again on top of a decision that
// device made about the same person, and the request is gone: approving it again cannot undo that decision either.
for (const [what, done, decide] of [['approved them', 'approved', approve], ['approved, then removed them', 'approved and removed', approveAndRemove]]) {
  test(`an approval made while another device ${what} changes nothing, and the request is gone`, async () => {
    const s = await ownerTwoDevices('Sol');
    try {
      const { req } = await requestOnBoth(s, 'Tam');
      const { gate, release } = gated();
      const begun = holdNext(crypto.subtle, 'encrypt', gate); // in the laptop's change, after it copied the document
      const approving = s.laptop.approveRequest(req.id);
      await begun;
      await decide(s, req);
      await sync(s.laptop);
      const decided = s.profile.membership;
      release();
      await assert.rejects(approving, (err) => err instanceof MembershipError && err.reason === 'decided'
        && err.message === 'This request was already decided on another device, so nothing changed here.');
      assert.equal(s.laptop.requests().length, 0, 'no longer waiting for approval');
      await assert.rejects(s.laptop.approveRequest(req.id), /That request is no longer valid/, 'a second click');
      assert.equal((await docAt(s.laptop, url, s.profile.id)).sig, decided.sig, 'the other device\u2019s decision stays');
      assert.equal(s.onLaptop.membership.sig, decided.sig);
    } finally { for (const v of s.all) v.lock(); }
  });

  // The device has the other's decision in the profile's document, but not yet the keyring that says it was decided.
  test(`approving a request another device already ${done} changes nothing`, async () => {
    const s = await ownerTwoDevices('Uma');
    try {
      const { req } = await requestOnBoth(s, 'Val');
      await decide(s, req);
      await sync(s.laptop);
      const decided = s.profile.membership;
      assert.equal(s.onLaptop.membership.sig, decided.sig);
      assert.ok(s.laptop.requests().some((r) => r.id === req.id), 'still listed here');
      await assert.rejects(s.laptop.approveRequest(req.id), (err) => err instanceof MembershipError && err.reason === 'decided');
      assert.equal(s.laptop.requests().length, 0);
      assert.equal((await docAt(s.laptop, url, s.profile.id)).sig, decided.sig, 'the other device\u2019s decision stays');
    } finally { for (const v of s.all) v.lock(); }
  });
}

test('a request or invite decided on one device does not come back from a keyring that still holds it', async () => {
  const s = await ownerTwoDevices('Wim');
  try {
    const { req: approved } = await requestOnBoth(s, 'Xia');
    const { req: declined } = await requestOnBoth(s, 'Yul');
    const { invite: cancelled } = await s.phone.createInvite(s.profile, { role: 'viewer', label: 'Cancelled' });
    await s.phone.syncAll();
    await s.laptop.mergeRemoteKeyring(s.laptop.client(url));
    // As the laptop holds it, everything still open, and as an app from before decided requests were kept writes it.
    const { decided: _, ...before } = structuredClone(s.laptop.keyring);
    assert.ok(before.invites[approved.invite] && before.invites[cancelled.id]);
    await s.phone.approveRequest(approved.id);
    await s.phone.declineRequest(declined.id);
    await s.phone.cancelInvite(cancelled.id);
    const open = (k) => [...(k.requests || []).map((r) => r.id), ...Object.keys(k.invites || {})];
    const gone = [approved.id, declined.id, approved.invite, cancelled.id];
    for (const [merged, how] of [[mergeKeyrings(s.phone.keyring, before), 'into the deciding device'], [mergeKeyrings(before, s.phone.keyring), 'into the other device']]) {
      assert.deepEqual(open(merged).filter((id) => gone.includes(id)), [], how);
      assert.ok(open(merged).includes(declined.invite), `${how}: the invite of a declined request stays open`);
    }
    await s.phone.syncAll();
    await s.laptop.mergeRemoteKeyring(s.laptop.client(url));
    assert.deepEqual(s.laptop.requests(), []);
    assert.deepEqual(open(s.laptop.keyring).filter((id) => gone.includes(id)), []);
    assert.equal(mergeKeyrings(before, structuredClone(before)).decided, undefined, 'keyrings without decisions merge as before');
  } finally { for (const v of s.all) v.lock(); }
});

test('someone removed can ask again: a new request after the removal is approved, on the other device too', async () => {
  const s = await ownerTwoDevices('Zed');
  try {
    const { newcomer, req } = await requestOnBoth(s, 'Ama');
    await approveAndRemove(s, req);
    await sync(s.phone);
    await newcomer.syncAll();
    const { req: again } = await requestOnBoth(s, 'Ama');
    assert.notEqual(again.id, req.id);
    await sync(s.laptop);
    await s.laptop.approveRequest(again.id);
    assert.equal(memberOf(s.onLaptop.membership, newcomer.session.acct)?.role, 'contributor');
    assert.equal((await docAt(s.laptop, url, s.profile.id)).sig, s.onLaptop.membership.sig);
  } finally { for (const v of s.all) v.lock(); }
});

// A change made again on top of a newer document is checked against that document: a manager demoted meanwhile is
// refused, and a manager removed meanwhile has lost the profile, so nothing is made again.
for (const [what, decide, outcome] of [
  ['demoted', (s) => s.phone.changeRole(s.profile, s.manager.session.acct, 'contributor'),
    async (s, changing, made) => {
      await assert.rejects(changing, (err) => err.message === 'You can no longer change who has access to this profile, so nothing changed.');
      assert.equal(made(), 2, 'made again on top of the demotion, which refuses it');
    }],
  ['removed', (s) => s.phone.removeMember(s.profile, s.manager.session.acct),
    async (s, changing, made) => {
      await assert.rejects(changing, (err) => err instanceof MembershipError && err.reason === 'conflict');
      assert.equal(made(), 1, 'not made again');
      assert.equal(s.manager.space(s.profile.id), null, 'the profile is gone from the manager\u2019s device');
    }],
]) {
  test(`a manager's change made while the owner ${what} them changes nothing`, async () => {
    const s = await ownerTwoDevices('Uli');
    try {
      let count = 0;
      s.manager.prepareMembership = function (...args) { count++; return Vault.prototype.prepareMembership.apply(this, args); };
      const onManager = s.manager.space(s.profile.id);
      const { gate, release } = gated();
      const begun = holdNext(crypto.subtle, 'encrypt', gate); // in the manager's change, after it copied the document
      const changing = s.manager.changeRole(onManager, s.helper.session.acct, 'viewer');
      await begun;
      await decide(s);
      await s.manager.syncAll();
      const decided = s.profile.membership;
      release();
      await outcome(s, changing, () => count);
      assert.equal((await docAt(s.phone, url, s.profile.id)).sig, decided.sig, 'the owner\u2019s change stays');
    } finally { for (const v of s.all) v.lock(); }
  });
}

test('a re-link confirmed while the owner moves the home node elsewhere does not give the new home the old one\u2019s id', async () => {
  const [A, B] = [await restartableNode(), await restartableNode()];
  const owner = await account('Vi');
  quiet(owner);
  try {
    await owner.addNode(A.url);
    await owner.addNode(B.url);
    const profile = await owner.createProfile({ kind: 'person', name: 'Vi' });
    await sync(owner);
    await A.wipe();
    await owner.syncAll();
    assert.match(owner.nodeStatus.get(A.url).error, /seems to have lost its data: confirm to re-link it/);
    const bases = [];
    owner.prepareMembership = function (space, change, base) { bases.push(base); return Vault.prototype.prepareMembership.call(this, space, change, base); };
    const { gate, release } = gated();
    const begun = holdNext(owner, 'publishOrThrow', gate); // the re-link, made on the document before the move
    const relinking = owner.relinkHome(profile);
    await begun;
    await owner.addNode(B.url, { home: true });
    const moved = profile.membership;
    assert.equal(homeOf(moved), B.url);
    release();
    await assert.rejects(relinking, (err) => err instanceof MembershipError && err.reason === 'conflict');
    assert.ok(bases.some((b) => b.sig === moved.sig), 'made again on top of the move, where it no longer fits');
    assert.equal(profile.membership.sig, moved.sig, 'nothing changed');
    assert.equal((await docAt(owner, B.url, profile.id)).homeId, moved.homeId, 'the new home keeps its own id');
  } finally {
    owner.lock();
    for (const n of [A, B]) await n.close();
  }
});

test('a change made again on top of a newer document lets an error that is not about the document through', async () => {
  const s = await ownerTwoDevices('Wes');
  try {
    const { gate, release } = gated();
    let calls = 0, started;
    const begun = new Promise((resolve) => { started = resolve; });
    const changing = s.laptop.updateMembership(s.onLaptop, async (doc) => {
      if (++calls === 2) throw new TypeError('a mistake in the change');
      started();
      await gate;
      return doc;
    });
    await begun;
    await s.phone.changeRole(s.profile, s.helper.session.acct, 'viewer');
    await sync(s.laptop);
    release();
    await assert.rejects(changing, (err) => err instanceof TypeError && err.message === 'a mistake in the change');
  } finally { for (const v of s.all) v.lock(); }
});

// The owner moves the home node to another node, which takes the move; the old home misses it. A manager's change on
// the old home is taken there, and while it is copied, a sync brings the move (a later home move wins). The manager's
// device keeps the move, its key and its home node, and makes the change once more on top of it.
for (const [what, make, made] of [
  ['a removal', (s) => s.manager.removeMember(s.onManager, s.leaving.session.acct), (doc, s) => !memberOf(doc, s.leaving.session.acct)],
  ['a role change', (s) => s.manager.changeRole(s.onManager, s.helper.session.acct, 'viewer'), (doc, s) => memberOf(doc, s.helper.session.acct)?.role === 'viewer'],
]) {
  test(`${what} the old home took while the owner moved the home node is made again on top of the move`, async () => {
    await withSecondNode(async (url2) => {
      const owner = await account('Ivo');
      const all = [owner];
      try {
        await owner.addNode(url);
        await owner.addNode(url2);
        const profile = await owner.createProfile({ kind: 'person', name: 'Ivo' });
        await sync(owner);
        all.push(await invite(owner, profile, 'Jem', 'manager'), await invite(owner, profile, 'Kit'), await invite(owner, profile, 'Lux'));
        const [, manager, helper, leaving] = all;
        for (const v of all) quiet(v);
        for (const v of all) await v.syncAll();
        const s = { manager, helper, leaving, onManager: manager.space(profile.id) };
        reach(owner, [url2]);
        await owner.addNode(url2, { home: true });
        const move = profile.membership;
        assert.equal(homeOf(move), url2);
        assert.equal((await docAt(manager, url, profile.id)).version, move.version - 1, 'the old home missed the move');
        const { gate, release } = gated();
        let begun;
        const copying = new Promise((resolve) => { begun = resolve; });
        const real = manager.client.bind(manager);
        manager.client = (u) => { // the first copy to the node that is home now waits
          const c = real(u);
          return { request: async (m, path, o) => {
            if (begun && u === url2 && m === 'PUT' && path.endsWith('?copy=1')) { const started = begun; begun = null; started(); await gate; }
            return c.request(m, path, o);
          }, info: () => c.info() };
        };
        const changing = make(s);
        await copying;
        assert.equal((await docAt(manager, url, profile.id)).version, move.version, 'the old home took the change');
        await manager.syncMembership(s.onManager, url2);
        assert.equal(s.onManager.membership.sig, move.sig, 'the sync brought the move');
        release();
        await changing;
        manager.client = real;
        const doc = s.onManager.membership;
        assert.ok(made(doc, s), 'the change is in the document the device uses');
        assert.equal(doc.version, move.version + 1);
        assert.equal((await docAt(manager, url2, profile.id)).sig, doc.sig, 'taken by the home node');
        assert.equal(homeOf(doc), url2);
        assert.equal(manager.keyring.spaces[profile.id].home, url2, 'the pin keeps the home node');
        assert.equal(await epochKeyCheck(profile.id, move.epoch, s.onManager.rawKeys[move.epoch]), move.keyCheck, 'the move\u2019s key, for its epoch');
        assert.equal(await epochKeyCheck(profile.id, doc.epoch, s.onManager.rawKeys[doc.epoch]), doc.keyCheck, 'and the key to write with');
      } finally { for (const v of all) v.lock(); }
    });
  });
}

// Documents as an app from before 0.3.0 writes them (no `home`, no `grantsV`), straight to the node.
test('once a newer app changed a profile on a node, or passed on a document it wrote, the node takes no change without a base; a copy of an old document does not count', async () => {
  const owner = await account('Abe');
  try {
    await owner.addNode(url);
    const put = (doc, query = '') => owner.client(url).request('PUT', `/v1/spaces/${doc.space}${query}`, { session: owner.session, body: doc });
    const next = async (from, extra = {}) => {
      await new Promise((r) => setTimeout(r, 2));
      const doc = { ...structuredClone(from), version: from.version + 1, ...extra };
      for (const k of Object.keys(doc)) if (doc[k] === undefined) delete doc[k];
      return signMembership(owner.session, doc);
    };
    const old = async () => {
      const { home, grantsV, ...doc } = await newMembership(owner.session, randomId(16), 'person', [url]);
      const v1 = await signMembership(owner.session, doc);
      await put(v1);
      return v1;
    };
    const tooOld = (err) => err.status === 422 && /update Evolve Health to change this profile/.test(err.message);

    let v1 = await old();
    const v2 = await next(v1);
    await put(v2, '?copy=1');
    const v3 = await next(v2);
    assert.equal((await put(v3)).version, v3.version, 'a copy of an old document leaves the old app able to change it');
    const v4 = await next(v3);
    await put(v4, `?base=${v3.sig}`);
    await assert.rejects(put(await next(v4)), tooOld, 'after a change with a base, though the document has neither field');

    v1 = await old();
    const withHome = await next(v1, { home: url });
    await put(withHome, '?copy=1');
    const dropped = await next(withHome, { home: undefined }); // the owner may stop naming it
    await put(dropped, '?copy=1');
    await assert.rejects(put(await next(dropped)), tooOld, 'after a copy with `home`, though the document no longer has it');
  } finally { owner.lock(); }
});

test('only the owner stops naming the home node in a membership document', async () => {
  const { owner, profile, helper } = await sharedProfile('Bea', 'Cal');
  const manager = await invite(owner, profile, 'Dov', 'manager');
  try {
    clearTimeout(owner.syncSoon);
    await sync(owner);
    const sign = (vault, from, extra = {}) => {
      const doc = { ...structuredClone(from), version: from.version + 1, ...extra };
      for (const k of Object.keys(doc)) if (doc[k] === undefined) delete doc[k];
      return signMembership(vault.session, doc);
    };
    const put = (vault, doc, base) => vault.client(url).request('PUT', `/v1/spaces/${profile.id}?base=${base.sig}`, { session: vault.session, body: doc });
    // Named by address only (`homeId` needs `home`, and only the owner changes it): one node, so it stays the home node.
    const noId = await sign(owner, profile.membership, { homeId: undefined });
    await put(owner, noId, profile.membership);
    assert.equal(homeOf(noId), url);
    const byManager = await sign(manager, noId, { home: undefined });
    assert.equal(homeOf(byManager), url, 'the home node is the same');
    assert.equal(await checkMembership(byManager, noId), 'only the owner can change the home node');
    await assert.rejects(put(manager, byManager, noId), (err) => err.status === 422 && /only the owner can change the home node/.test(err.message));
    const byOwner = await sign(owner, noId, { home: undefined });
    assert.equal(await checkMembership(byOwner, noId), null);
    assert.equal((await put(owner, byOwner, noId)).version, byOwner.version);
  } finally { for (const v of [owner, helper, manager]) v.lock(); }
});

test('the owner\u2019s device names the home node by id at sync when the document names it by address only, and leaves a document without `home` as it is', async () => {
  const owner = await account('Eli');
  quiet(owner);
  try {
    await owner.addNode(url);
    const byAddress = await owner.createProfile({ kind: 'person', name: 'Eli' });
    const old = await owner.createProfile({ kind: 'pet', name: 'Fig' });
    await sync(owner);
    const id = await owner.nodeId(url);
    assert.ok(id && byAddress.membership.homeId === id, 'named by id when made');
    for (const [space, drop] of [[byAddress, ['homeId']], [old, ['homeId', 'home']]]) {
      const doc = { ...structuredClone(space.membership), version: space.membership.version + 1 };
      for (const k of drop) delete doc[k];
      await owner.client(url).request('PUT', `/v1/spaces/${space.id}?base=${space.membership.sig}`, { session: owner.session, body: await signMembership(owner.session, doc) });
    }
    await owner.syncAll(); // loads both, and names the first one's home node
    await owner.syncAll();
    assert.equal(byAddress.membership.homeId, id);
    assert.equal(byAddress.membership.version, 3, 'one change: the id');
    assert.equal((await docAt(owner, url, byAddress.id)).sig, byAddress.membership.sig, 'taken by the home node');
    assert.equal(old.membership.version, 2, 'a document without `home` is left as it is');
    assert.equal(old.membership.homeId, undefined);
  } finally { owner.lock(); }
});

// As above, but the owner went on changing the profile on the new home, so the document a sync brings during the copy
// is newer than the manager's change, and still not built on it: its home move is from before that change.
for (const [what, make, made] of [
  ['a removal', (s) => s.manager.removeMember(s.onManager, s.leaving.session.acct), (doc, s) => !memberOf(doc, s.leaving.session.acct)],
  ['a role change', (s) => s.manager.changeRole(s.onManager, s.helper.session.acct, 'viewer'), (doc, s) => memberOf(doc, s.helper.session.acct)?.role === 'viewer'],
]) {
  test(`${what} the old home took after the owner moved the home node and changed more there is made again on top of those changes`, async () => {
    await withSecondNode((url2) => withSecondNode(async (url3) => {
      const owner = await account('Mo');
      const all = [owner];
      try {
        for (const u of [url, url2, url3]) await owner.addNode(u);
        const profile = await owner.createProfile({ kind: 'person', name: 'Mo' });
        await sync(owner);
        all.push(await invite(owner, profile, 'Nan', 'manager'), await invite(owner, profile, 'Ope'), await invite(owner, profile, 'Pru'), await invite(owner, profile, 'Quo'));
        const [, manager, helper, leaving, other] = all;
        for (const v of all) quiet(v);
        for (const v of all) await v.syncAll();
        const s = { manager, helper, leaving, onManager: manager.space(profile.id) };
        assert.equal(homeOf(profile.membership), url);
        // The home node is down for the owner, who moves the home node and then makes two more changes there.
        reach(owner, [url2, url3]);
        await owner.addNode(url2, { home: true });
        const move = profile.membership;
        await owner.changeRole(profile, other.session.acct, 'viewer');
        await owner.updateMembership(profile, (doc) => doc);
        const latest = profile.membership;
        assert.equal(latest.version, move.version + 2);
        assert.equal((await docAt(manager, url3, profile.id)).sig, latest.sig, 'the third node has the owner\u2019s changes');
        assert.equal((await docAt(manager, url, profile.id)).version, move.version - 1, 'the old home missed them');
        const { gate, release } = gated();
        let begun;
        const copying = new Promise((resolve) => { begun = resolve; });
        const real = manager.client.bind(manager);
        manager.client = (u) => { // the copy to the third node waits
          const c = real(u);
          return { request: async (m, path, o) => {
            if (begun && u === url3 && m === 'PUT' && path.endsWith('?copy=1')) { const started = begun; begun = null; started(); await gate; }
            return c.request(m, path, o);
          }, info: () => c.info() };
        };
        const changing = make(s);
        await copying;
        assert.equal((await docAt(manager, url, profile.id)).version, move.version, 'the old home took the change');
        await manager.syncMembership(s.onManager, url3);
        assert.equal(s.onManager.membership.sig, latest.sig, 'the sync brought the owner\u2019s latest document');
        release();
        await changing;
        manager.client = real;
        const doc = s.onManager.membership;
        assert.ok(made(doc, s), 'the change is in the document the device uses');
        assert.equal(doc.version, latest.version + 1);
        assert.equal((await docAt(manager, url2, profile.id)).sig, doc.sig, 'taken by the home node');
        assert.equal(manager.keyring.spaces[profile.id].home, url2, 'the pin keeps the home node');
        assert.equal(await epochKeyCheck(profile.id, doc.epoch, s.onManager.rawKeys[doc.epoch]), doc.keyCheck, 'the key to write with');
      } finally { for (const v of all) v.lock(); }
    }));
  });
}

// The home node answers /v1/info once and then not, or gives the id of another of the profile's nodes.
for (const [what, answer, named] of [
  ['answers its id once', (ids) => { let n = 0; return (u) => (u === url && n++ === 0 ? ids.get(url) : undefined); }, true],
  ['gives another node\u2019s id', (ids, url2) => (u) => (u === url ? ids.get(url2) : ids.get(u)), false],
]) {
  test(`naming the home node by id at sync, when it ${what}, makes ${named ? 'one change, with that id' : 'no change'}`, async () => {
    await withSecondNode(async (url2) => {
      const owner = await account('Rio');
      quiet(owner);
      try {
        await owner.addNode(url);
        await owner.addNode(url2);
        const profile = await owner.createProfile({ kind: 'person', name: 'Rio' });
        await sync(owner);
        const ids = new Map([[url, await owner.nodeId(url)], [url2, await owner.nodeId(url2)]]);
        const doc = { ...structuredClone(profile.membership), version: profile.membership.version + 1 };
        delete doc.homeId;
        await owner.client(url).request('PUT', `/v1/spaces/${profile.id}?base=${profile.membership.sig}`, { session: owner.session, body: await signMembership(owner.session, doc) });
        const give = answer(ids, url2);
        owner.nodeId = async (u) => give(u);
        await owner.syncAll();
        await owner.syncAll();
        assert.equal(profile.membership.homeId, named ? ids.get(url) : undefined);
        assert.equal(profile.membership.version, doc.version + (named ? 1 : 0));
        assert.equal((await docAt(owner, url, profile.id)).sig, profile.membership.sig);
      } finally { owner.lock(); }
    });
  });
}

test('a request made with an invite that was decided goes with it: someone else\u2019s reply to an approved or cancelled invite', async () => {
  const s = await ownerTwoDevices('Sam');
  try {
    const requests = [];
    for (const label of ['Approved', 'Cancelled']) {
      const { code } = await s.phone.createInvite(s.profile, { role: 'contributor', label });
      for (const name of [`${label} A`, `${label} B`]) { // both used the link
        const v = await account(name);
        s.all.push(v);
        await v.acceptInvite(code);
      }
      await s.phone.syncAll();
      requests.push(s.phone.requests().filter((r) => r.label === label));
    }
    const [approved, cancelled] = requests;
    assert.equal(approved.length + cancelled.length, 4);
    await s.phone.syncAll();
    await s.laptop.mergeRemoteKeyring(s.laptop.client(url));
    const { decided: _, ...before } = structuredClone(s.laptop.keyring); // still holds all four
    await s.phone.approveRequest(approved[0].id);
    await s.phone.cancelInvite(cancelled[0].invite);
    assert.deepEqual(s.phone.requests(), [], 'the other reply to the approved invite, and both to the cancelled one');
    for (const merged of [mergeKeyrings(s.phone.keyring, before), mergeKeyrings(before, s.phone.keyring)]) assert.deepEqual(merged.requests, []);
  } finally { for (const v of s.all) v.lock(); }
});

test('an approval made while another device lists the person without saying when is refused as a conflict, and the request stays', async () => {
  const s = await ownerTwoDevices('Tad');
  try {
    const { req } = await requestOnBoth(s, 'Una');
    const { gate, release } = gated();
    const begun = holdNext(crypto.subtle, 'encrypt', gate); // in the laptop's change, after it copied the document
    const approving = s.laptop.approveRequest(req.id);
    await begun;
    // As an app from before `addedIn` lists someone.
    await s.phone.updateMembership(s.profile, (doc) => ({ ...doc, members: [...doc.members, { acct: req.acct, role: 'viewer', signPub: req.signPub, boxPub: req.boxPub, since: Date.now(), writeUntil: 0 }] }));
    await sync(s.laptop);
    release();
    await assert.rejects(approving, (err) => err instanceof MembershipError && err.reason === 'conflict');
    assert.ok(s.laptop.requests().some((r) => r.id === req.id), 'still waiting for approval');
    await s.laptop.approveRequest(req.id); // tried again, as the message says
    assert.equal(memberOf(s.onLaptop.membership, req.acct)?.role, 'contributor');
  } finally { for (const v of s.all) v.lock(); }
});

// A home node that gives another of the profile's nodes' id is not named by it, whichever change names it.
for (const [what, make] of [
  ['making a profile', async (owner, url2) => (await owner.createProfile({ kind: 'person', name: 'Sky' })).membership],
  ['moving the home node', async (owner, url2, give) => {
    give.lie = false;
    const profile = await owner.createProfile({ kind: 'person', name: 'Sky' });
    await sync(owner);
    give.lie = true;
    await owner.addNode(url2, { home: true });
    assert.equal(homeOf(profile.membership), url2);
    return profile.membership;
  }],
]) {
  test(`${what} does not name the home node by an id another of the profile\u2019s nodes gives`, async () => {
    await withSecondNode(async (url2) => {
      const owner = await account('Sky');
      quiet(owner);
      try {
        await owner.addNode(url);
        await owner.addNode(url2);
        const ids = new Map([[url, await owner.nodeId(url)], [url2, await owner.nodeId(url2)]]);
        const give = { lie: true }; // the node to be home gives the other node's id
        const real = owner.nodeId.bind(owner);
        owner.nodeId = async (u) => {
          const home = what === 'making a profile' ? url : url2;
          return give.lie && u === home ? ids.get(home === url ? url2 : url) : real(u);
        };
        const doc = await make(owner, url2, give);
        assert.equal(doc.homeId, undefined, 'not named by id');
      } finally { owner.lock(); }
    });
  });
}
