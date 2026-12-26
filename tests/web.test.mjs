// Browser-side safety rules that can be checked without a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import vm from 'node:vm';
import { inlineType } from '../web/src/ui/dom.mjs';
import { fmtDate, plural, localDay } from '../web/src/health/model.mjs';
import { fromResources } from '../web/src/health/fhir.mjs';
import { recordingName, VisitRecorder } from '../web/src/ui/recorder.mjs';
import { followUpDate } from '../web/src/health/transcript.mjs';
import { APP_CSP } from '../node/server.mjs';
import { kdfInRange } from '../web/src/lib/kdf.mjs';

test('attachments open in a tab only as types that cannot run script', () => {
  for (const t of ['application/pdf', 'image/png', 'image/jpeg', 'image/webp', 'image/gif', 'text/plain', 'TEXT/PLAIN; charset=utf-8']) assert.ok(inlineType(t), t);
  for (const t of ['text/html', 'image/svg+xml', 'application/xhtml+xml', 'text/xml', 'application/xml', 'text/javascript', 'application/octet-stream', 'image/png, text/html', '', undefined]) {
    assert.equal(inlineType(t), null, String(t));
  }
});

test('both pages carry the server policy as a meta tag, ahead of any script or stylesheet', async () => {
  const expected = APP_CSP.split('; ').filter((d) => !d.startsWith('frame-ancestors')).join('; '); // header-only directive
  for (const page of ['web/index.html', 'web/share/index.html']) {
    const html = await readFile(new URL(`../${page}`, import.meta.url), 'utf8');
    const meta = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html);
    assert.equal(meta?.[1], expected, page);
    assert.ok(html.indexOf(meta[0]) < html.search(/<(script|link)\b/), page);
  }
});

test('the service worker clears only its own old caches (Cache Storage is shared by the whole origin)', async () => {
  const listeners = {}, deleted = [];
  const names = ['evolve-health-v0', 'evolve-health-v1', 'grid-v3', 'model-weights', 'evolve-healthy-notes'];
  vm.runInNewContext(await readFile(new URL('../web/sw.js', import.meta.url), 'utf8'), {
    URL,
    location: new URL('https://example.test/play/evolve-health/sw.js'),
    caches: { keys: async () => names, delete: async (name) => { deleted.push(name); return true; } },
    self: { registration: { scope: 'https://example.test/play/evolve-health/' }, clients: { claim: async () => {} }, skipWaiting() {}, addEventListener: (type, fn) => { listeners[type] = fn; } },
  });
  let activated;
  listeners.activate({ waitUntil: (p) => { activated = p; } });
  await activated;
  assert.deepEqual(deleted, ['evolve-health-v0']);
});

test('the 5-try PIN limit is described as a promise of the node, not of the link', async () => {
  for (const file of ['web/src/ui/views/share.mjs', 'SECURITY.md', 'README.md']) {
    const text = await readFile(new URL(`../${file}`, import.meta.url), 'utf8');
    const claims = text.split(/(?<=[.;|])\s/).filter((s) => /\b5 (wrong )?tries\b/.test(s));
    assert.ok(claims.length, file);
    for (const claim of claims) assert.match(claim, /node you trust/, `${file}: ${claim}`);
  }
});

test('the docs state the key-stretching bounds the app keeps to, qualify rollback protection, and list no invite gap since fixed', async () => {
  const read = (file) => readFile(new URL(`../${file}`, import.meta.url), 'utf8');
  const [security, readme] = [await read('SECURITY.md'), await read('README.md')];
  const at = (k) => kdfInRange({ alg: 'argon2id', salt: 'A'.repeat(22), ...k });
  assert.deepEqual([at({ m: 262144, t: 10, p: 4 }), at({ m: 8, t: 1, p: 1 }), at({ m: 262145, t: 1, p: 1 }), at({ m: 32, t: 11, p: 4 }), at({ m: 40, t: 1, p: 5 })], [true, true, false, false, false]);
  assert.match(security, /1 to 4 lanes, 1 to 10 passes and 8 KiB per lane up to 256 MiB/);
  for (const [file, text] of [['SECURITY.md', security], ['README.md', readme]]) {
    for (const claim of text.split(/(?<=[.;|])\s/).filter((s) => /roll(ed)? (membership )?back|rollback/.test(s))) assert.match(claim, /keyring/, `${file}: ${claim}`);
  }
  assert.doesNotMatch(security, /cancelled invite can come back/, 'a keyring merge keeps decided invites decided (core tests)');
});

test('the served app carries an exact copy of NOTICE, which holds the notices for the QR encoder and the Argon2 and ML-KEM module', async () => {
  const read = (file) => readFile(new URL(`../${file}`, import.meta.url), 'utf8');
  const notice = await read('NOTICE');
  assert.equal(await read('web/NOTICE.txt'), notice);
  assert.match(notice, /Copyright \(c\) Project Nayuki/);
  assert.match(notice, /Permission is hereby granted/);
  // the QR encoder carries the notice itself too, so a copy of the file alone keeps it
  assert.match(await read('web/src/lib/qr.mjs'), /^\/\/ Derived from Project Nayuki's[\s\S]*?\/\/ Copyright \(c\) Project Nayuki\. \(MIT License\)\n\/\/ https:\/\/www\.nayuki\.io\/page\/qr-code-generator-library\n\/\/\n\/\/ Permission is hereby granted[\s\S]*?\/\/   Software\.\n/);
  // Every locked crate is named with its version, except the module itself, cpufeatures (x86 only)
  // and its libc (aarch64 and loongarch64 only), version_check, which runs at build time only, and the
  // crates no build compiles, which are vendored as their manifest alone (THIRD_PARTY.json).
  const skip = ['evolve-health-argon2', 'cpufeatures', 'libc', 'version_check'];
  const manifestOnly = new Set(JSON.parse(await read('THIRD_PARTY.json')).items.filter((r) => r.vendored === 'manifest only').map((r) => `${r.name} ${r.version}`));
  const crates = [...(await read('crates/argon2-wasm/Cargo.lock')).matchAll(/name = "([^"]+)"\nversion = "([^"]+)"/g)]
    .filter(([, name]) => !skip.includes(name)).map(([, name, version]) => `${name} ${version}`).filter((c) => !manifestOnly.has(c));
  assert.equal(crates.length, 19, `Cargo.lock lists ${crates.length} crates to credit (${crates.join(', ')}): update NOTICE, web/NOTICE.txt and this count, and check each licence file`);
  for (const file of ['NOTICE', 'web/NOTICE.txt']) {
    const text = await read(file);
    for (const crate of crates) assert.ok(text.includes(crate), `${file}: ${crate}`);
    assert.match(text, /Copyright \(c\) 2021-2024 The RustCrypto Project Developers/, file);
    assert.match(text, /Apache License 2\.0, for the libcrux crates \(Copyright CE Labs/, file);
    assert.match(text, /used here under the MIT License/, file);
    assert.match(text, /Copyright \(c\) 2016-2024 Isis Agora Lovecruft\. All rights reserved\./, file);
    assert.match(text, /Redistribution and use in source and binary forms/, file);
  }
});

test('every date the interface shows goes through fmtDate, and counts are written "1 record", "2 records"', async () => {
  const ui = new URL('../web/src/ui/', import.meta.url);
  for (const file of (await readdir(ui, { recursive: true })).filter((f) => f.endsWith('.mjs'))) {
    assert.doesNotMatch(await readFile(new URL(file, ui), 'utf8'), /\.toLocale(Date)?String\(/, file);
  }
  const at = new Date(2027, 0, 25, 9, 30).getTime();
  assert.equal(fmtDate(at), fmtDate('2027-01-25'));
  assert.equal(fmtDate(new Date(at).toISOString()), fmtDate('2027-01-25'));
  assert.ok(fmtDate(at, true).startsWith(fmtDate('2027-01-25')) && fmtDate(at, true).includes('9:30'), fmtDate(at, true));
  assert.equal(fmtDate('2027-01-25', true), fmtDate('2027-01-25'), 'a day has no time to show');
  assert.equal(plural(1, 'record'), '1 record');
  assert.equal(plural(0, 'record'), '0 records');
  assert.equal(plural(2, 'file'), '2 files');
  assert.equal(plural(3, 'entry', 'entries'), '3 entries');
});

test('"today", a follow-up and a recording\'s file name use the day where the person is, and a month or a year from an import is shown as given, in any time zone', () => {
  const zone = process.env.TZ;
  const month = (y, m) => new Date(y, m - 1, 15).toLocaleDateString(undefined, { year: 'numeric', month: 'short' });
  try {
    // 05:30 UTC on Dec 26 is the evening of Dec 25 in Los Angeles and the evening of Dec 26 in Auckland
    for (const [tz, day] of [['America/Los_Angeles', '2026-12-25'], ['Pacific/Auckland', '2026-12-26']]) {
      process.env.TZ = tz;
      assert.equal(localDay(new Date('2026-12-26T05:30:00Z')), day, tz);
      assert.equal(recordingName('audio/webm', new Date('2026-12-26T05:30:00Z')), `appointment-${day}.webm`, tz);
      assert.equal(recordingName('audio/mp4', new Date('2026-12-26T05:30:00Z')), `appointment-${day}.m4a`, tz);
      // a follow-up counts from the appointment's day where the person is; a date without a time is that day
      assert.equal(followUpDate('see you in 2 weeks', new Date('2026-12-26T05:30:00Z')), day === '2026-12-25' ? '2027-01-08' : '2027-01-09', tz);
      assert.equal(followUpDate('come back in a month', '2026-12-20T18:30'), '2027-01-20', tz);
      assert.equal(followUpDate('come back in a month', '2026-12-20'), '2027-01-20', tz);
      assert.equal(followUpDate('come back in a month', '2019-03'), '2019-04-01', tz);
      assert.equal(followUpDate('see you in 2 weeks', '2019'), '2019-01-15', tz);
      assert.equal(fmtDate('2019-03'), month(2019, 3), tz);
      assert.equal(fmtDate('2019-01'), month(2019, 1), tz);
      assert.equal(fmtDate('2019'), '2019', tz);
      assert.equal(fmtDate('2019-03-01'), new Date(2019, 2, 1).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }), tz);
      const { records } = fromResources([
        { resourceType: 'Condition', code: { text: 'Asthma' }, onsetDateTime: '2019-03' },
        { resourceType: 'Encounter', status: 'finished', period: { start: '2019' } },
      ], { type: 'fhir' });
      assert.equal(records.find((r) => r.kind === 'condition').data.onset, '2019-03', tz);
      assert.equal(records.find((r) => r.kind === 'visit').data.date, '2019', tz);
      assert.equal(fmtDate(records.find((r) => r.kind === 'visit').data.date, true), '2019', tz);
    }
  } finally {
    if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone;
  }
});

test('stopping a recording that ended on its own, never says it stopped, or fails, keeps what it has and frees the microphone', { timeout: 10000 }, async (t) => {
  globalThis.cancelAnimationFrame ??= () => {};
  const make = (recorder) => {
    const rec = new VisitRecorder();
    const track = { stopped: false, stop() { this.stopped = true; } };
    Object.assign(rec, { recorder, stream: { getTracks: () => [track] }, type: 'audio/webm', chunks: [new Blob([new Uint8Array([1, 2, 3])])], state: 'recording', startedAt: performance.now() });
    return { rec, track };
  };
  const ended = make({ state: 'inactive', stop() { throw new Error('The recorder is not recording'); } }); // and no onstop comes
  assert.deepEqual([...(await ended.rec.stop()).bytes], [1, 2, 3]);
  assert.ok(ended.track.stopped);
  assert.equal(ended.rec.state, 'idle');
  const failing = make({ state: 'recording', stop() { throw new Error('boom'); } });
  await assert.rejects(failing.rec.stop(), /boom/);
  assert.ok(failing.track.stopped);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const silent = make({ state: 'recording', stop() {} });
  const stopped = silent.rec.stop();
  t.mock.timers.tick(5000);
  assert.deepEqual([...(await stopped).bytes], [1, 2, 3]);
  assert.ok(silent.track.stopped);
});
