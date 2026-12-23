// Browser-side safety rules that can be checked without a browser.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { inlineType } from '../web/src/ui/dom.mjs';
import { APP_CSP } from '../node/server.mjs';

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
