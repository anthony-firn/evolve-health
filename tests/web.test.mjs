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

test('the served app carries an exact copy of NOTICE, which holds the MIT notice for the QR encoder', async () => {
  const read = (file) => readFile(new URL(`../${file}`, import.meta.url), 'utf8');
  const notice = await read('NOTICE');
  assert.equal(await read('web/NOTICE.txt'), notice);
  assert.match(notice, /Copyright \(c\) Project Nayuki/);
  assert.match(notice, /Permission is hereby granted/);
});
