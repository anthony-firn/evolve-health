import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { encodeQr } from '../web/src/lib/qr.mjs';

const samples = [
  'hi',
  'https://www.evolvetech.dev/play/evolve-health/share/#n.4fLq2M3cQ0aZ9yXw1bVt6A.Zk3pQ8rT2sV9wX1yA4bC6d.https%3A%2F%2Fnode.example.org',
  'x'.repeat(300),
  'Z'.repeat(1200),
  'é'.repeat(700),
];
// Recorded from the qrcode npm package; tests/qr-vectors.json says how.
const { cases } = JSON.parse(readFileSync(new URL('./qr-vectors.json', import.meta.url), 'utf8'));

test('matrices match the recorded qrcode package matrices for every mask and error level', () => {
  assert.equal(cases.length, samples.length * 4 * 4);
  for (const c of cases) {
    const text = samples[c.sample];
    const label = `sample ${c.sample} ${c.ecl} mask ${c.mask}`;
    if (c.tooLarge) {
      assert.throws(() => encodeQr(text, { ecl: c.ecl, mask: c.mask }), /Too much data/, label);
      continue;
    }
    const mine = encodeQr(text, { ecl: c.ecl, mask: c.mask });
    assert.equal(mine.version, c.version, label);
    assert.equal(mine.size, c.size, label);
    const rows = mine.modules.map((row) => row.map((m) => (m ? '1' : '0')).join('')).join('\n');
    assert.equal(createHash('sha256').update(rows).digest('hex'), c.sha256, label);
  }
});

test('automatic mask selection produces a valid symbol', () => {
  const q = encodeQr('evolve health', { ecl: 'M' });
  assert.ok(q.mask >= 0 && q.mask < 8);
  assert.equal(q.size, 21);
});
