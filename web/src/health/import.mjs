// One entry point for everything people bring in: FHIR files, SMART Health Cards, C-CDA,
// portal ZIP downloads, PDFs and photos.
import { fromUtf8 } from '../lib/bytes.mjs';
import { resourcesFrom, fromResources } from './fhir.mjs';
import { looksLikeShc, jwsList, decodeCard } from './shc.mjs';
import { looksLikeCcda, fromCcda } from './ccda.mjs';
import { isZip, readZip } from './zip.mjs';
import { readRecord, TEXT_LIMIT } from './model.mjs';

const DOC_TYPES = /^(application\/pdf|image\/)/;
const SHORTENED = `Text past the first ${TEXT_LIMIT.toLocaleString('en-US')} characters of a field`;
const LEFT_OUT = 'Values other than text where text belongs';
/**
 * The entry as a profile stores it (see readRecord): text over the limit is shortened and any other value
 * no view could show is left out, so the entry itself is kept. What was cut is counted in `skipped`.
 */
function fit(kind, data, skipped) {
  const out = JSON.parse(JSON.stringify(data));
  for (let { bad } = readRecord(kind, out); bad; ({ bad } = readRecord(kind, out))) {
    if (!Object.hasOwn(out, bad)) return null;
    const long = typeof out[bad] === 'string' && out[bad].length > TEXT_LIMIT;
    if (long) out[bad] = out[bad].slice(0, TEXT_LIMIT); else delete out[bad];
    skipped[long ? SHORTENED : LEFT_OUT] = (skipped[long ? SHORTENED : LEFT_OUT] || 0) + 1;
  }
  return readRecord(kind, out).data;
}
const guessType = (name) => ({ pdf: 'application/pdf', jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', heic: 'image/heic', webp: 'image/webp', gif: 'image/gif', txt: 'text/plain', xml: 'text/xml', json: 'application/json' }[name.split('.').pop().toLowerCase()] || 'application/octet-stream');

/**
 * `budget` is shared by archives inside archives: two levels are opened, and the entry and byte limits
 * count across all of them.
 * @returns {Promise<{profile: object, records: Array<{kind, data, file?}>, skipped: object, cards: Array, notes: string[]}>}
 */
export async function importFile({ name, type, bytes }, budget = { depth: 0, entries: 500, bytes: 200 * 1024 * 1024 }) {
  type = type || guessType(name);
  const result = { profile: {}, records: [], skipped: {}, cards: [], notes: [] };
  const merge = (r) => {
    Object.assign(result.profile, fit('profile', Object.fromEntries(Object.entries(r.profile || {}).filter(([, v]) => v)), result.skipped));
    for (const x of r.records) { const data = fit(x.kind, x.data, result.skipped); if (data) result.records.push({ ...x, data }); }
    for (const [k, v] of Object.entries(r.skipped || {})) result.skipped[k] = (result.skipped[k] || 0) + v;
  };
  const source = (extra = {}) => ({ type: extra.type || 'file', name, at: new Date().toISOString().slice(0, 10), ...extra });

  if (isZip(bytes)) {
    if (budget.depth >= 2) { result.notes.push(`${name}: not opened (an archive inside an archive inside an archive)`); return result; }
    const entries = await readZip(bytes, { maxEntries: budget.entries, maxBytes: budget.bytes });
    budget.entries -= entries.length;
    budget.bytes -= entries.reduce((n, e) => n + e.bytes.length, 0);
    budget.depth++;
    try {
      for (const entry of entries) {
        if (/(^|\/)(__MACOSX|\.)/.test(entry.name) || /\.(xsl|css|htm|html)$/i.test(entry.name)) continue;
        const inner = await importFile({ name: entry.name.split('/').pop(), type: guessType(entry.name), bytes: entry.bytes }, budget);
        merge(inner);
        result.cards.push(...inner.cards);
        result.notes.push(...inner.notes);
      }
    } finally { budget.depth--; }
    return result;
  }
  if (DOC_TYPES.test(type)) {
    result.records.push({ kind: 'document', data: { title: name.replace(/\.[^.]+$/, ''), type: type.startsWith('image/') ? 'X-ray or scan image' : 'Other', date: new Date().toISOString().slice(0, 10), source: source() }, file: { bytes, type, name } });
    return result;
  }
  const text = fromUtf8(bytes).replace(/^﻿/, '');
  if (looksLikeShc(text)) {
    for (const jws of jwsList(text)) {
      const card = await decodeCard(jws);
      result.cards.push(card);
      merge(fromResources(card.resources, source({ type: 'smart-health-card', issuer: card.issuer, issuedAt: card.issuedAt, verified: false })));
    }
    return result;
  }
  if (looksLikeCcda(text)) {
    merge(fromCcda(text, source({ type: 'ccda' })));
    result.records.push({ kind: 'document', data: { title: `Original record: ${name}`, type: 'Visit summary', date: new Date().toISOString().slice(0, 10), source: source({ type: 'ccda' }) }, file: { bytes, type: 'text/xml', name } });
    return result;
  }
  if (/^\s*[[{]/.test(text)) {
    merge(fromResources(resourcesFrom(text), source({ type: 'fhir' })));
    return result;
  }
  throw new Error(`${name}: not a format Evolve Health can read (FHIR JSON, SMART Health Card, C-CDA XML, ZIP, PDF or image)`);
}

/** Records already in the profile with the same kind, title and date are skipped. */
export function dedupe(space, records, titleOf, dateOf) {
  const key = (kind, data) => `${kind}|${(titleOf({ kind, data }) || '').toLowerCase()}|${dateOf({ kind, data }) || ''}`;
  const have = new Set(space.list().map((r) => key(r.kind, r.data)));
  const fresh = [];
  let dupes = 0;
  for (const r of records) {
    const k = key(r.kind, r.data);
    if (have.has(k)) { dupes++; continue; }
    have.add(k);
    fresh.push(r);
  }
  return { fresh, dupes };
}
