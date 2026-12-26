// Importers, share packages, transcripts and presets.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { importFile, dedupe } from '../web/src/health/import.mjs';
import { decodeCard, verifyCard, deflateRaw, inflateRaw } from '../web/src/health/shc.mjs';
import { readZip } from '../web/src/health/zip.mjs';
import { parseXml } from '../web/src/health/xml.mjs';
import { parseTranscript, highlights, followUpDate, transcriptText, fmtClock, HIGHLIGHT_LIMIT } from '../web/src/health/transcript.mjs';
import { PRESETS, presetById, proposal } from '../web/src/health/presets.mjs';
import { SENSITIVE, SENSITIVE_TERMS, suggestSensitive, sensitiveMatches, sensitiveWords, unaskedSensitive, recordTitle, recordDate, readRecord } from '../web/src/health/model.mjs';
import { fromResources, toBundle } from '../web/src/health/fhir.mjs';
import { fromCcda } from '../web/src/health/ccda.mjs';
import { sealShare, openShare, shareUrl, parseShareUrl, shareCode, parseShareCode, cleanRecord, PinRequired } from '../web/src/share/package.mjs';
import { b64url, utf8, concat } from '../web/src/lib/bytes.mjs';

const subtle = globalThis.crypto.subtle;

async function makeCard(bundle, iss = 'https://issuer.example') {
  const pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await subtle.exportKey('jwk', pair.publicKey);
  const kid = 'test-key';
  const header = b64url(utf8(JSON.stringify({ zip: 'DEF', alg: 'ES256', kid })));
  const payload = b64url(await deflateRaw(utf8(JSON.stringify({ iss, nbf: 1700000000, vc: { type: ['https://smarthealth.cards#health-card'], credentialSubject: { fhirVersion: '4.0.1', fhirBundle: bundle } } }))));
  const sig = b64url(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, utf8(`${header}.${payload}`))));
  const jws = `${header}.${payload}.${sig}`;
  const fetchImpl = async (url) => ({ ok: url === `${iss}/.well-known/jwks.json`, json: async () => ({ keys: [{ ...jwk, kid, use: 'sig', alg: 'ES256' }] }) });
  return { jws, fetchImpl };
}

const shcBundle = {
  resourceType: 'Bundle', type: 'collection', entry: [
    { fullUrl: 'resource:0', resource: { resourceType: 'Patient', name: [{ family: 'Anyperson', given: ['Sam'] }], birthDate: '1980-02-02' } },
    { fullUrl: 'resource:1', resource: { resourceType: 'Immunization', status: 'completed', vaccineCode: { coding: [{ system: 'http://hl7.org/fhir/sid/cvx', code: '208' }] }, patient: { reference: 'resource:0' }, occurrenceDateTime: '2021-04-01', lotNumber: 'EW0182' } },
  ],
};

test('SMART Health Card: file, numeric QR text, signature check and tamper detection', async () => {
  const { jws, fetchImpl } = await makeCard(shcBundle);
  const file = await importFile({ name: 'card.smart-health-card', bytes: utf8(JSON.stringify({ verifiableCredential: [jws] })) });
  assert.equal(file.profile.name, 'Sam Anyperson');
  assert.equal(file.records[0].data.vaccine, 'COVID-19 (Pfizer-BioNTech)');
  assert.equal(file.records[0].data.lot, 'EW0182');
  assert.equal(await verifyCard(file.cards[0], fetchImpl), true);
  const numeric = `shc:/${[...jws].map((c) => String(c.charCodeAt(0) - 45).padStart(2, '0')).join('')}`;
  const qr = await importFile({ name: 'qr.txt', bytes: utf8(numeric) });
  assert.equal(qr.records.length, 1);
  const parts = jws.split('.');
  const forged = await decodeCard(jws);
  forged.jws = `${parts[0]}.${parts[1].slice(0, -3)}AAA.${parts[2]}`;
  assert.equal(await verifyCard(forged, fetchImpl), false);
  assert.equal(await verifyCard({ ...file.cards[0], issuer: 'http://insecure.example' }, fetchImpl), false);
});

const CCDA = `<?xml version="1.0"?>
<!DOCTYPE ClinicalDocument [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<ClinicalDocument xmlns="urn:hl7-org:v3" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
 <recordTarget><patientRole><patient><name><given>Ana</given><family>Lopez</family></name><administrativeGenderCode code="F"/><birthTime value="19700304"/></patient></patientRole></recordTarget>
 <component><structuredBody>
  <component><section><code code="48765-2"/><text><content ID="r1">Hives &amp; itching</content></text>
   <entry><act><entryRelationship><observation><value xsi:type="CD" code="419199007"/><effectiveTime><low value="20100101"/></effectiveTime>
    <participant><participantRole><playingEntity><code code="7980" codeSystem="2.16.840.1.113883.6.88" displayName="Penicillin G"/></playingEntity></participantRole></participant>
    <entryRelationship><observation><templateId root="2.16.840.1.113883.10.20.22.4.9"/><value xsi:type="CD"><originalText><reference value="#r1"/></originalText></value></observation></entryRelationship>
   </observation></entryRelationship></act></entry>
   <entry><act><entryRelationship><observation negationInd="true"><value xsi:type="CD" code="419199007"/>
    <participant><participantRole><playingEntity><code code="105590001" displayName="Substance"/></playingEntity></participantRole></participant></observation></entryRelationship></act></entry>
  </section></component>
  <component><section><code code="10160-0"/>
   <entry><substanceAdministration><effectiveTime xsi:type="IVL_TS"><low value="20200105"/></effectiveTime><doseQuantity value="10" unit="mg"/>
    <consumable><manufacturedProduct><manufacturedMaterial><code code="29046" displayName="lisinopril 10 MG Oral Tablet" codeSystem="2.16.840.1.113883.6.88"/></manufacturedMaterial></manufacturedProduct></consumable></substanceAdministration></entry>
  </section></component>
  <component><section nullFlavor="NI"><code code="11450-4"/></section></component>
  <component><section><code code="30954-2"/>
   <entry><organizer><component><observation><code code="4548-4" displayName="Hemoglobin A1c"/><effectiveTime value="20240301"/><value xsi:type="PQ" value="6.1" unit="%"/><interpretationCode code="H"/></observation></component>
    <component><observation><code code="804-5" displayName="Leukocytes"/><value xsi:type="PQ" nullFlavor="NA"/></observation></component></organizer></entry>
  </section></component>
  <component><section><code code="8716-3"/>
   <entry><organizer><effectiveTime value="20240301"/>
    <component><observation><code code="8480-6"/><value xsi:type="PQ" value="128" unit="mm[Hg]"/></observation></component>
    <component><observation><code code="8462-4"/><value xsi:type="PQ" value="82" unit="mm[Hg]"/></observation></component>
    <component><observation><code code="29463-7"/><value xsi:type="PQ" value="70" unit="kg"/></observation></component></organizer></entry>
  </section></component>
  <component><section><code code="46240-8"/><entry><encounter><code code="99213" displayName="Office or other outpatient visit for the evaluation and management of an established patient"/><effectiveTime><low value="202403011030"/></effectiveTime></encounter></entry></section></component>
 </structuredBody></component>
</ClinicalDocument>`;

test('C-CDA: sections, narrative references, negation, no-value results and no DTD expansion', async () => {
  const r = await importFile({ name: 'summary.xml', bytes: utf8(CCDA) });
  assert.deepEqual(r.profile, { name: 'Ana Lopez', birthDate: '1970-03-04', sex: 'female' });
  const by = (k) => r.records.filter((x) => x.kind === k).map((x) => x.data);
  assert.deepEqual(by('allergy').map((a) => [a.substance, a.reaction, a.category]), [['Penicillin G', 'Hives & itching', 'medication']]);
  assert.equal(by('medication')[0].dose, '10 mg');
  assert.equal(by('condition').length, 0);
  assert.deepEqual(by('result').map((x) => [x.test, x.value, x.flag]), [['Hemoglobin A1c', '6.1', 'high']]);
  assert.deepEqual(by('vital').map((v) => v.type).sort(), ['blood-pressure', 'weight']);
  assert.equal(by('vital').find((v) => v.type === 'blood-pressure').value2, 82);
  assert.deepEqual(by('visit').map((v) => [v.type, v.date]), [['Office visit', '2024-03-01T10:30']]);
  assert.equal(by('document').length, 1, 'the original file is kept');
  assert.ok(!JSON.stringify(r).includes('root:'), 'external entity was not expanded');
  assert.throws(() => parseXml('<a><b></a>'), /Mismatched/);
});

test('imports keep every entry: text past the limit is shortened, values that are not text are left out, and both are counted', async () => {
  const entry = (resource) => ({ resource });
  const bundle = { resourceType: 'Bundle', type: 'collection', entry: [
    entry({ resourceType: 'Patient', name: [{ text: { class: 'x' } }], birthDate: '1980-02-02' }),
    entry({ resourceType: 'AllergyIntolerance', code: { text: 'Peanuts' }, reaction: [{ severity: 'mild' }] }),
    entry({ resourceType: 'AllergyIntolerance', code: { text: { class: 'x' } }, reaction: [{ severity: 'severe' }] }),
    entry({ resourceType: 'AllergyIntolerance', code: { text: 'Dust' }, reaction: [{ severity: 'apocalyptic' }] }),
    entry({ resourceType: 'Observation', status: 'final', code: { text: 'Pathology' }, valueString: 'x'.repeat(1000005), effectiveDateTime: '2025-03-01' }),
    entry({ resourceType: 'Immunization', status: 'completed', vaccineCode: { text: 'Flu' }, occurrenceDateTime: '2021-04-01', lotNumber: 448812, protocolApplied: [{ doseNumberPositiveInt: 2 }] }),
  ] };
  const r = await importFile({ name: 'export.json', bytes: utf8(JSON.stringify(bundle)) });
  assert.deepEqual(r.records.map(recordTitle).sort(), ['Dust', 'Flu', 'Pathology', 'Peanuts', 'allergy']);
  const by = (title) => r.records.find((x) => recordTitle(x) === title).data;
  assert.equal(by('Pathology').value.length, 1000000);
  assert.equal(by('allergy').severity, 'severe');
  assert.equal(by('Dust').severity, 'apocalyptic');
  assert.deepEqual([by('Flu').lot, by('Flu').dose], ['448812', 2], 'a number where text goes becomes text');
  assert.deepEqual(r.skipped, { 'Values other than text where text belongs': 2, 'Text past the first 1,000,000 characters of a field': 1 });
  assert.deepEqual(r.profile, { birthDate: '1980-02-02' });
});

test('what the importers and the transcript reader produce can be read as stored: odd portal values, C-CDA, any transcript', () => {
  const unread = [];
  const check = (label, kind, data) => { const { bad } = readRecord(kind, JSON.parse(JSON.stringify(data))); if (bad) unread.push(`${label}: ${kind}.${bad}`); };
  const long = (n) => 'Final diagnosis: benign. '.repeat(Math.ceil(n / 25)).slice(0, n);
  const L = 'http://loinc.org';
  const fhir = fromResources([
    { resourceType: 'Patient', name: [{ given: ['A'], family: 'B' }], birthDate: 19800102, gender: 'unknown' },
    { resourceType: 'Observation', status: 'final', category: [{ coding: [{ code: 'laboratory' }] }], code: { text: 'Surgical pathology report' }, valueString: long(15000) },
    { resourceType: 'Observation', status: 'final', category: [{ coding: [{ code: 'vital-signs' }] }], code: { coding: [{ system: L, code: '29463-7' }] }, valueQuantity: { value: '72.5', unit: 'kg' } },
    { resourceType: 'Observation', status: 'final', category: [{ coding: [{ code: 'vital-signs' }] }], code: { coding: [{ system: L, code: '85354-9' }] }, component: [{ code: { coding: [{ system: L, code: '8480-6' }] }, valueQuantity: { value: '120' } }, { code: { coding: [{ system: L, code: '8462-4' }] }, valueQuantity: { value: '80' } }] },
    { resourceType: 'Observation', status: 'final', code: { text: 'Culture' }, valueCodeableConcept: { coding: [{ system: 'http://snomed.info/sct', code: 260385009, display: 'Negative' }] } },
    { resourceType: 'Immunization', status: 'completed', vaccineCode: { text: 'Flu' }, occurrenceDateTime: '2025-10-01', lotNumber: 12345, protocolApplied: [{ doseNumberString: '2 of 2' }] },
    { resourceType: 'AllergyIntolerance', code: { text: 'Peanut' }, reaction: [{ severity: 'Severe' }] },
    { resourceType: 'AllergyIntolerance', code: { text: 'Bee' }, reaction: [{ severity: 'life-threatening' }] },
    { resourceType: 'Condition', code: { text: 'Asthma', coding: [{ system: 'http://snomed.info/sct', version: '2024', code: 195967001, userSelected: true }] }, note: [{ text: long(20000) }] },
    { resourceType: 'MedicationRequest', status: 'active', medicationCodeableConcept: { text: 'Prednisone taper' }, dosageInstruction: [{ text: long(12000) }] },
    { resourceType: 'Encounter', status: 'finished', type: [{ text: 'Hospital Encounter' }], period: { start: '2025-03-01' }, reasonCode: [{ text: long(11000) }] },
    { resourceType: 'DocumentReference', status: 'current', description: long(11000), date: '2025-03-01T10:00:00Z', content: [{ attachment: { contentType: 'text/plain', data: 'aGVsbG8=' } }] },
    { resourceType: 'Practitioner', name: [{ family: 'Lee' }], telecom: [{ system: 'phone', value: 5550100142 }] },
    { resourceType: 'Coverage', status: 'active', payor: [{ display: 'Plan' }], subscriberId: 123456789 },
    { resourceType: 'FamilyMemberHistory', status: 'completed', relationship: { text: 'Mother' }, condition: [{ code: { text: 'Diabetes' }, onsetAge: { value: 52 } }, { code: { text: 'Stroke' }, onsetAge: { value: '70' } }] },
    { resourceType: 'VisionPrescription', status: 'active', dateWritten: '2025-01-01', lensSpecification: [{ eye: 'right', sphere: -1.25, cylinder: -0.5, axis: 180, add: 2 }] },
  ], { type: 'fhir', name: 'x.json', at: '2026-12-19' });
  assert.ok(fhir.records.length >= 15, fhir.records.length);
  for (const x of fhir.records) check('FHIR', x.kind, x.data);
  check('FHIR', 'profile', { kind: 'person', ...fhir.profile });
  const ccda = fromCcda(CCDA, { type: 'ccda', name: 'summary.xml', at: '2026-12-19' });
  for (const x of ccda.records) check('C-CDA', x.kind, x.data);
  check('C-CDA', 'profile', { kind: 'person', ...ccda.profile });
  for (const text of [
    'WEBVTT\n\n00:01.000 --> 00:02.000\n<v Dr. Lee>Take one a day.',
    '1\n00:00:01,000 --> 00:00:02,000\nDr. Lee: Take one a day.\n',
    '[00:01] Dr. Lee: hello\nplain line',
    JSON.stringify({ segments: [{ start: 0, text: 'Hi', speaker: { id: 1, name: 'A' } }, { start: '1.5', text: 'Yo', speaker: 0 }, { start: 'soon', text: 'Ok', speaker: ['A'] }] }),
    'word '.repeat(240000), // one line over 1,000,000 characters
    Array.from({ length: 120000 }, (_, i) => `line ${i}`).join('\n'),
  ]) check('transcript', 'visit', { date: '2026-01-01T09:00', transcript: parseTranscript(text).map((x) => ({ ...x, rec: 0 })) });
  assert.deepEqual(unread, []);
});

test('a transcript line needs its text, and a speaker that is not text is dropped; what is read as stored can be shown, shared and exported', () => {
  const visit = (transcript) => readRecord('visit', JSON.parse(JSON.stringify({ date: '2026-01-01T09:00', transcript })));
  for (const line of [{ t: 1, text: null }, { t: 1 }, { t: 1, text: { a: 1 } }, { text: ['x'] }]) {
    assert.equal(visit([line]).bad, 'transcript', JSON.stringify(line));
  }
  const { data, bad } = visit([
    { t: 'abc', rec: 'constructor', text: 'Take 5 mg daily.', speaker: 7 }, { t: null, text: 12, speaker: null }, { t: 3, text: '' },
    { t: 4, text: 'Call us right away if you see bleeding.', speaker: { toString: 1 } }, { text: 'Hi', speaker: ['A'] }, { text: 'Come back in two weeks.', speaker: { id: 1, name: 'A' } },
  ]);
  assert.equal(bad, null);
  assert.deepEqual(data.transcript.map((s) => [s.speaker, s.text]), [['7', 'Take 5 mg daily.'], [null, '12'], [undefined, ''], [null, 'Call us right away if you see bleeding.'], [null, 'Hi'], [null, 'Come back in two weeks.']]);
  assert.deepEqual(highlights(data.transcript).map((x) => x.type), ['medication', 'warning', 'followup']);
  const text = transcriptText(data.transcript); // shares and exports
  assert.match(text, /7: Take 5 mg daily\./);
  for (const s of data.transcript) fmtClock(s.t); // the visit page shows each line's time
  const bundle = toBundle({ profile: { name: 'A' }, kind: 'person', records: [{ rid: 'r', kind: 'visit', data }], files: new Map([['r#transcript', { text }]]) });
  assert.ok(bundle.entry.some((e) => e.resource.resourceType === 'DocumentReference'));
  // What the transcript reader writes keeps a speaker only when it is text or a number.
  assert.deepEqual(parseTranscript(JSON.stringify({ segments: [{ start: 0, text: 'Hi', speaker: { id: 1 } }, { start: 1, text: 'Yo', speaker: 'B' }] })).map((s) => s.speaker), [undefined, 'B']);
});

/** A deflated ZIP of `[name, bytes]` pairs; `declared` overrides the size the directory states. */
async function makeZip(list, declared) {
  const entry = async (name, data) => {
    const comp = await deflateRaw(data);
    const n = utf8(name);
    const local = new Uint8Array(30 + n.length); const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true); lv.setUint16(8, 8, true); lv.setUint32(18, comp.length, true); lv.setUint32(22, data.length, true); lv.setUint16(26, n.length, true); local.set(n, 30);
    return { name: n, local, comp, size: declared ?? data.length };
  };
  const files = await Promise.all(list.map(([name, data]) => entry(name, data)));
  const parts = []; const central = []; let offset = 0;
  for (const f of files) {
    parts.push(f.local, f.comp);
    const c = new Uint8Array(46 + f.name.length); const cv = new DataView(c.buffer);
    cv.setUint32(0, 0x02014b50, true); cv.setUint16(10, 8, true); cv.setUint32(20, f.comp.length, true); cv.setUint32(24, f.size, true); cv.setUint16(28, f.name.length, true); cv.setUint32(42, offset, true); c.set(f.name, 46);
    central.push(c); offset += f.local.length + f.comp.length;
  }
  const cd = concat(...central);
  const end = new Uint8Array(22); const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true); ev.setUint16(8, files.length, true); ev.setUint16(10, files.length, true); ev.setUint32(12, cd.length, true); ev.setUint32(16, offset, true);
  return concat(...parts, cd, end);
}

test('ZIP archives (portal downloads) are read entry by entry', async () => {
  const zip = await makeZip([['IHE_XDM/SUBSET01/DOC0001.XML', utf8(CCDA)], ['IHE_XDM/SUBSET01/STYLE.XSL', utf8('<xsl/>')]]);
  assert.equal((await readZip(zip)).length, 2);
  const r = await importFile({ name: 'record.zip', bytes: zip });
  assert.equal(r.profile.name, 'Ana Lopez');
  assert.ok(r.records.some((x) => x.kind === 'medication'));
});

test('decompression is capped: ZIP entries, nested archives, health cards and share packages', async () => {
  // The audit's proof: an entry that declares 10 bytes and inflates to 20 MiB.
  await assert.rejects(readZip(await makeZip([['a.xml', new Uint8Array(20 * 1024 * 1024)]], 10), { maxBytes: 1000 }), /too large/);
  await assert.rejects(inflateRaw(await deflateRaw(new Uint8Array(5000)), 1000), /too large/);
  // Archives are opened two levels deep and no further (a ZIP can contain itself).
  let zip = await makeZip([['patient.json', utf8(JSON.stringify(shcBundle))]]);
  zip = await makeZip([['inner.zip', zip]]);
  assert.equal((await importFile({ name: 'outer.zip', bytes: zip })).profile.name, 'Sam Anyperson');
  zip = await makeZip([['deeper.zip', zip]]);
  const deep = await importFile({ name: 'outer.zip', bytes: zip });
  assert.equal(deep.profile.name, undefined);
  assert.match(deep.notes.join(' '), /archive/);
  // A health card whose payload inflates past the limit.
  const card = [{ zip: 'DEF', alg: 'ES256', kid: 'k' }, null, 'sig'];
  card[1] = await deflateRaw(new Uint8Array(8 * 1024 * 1024).fill(32));
  await assert.rejects(decodeCard(`${b64url(utf8(JSON.stringify(card[0])))}.${b64url(card[1])}.c2ln`), /too large/);
  // A share package that inflates past what the viewer will open.
  const huge = await sealShare({ v: 1, kind: 'evolve-health-share', id: 'x', records: [], files: {}, pad: 'a'.repeat(3 * 1024 * 1024) });
  await assert.rejects(openShare(huge.bytes, huge.secret, null, { maxBytes: 1024 * 1024 }), /too large/);
});

test('share packages: link round trip, PIN, wrong PIN, tampering and file codes', async () => {
  const pkg = { v: 1, kind: 'evolve-health-share', id: 'x', records: [{ kind: 'allergy', data: { substance: 'Peanut' } }], files: {} };
  const plain = await sealShare(pkg);
  const link = shareUrl('https://app.example/share/', plain);
  const parsed = parseShareUrl(link);
  assert.equal((await openShare(parsed.bytes, parsed.secret)).records[0].data.substance, 'Peanut');
  const pinned = await sealShare(pkg, { pin: '123456' });
  await assert.rejects(openShare(pinned.bytes, pinned.secret), PinRequired);
  await assert.rejects(openShare(pinned.bytes, pinned.secret, '654321'), /decrypt/i);
  assert.equal((await openShare(pinned.bytes, pinned.secret, '123 456')).id, 'x');
  const bad = plain.bytes.slice(); bad[bad.length - 5] ^= 1;
  await assert.rejects(openShare(bad, plain.secret), /decrypt/i);
  assert.deepEqual(parseShareCode(shareCode(plain.secret)), plain.secret);
  assert.equal(parseShareUrl(shareUrl('https://a/', { secret: plain.secret, node: 'https://n.example', id: 'abcdefghijklmnop' })).node, 'https://n.example');
  const cleaned = cleanRecord({ rid: 'r', kind: 'document', data: { title: 'X', sensitive: ['genetic'], file: { k: 'KEY', h: ['hash'], name: 'a.pdf', size: 3, type: 'application/pdf' } } });
  assert.deepEqual(cleaned.data, { title: 'X', file: { name: 'a.pdf', type: 'application/pdf', size: 3 } });
});

test('transcripts: VTT, SRT, Whisper JSON and plain text; highlights and follow-up dates', () => {
  const vtt = parseTranscript('WEBVTT\n\n00:00:05.000 --> 00:00:09.000\n<v Dr. Lee>Take 500 mg of amoxicillin twice a day.\n\n00:01:10.500 --> 00:01:12.000\nCome back in two weeks.');
  assert.deepEqual(vtt.map((s) => [s.t, s.speaker]), [[5, 'Dr. Lee'], [70.5, undefined]]);
  const srt = parseTranscript('1\n00:00:01,000 --> 00:00:02,000\nHello\n\n2\n00:00:03,000 --> 00:00:04,000\nBye');
  assert.equal(srt.length, 2);
  assert.equal(parseTranscript('{"segments":[{"start":1.5,"text":" Hi"}]}')[0].t, 1.5);
  assert.equal(parseTranscript('[1:02] Doctor: Avoid running until it heals.')[0].speaker, 'Doctor');
  const hl = highlights(vtt);
  assert.deepEqual(hl.map((x) => x.type), ['medication', 'followup']);
  assert.equal(highlights(parseTranscript('If the swelling gets worse, go to the ER.'))[0].type, 'warning');
  assert.equal(followUpDate('see you in 2 weeks', new Date('2026-01-01T12:00:00Z')), '2026-01-15');
  assert.equal(followUpDate('nothing here'), '');
});

test('highlights: a person describing a listed symptom in their own words, never ordinary talk', () => {
  const kind = (text) => highlights([{ t: 0, text }]).map((x) => x.label)[0] || null;
  // The probe that showed patient words were missed: each sentence with the label it should get.
  const probe = [
    ['I have a headache again, and my feet look puffy.', 'Mentioned symptom'],
    ['My vision has been blurry since yesterday.', 'Mentioned symptom'],
    ['The baby has had a fever of 101 since this morning.', 'Mentioned symptom'],
    ["She hasn't had a wet diaper since last night.", 'Mentioned symptom'],
    ["Call us right away if the headache doesn't go away or you see spots.", 'Warning sign'],
    ['Take 81 mg of aspirin every night.', 'Medicine'],
  ];
  // At least one for each pattern in transcript.mjs, so that removing any of them fails here.
  const symptoms = [
    "I've been getting headaches every afternoon.", 'Everything went blurry when I stood up, and I keep seeing spots.',
    'Her hands and face are really swollen.', 'I get really lightheaded in the shower.', 'I fainted at work on Friday.',
    "He's breathing really fast and grunting.", 'I cannot breathe when I lie flat.', 'I can not catch my breath.',
    'He stopped breathing for a few seconds in his sleep.', 'I had chest pain on the way here.', 'My heart keeps racing at night.',
    "She's been throwing up since breakfast.", "I can't keep anything down.", 'My belly hurts on the right side.',
    'There is a sharp pain just under my ribs.', "I've been leaking fluid since this morning.", 'I soaked through my pads twice last night.',
    'My water broke an hour ago.', "I've had overwhelming tiredness since the birth.", 'My son has been running a temperature since Sunday.',
    'The baby seems really floppy today.', 'He went limp in my arms.', 'She is very hard to wake this morning.', 'He will not wake up properly.',
    'His lips went grey for a moment.', 'She was turning blue when she coughed.', 'She has a rash that does not fade when I press a glass on it.',
    'My daughter had a convulsion with her fever.', 'He had a fit in the car.', "The baby has a high-pitched cry I haven't heard before.",
    "He won't stop crying.", 'The soft spot on her head looks sunken.', "I can't feel the baby kicking like before.",
    "I haven't felt any kicks today.", 'There has been no movement from the baby since breakfast.', "My newborn isn't feeding and seems sleepy.",
    'Her diapers have been dry all day.', "He hasn't peed since lunch.", 'She has not had a wet nappy today.',
    // Spellings: other apostrophes, none at all, and words in full.
    'She hasn\u2019t had a wet diaper today.', 'She hasn\u02BCt had a wet diaper today.', 'She hasn\uFF07t had a wet diaper today.',
    'She hasn`t had a wet diaper today.', 'She hasn\u00B4t had a wet diaper today.', 'Ive got a pounding headache thats not shifting.',
  ];
  // Ordinary talk, denials, things that have passed, "if" sentences, questions and other people stay plain.
  const ordinary = [
    'Thanks so much, have a great weekend.', 'I brought the forms from the other office.', 'We moved here from Ohio last year.',
    'No headaches since I switched pillows.', "I haven't had a fever this week.", 'My headache went away after lunch.',
    'The swelling in my ankles is gone now.', 'My feet are not swollen.', 'I have been free of headaches.',
    'I have been vomiting less and less, nearly back to normal.', 'If I get a fever, should I call you?',
    'Is it normal to get headaches in the third trimester?', 'Has the baby had a fever?', 'The headache medicine is in the cabinet.',
    'My vision is fine with my new glasses.', 'The baby is moving a lot, especially at night.', "She's feeding every three hours.",
    "He's had plenty of wet diapers.", 'Our dog has floppy ears.', 'Her skin is so soft.', 'He loves his blue blanket.',
    'She was crying because she dropped her ice cream.', "I'm a little tired from the drive.", 'My mom gets migraines.',
    "I've been troubled by the noise upstairs.", 'My coworker fainted at lunch.', "My friend's baby had a fever last week.",
    'My boss had a fever so the meeting was cancelled.', 'He walks with a limp since his football injury.', 'She had a fit about her shoes.',
    'He keeps throwing up his hands when I ask about chores.', "I won't wake up early tomorrow.", 'I have a question about the bleeding risk with this medicine.',
  ];
  const cases = [...probe, ...symptoms.map((t) => [t, 'Mentioned symptom']), ...ordinary.map((t) => [t, null])];
  assert.deepEqual(cases.map(([t]) => [t, kind(t)]).filter(([, got], i) => got !== cases[i][1]), []);
  // The text shown is the text as written, whatever was read for matching.
  assert.equal(highlights([{ t: 0, text: 'She hasn\u02BCt had a wet diaper today.' }])[0].text, 'She hasn\u02BCt had a wet diaper today.');
});

test('highlights: the first rule that matches labels the sentence, in a fixed order', () => {
  // Each sentence matches its own rule and some later ones, never an earlier one.
  const order = [
    ["My headache doesn't get better with rest.", 'Warning sign'], // also a symptom
    ['She has had a fever since Tuesday, so I gave her 5 ml of ibuprofen.', 'Mentioned symptom'], // also medicine and a finding
    ['Take 10 mg and come back in two weeks.', 'Medicine'], // also a follow-up
    ['Come back in a week for an x-ray.', 'Follow-up'], // also a test
    ['The x-ray shows a small fracture.', 'Test or referral'], // also a finding
    ['You have a sprain, so rest it.', 'Finding'], // also an instruction
    ['Make sure you drink plenty of water.', 'Instruction'],
  ];
  assert.deepEqual(order.map(([t]) => highlights([{ t: 0, text: t }])[0]?.label), order.map(([, label]) => label));
});

test('highlights stop at HIGHLIGHT_LIMIT; asking for one more tells the page there are more', () => {
  const many = Array.from({ length: 100 }, (_, i) => ({ t: i, text: 'I have a fever.' }));
  assert.equal(HIGHLIGHT_LIMIT, 40);
  assert.equal(highlights(many).length, HIGHLIGHT_LIMIT);
  assert.equal(highlights(many, HIGHLIGHT_LIMIT + 1).length, HIGHLIGHT_LIMIT + 1);
  assert.equal(highlights(many.slice(0, HIGHLIGHT_LIMIT), HIGHLIGHT_LIMIT + 1).length, HIGHLIGHT_LIMIT);
});

test('presets never preselect private records; sensitivity is suggested from wording', () => {
  const records = [
    { rid: '1', kind: 'allergy', data: { substance: 'Latex' } },
    { rid: '2', kind: 'medication', data: { name: 'Sertraline', status: 'active', sensitive: ['mental'] } },
    { rid: '3', kind: 'result', data: { test: 'BRCA1 genetic test', date: '2026-01-01', sensitive: ['genetic'] } },
    { rid: '4', kind: 'medication', data: { name: 'Apixaban', status: 'active' } },
    { rid: '5', kind: 'condition', data: { name: 'Opioid use disorder', sensitive: ['substance'] } },
    { rid: '6', kind: 'allergy', data: { substance: 'Sildenafil', sensitive: ['sexual'] } },
    { rid: '7', kind: 'immunization', data: { vaccine: 'HPV', sensitive: ['hiv'] } },
    { rid: '8', kind: 'document', data: { title: 'Prenatal ultrasound', type: 'Imaging', sensitive: ['reproductive'] } },
  ];
  const space = { list: () => records };
  const priv = records.filter((r) => r.data.sensitive);
  assert.deepEqual(priv.flatMap((r) => r.data.sensitive).sort(), Object.keys(SENSITIVE).sort(), 'every private category is covered');
  for (const r of priv) assert.ok(PRESETS.some((p) => p.pick(r)), `some preset would pick ${r.kind} ${r.rid} if it were not private`);
  for (const preset of PRESETS) {
    const chosen = proposal(space, preset).filter((x) => x.selected).map((x) => x.r);
    assert.ok(!chosen.some((r) => r.data.sensitive), `${preset.id} preselected a private record`);
  }
  assert.deepEqual(proposal(space, presetById('dentist')).filter((x) => x.selected).map((x) => x.r.rid), ['1', '4']);
  assert.deepEqual(proposal(space, presetById('insurer')).filter((x) => x.selected), []);
  assert.deepEqual(suggestSensitive('result', { test: 'BRCA2 gene test' }), ['genetic']);
  assert.deepEqual(suggestSensitive('medication', { name: 'Escitalopram', reason: 'Depression' }), ['mental']);
  assert.deepEqual(suggestSensitive('condition', { name: 'Asthma' }), []);
});

test('private categories are suggested from whole words, not from parts of other words or phrases about something else', () => {
  assert.deepEqual(suggestSensitive('allergy', { substance: 'Penicillin', reaction: 'Hives', severity: 'moderate' }), [], 'hives is not HIV');
  // Only what is clearly never about the category is left out: anything else asks, which costs one tap.
  const notPrivate = [
    'Hive', 'Hiving', 'Hivewell Pharmacy', 'Stdev', 'StDenis Clinic',
    'Bowel prep', 'Colonoscopy prep', 'Colon prep', 'Prep for surgery', 'Surgery prep', 'Meal prep', 'Food prep', 'Pre-op prep', 'Skin prep', 'Prep work',
    'Herpes zoster', 'Herpes zoster vaccine', 'Shingles',
    'Physical therapy', 'Physical therapist', 'Occupational therapy', 'Speech therapy', 'Respiratory therapy', 'Radiation therapy',
    'Oxygen therapy', 'IV therapy', 'Infusion therapy', 'Massage therapy', 'Vision therapy', 'Antibiotic therapy', 'Insulin therapy', 'Biologic therapy',
    'Thyroid hormone therapy', 'Nicotine replacement therapy', 'Therapeutic', 'Therapeutic range', 'Financial counselor', 'Legal counsel', 'Counsel (attorney)',
    'Depressed skull fracture', 'ST depression on ECG', 'ST-segment depression', 'Respiratory depression', 'Bone marrow depression',
    'Tongue depressor', 'Panic button', 'Lithium battery', 'Lithium-ion battery', 'Swallowed a lithium button battery',
    'Cardiac rehab', 'Cardiac rehabilitation', 'Pulmonary rehab', 'Pulmonary rehabilitation', 'Physical rehab', 'Stroke rehab', 'Knee rehab',
    'Rehabilitation hospital', 'Unknown substance', 'Chemical substance', 'Substance P',
    'Huntington Hospital', 'Huntington Beach Pharmacy', 'Huntington Park Clinic', 'Huntington Memorial Hospital', 'Huntington\u00a0Beach',
    'Hearing aids', 'Walking aids', 'Aids digestion', 'Pep talk',
  ];
  for (const name of notPrivate) assert.deepEqual(suggestSensitive('condition', { name }), [], name);
  assert.deepEqual(suggestSensitive('visit', { type: 'Physical therapy', provider: 'Riverside Physical Therapist' }), []);
  const stillPrivate = {
    hiv: [
      'HIV', 'HIV test', 'HIV1', 'HIV1+2 Ab', 'HIV1/2 Ag/Ab', 'HIV1 RNA', 'HIV-1 RNA viral load', 'HIVs', 'Human immunodeficiency virus', 'Human immunodeficiency virus infection', 'AIDS', 'HIV/AIDS',
      'PrEP', 'prep', 'Prep', 'PREP', 'on prep', 'prep meds', 'PrEP for prevention', 'Pre-exposure prophylaxis', 'Post-exposure prophylaxis',
      'Truvada', 'Descovy', 'Biktarvy', 'Apretude',
      'Herpes', 'Genital herpes', 'Herpesvirus', 'Herpesviral infection', 'Chlamydia', 'Chlamydial infection', 'Gonorrhea', 'Gonorrhoea', 'Gonorrheal',
      'Gonococcal infection', 'Syphilis', 'Syphilitic', 'HPV vaccine', 'STD test', 'STIs', 'Sexually transmitted infection',
    ],
    mental: [
      'Therapy or counseling', 'Therapist', 'Talk therapy', 'Psychotherapy', 'Counseling', 'Counseled for grief', 'Counselled for grief',
      'Depression', 'Depressions', 'Feeling depressed', 'Depressing thoughts', 'Postpartum depression', 'Panic attacks', 'Panicky', 'Lithium',
      'Post-traumatic stress disorder', 'PTSD', 'Obsessive-compulsive disorder', 'Anorexia nervosa', 'Bulimia',
      'Ketamine infusion therapy', 'Ketamine IV therapy', 'Light therapy', 'Bright light therapy',
      'Zoloft', 'Prozac', 'Lexapro', 'Wellbutrin', 'Xanax', 'Adderall',
    ],
    substance: [
      'Rehab', 'Drug rehab', 'Alcohol rehabilitation', 'Drug rehabilitation', 'Chemical dependency rehabilitation',
      'Substance use disorder', 'Substance-use disorder', 'Substance\u00a0use disorder', 'Substance  use disorder', 'Substance dependence',
      'Other psychoactive substance dependence, uncomplicated', 'Substance-related disorder', 'Opioid use disorder',
      'Opioid replacement therapy', 'Opioid substitution therapy', 'Opioid agonist therapy', 'Opioid dependence', 'Alcohol dependence', 'Alcohol abuse',
      'Narcan', 'Naloxone', 'Naltrexone', 'Suboxone', 'Buprenorphine', 'Methadone',
    ],
    genetic: [
      'Huntington\u2019s disease', 'Huntington\u2018s disease', "Huntington's disease", 'Huntington\u00b4s disease', 'Huntington`s disease',
      'Huntington disease', 'Huntington\u00a0disease', 'Huntington  disease', 'Huntingtons', 'Huntington gene positive', 'Huntington CAG repeat', 'Juvenile Huntington',
      'BRCA1', 'APOE4', 'Genetic counseling', 'DNA testing', 'Gene therapy',
    ],
    reproductive: ['Pregnancy', 'Contraceptive pill', 'Obstetrician', 'Prenatally', 'Postpartum depression', 'Infertility', 'Plan B', 'Mifepristone', 'Misoprostol'],
    sexual: [
      'Sexually transmitted infection test', 'Hormone therapy', 'Gender-affirming hormone therapy', 'Feminizing hormone therapy', 'Masculinizing hormone therapy',
      'Transgender', 'Viagra', 'Cialis',
    ],
  };
  for (const [category, names] of Object.entries(stillPrivate)) for (const name of names) assert.ok(suggestSensitive('condition', { name }).includes(category), `${name} suggests ${category}`);
  // Between the words of every phrase: a space, a non-breaking space, several spaces or a hyphen.
  for (const [category, terms] of Object.entries(SENSITIVE_TERMS)) {
    for (const term of terms.filter((t) => t.includes(' '))) {
      for (const gap of ['\u00a0', '  ', '-', ' - ']) {
        const name = term.replace(/^=|\*$/g, '').replaceAll(' ', gap);
        assert.ok(suggestSensitive('condition', { name }).includes(category), `${JSON.stringify(name)} suggests ${category}`);
      }
    }
  }
  assert.deepEqual(suggestSensitive('condition', { name: 'Physical therapy for anxiety' }), ['mental']);
  assert.deepEqual(suggestSensitive('condition', { name: 'Genetic counseling' }), ['genetic']);
  // A phrase taken out for one category leaves the words for another, and other words in the record still count.
  assert.deepEqual(suggestSensitive('medication', { name: 'Ketamine', reason: 'IV therapy' }), ['mental']);
  assert.deepEqual(suggestSensitive('medication', { name: 'Ketamine', reason: 'Infusion therapy' }), ['mental']);
  assert.deepEqual(suggestSensitive('medication', { name: 'Estradiol', reason: 'Hormone therapy' }), ['sexual']);
  assert.deepEqual(suggestSensitive('medication', { name: 'Emtricitabine/tenofovir', reason: 'prep' }), ['hiv']);
  assert.deepEqual(suggestSensitive('result', { test: 'HIV1/2 Ag/Ab, 4th gen', value: 'Nonreactive' }), ['hiv']);
  assert.deepEqual(suggestSensitive('condition', { name: 'Herpes zoster', notes: 'also genital herpes history' }), ['hiv']);
  assert.deepEqual(suggestSensitive('condition', { name: 'Respiratory depression', notes: 'after overdose' }), ['substance']);
  assert.deepEqual(suggestSensitive('family', { relation: 'Father', condition: 'Huntington' }), ['genetic']);
  assert.deepEqual(suggestSensitive('condition', { name: 'Huntington\u2019s disease', notes: 'seen at Huntington Hospital' }), ['genetic']);
  assert.deepEqual(suggestSensitive('condition', { name: 'Genital herpes', notes: 'zoster vaccine given' }), ['hiv'], 'a phrase does not run across fields');
  // The words that matched, so "Not private" can set aside those words and still ask about new ones.
  assert.deepEqual(sensitiveMatches('condition', { name: 'Hand therapy', notes: 'Started Sertraline for depression' }), { mental: ['therapy', 'sertraline', 'depression'] });
  assert.deepEqual(sensitiveMatches('condition', { name: 'Substance\u00a0use disorder' }), { substance: ['substance use'] });
});

test('"prep" asks, apart from a procedure\'s prep; HIV medicines ask by name', () => {
  for (const name of ['on prep for 2 years', 'Prep for 2 years', 'PREP for 2 years', 'taking prep for safety', 'PrEP for 2 years', 'Emtricitabine', 'Tenofovir', 'Cabotegravir',
    'emtricitabine 200 MG / tenofovir disoproxil fumarate 300 MG Oral Tablet']) assert.deepEqual(suggestSensitive('condition', { name }), ['hiv'], name);
  assert.deepEqual(suggestSensitive('medication', { name: 'Emtricitabine/tenofovir', reason: 'prep for prevention' }), ['hiv']);
  for (const name of ['Prep for surgery', 'Prep for colonoscopy', 'Prep for a colonoscopy', 'Bowel prep for colonoscopy']) assert.deepEqual(suggestSensitive('condition', { name }), [], name);
});

test('more phrases and medicines ask about a private topic', () => {
  const asks = {
    mental: [
      'Therapeutic session with Dr. Kim', 'Attention deficit hyperactivity disorder', 'Attention-deficit/hyperactivity disorder',
      'Alprazolam', 'Seroquel', 'Trazodone', 'Desyrel', 'Citalopram', 'Celexa', 'Duloxetine', 'Cymbalta', 'Venlafaxine', 'Effexor XR',
      'Clonazepam', 'Klonopin', 'Lorazepam', 'Ativan', 'Aripiprazole', 'Abilify', 'Methylphenidate', 'Ritalin', 'Concerta', 'Vyvanse', 'Lisdexamfetamine',
    ],
    substance: ['Alcohol user', 'Alcohol used to cope', 'Opioid user', 'Cannabis use disorder', 'Stimulant use disorder', 'Drug use', 'IV drug use', 'Drug user', 'Drug abuse', 'Subutex', 'Sublocade', 'Vivitrol'],
    hiv: ['HSV-2', 'HSV2 IgG', 'Trichomoniasis', 'Trichomonas vaginalis'],
    reproductive: ['Vasectomy', 'Tubal ligation', 'Stillbirth', 'Stillborn', 'Nexplanon', 'Mirena', 'Depo-Provera', 'Depo Provera shot'],
    genetic: ['Pharmacogenomic test', 'Pharmacogenetic testing'],
    sexual: ['Testosterone replacement therapy', 'Estrogen replacement therapy', 'Oestrogen replacement therapy', 'Testosterone therapy', 'Estrogen therapy'],
  };
  for (const [category, names] of Object.entries(asks)) for (const name of names) assert.ok(suggestSensitive('condition', { name }).includes(category), `${name} suggests ${category}`);
  // hormone treatments ask as sexual health, not as mental health "therapy"
  assert.deepEqual(suggestSensitive('medication', { name: 'Testosterone', reason: 'Testosterone replacement therapy' }), ['sexual']);
  assert.deepEqual(suggestSensitive('condition', { name: 'Estrogen replacement therapy' }), ['sexual']);
  for (const name of ['Therapeutic', 'Therapeutic range', 'Nicotine replacement therapy', 'Enzyme replacement therapy', 'Drug used for nausea']) assert.deepEqual(suggestSensitive('condition', { name }), [], name);
});

test('a recorded appointment asks about a private topic once, and an edit only about new words', () => {
  const saved = { type: 'Therapy or counseling', provider: 'Dr. Ames' };
  assert.deepEqual(unaskedSensitive('visit', saved), ['mental']);
  assert.deepEqual(unaskedSensitive('visit', saved, ['mental']), [], 'already marked');
  const seen = sensitiveWords('visit', saved);
  assert.deepEqual([...seen], ['mental:therapy', 'mental:counseling']);
  assert.deepEqual(unaskedSensitive('visit', { ...saved, summary: 'Talked about sleep' }, [], seen), [], 'no new words');
  assert.deepEqual(unaskedSensitive('visit', { ...saved, summary: 'Started sertraline' }, [], seen), ['mental'], 'a new word in the same category');
  assert.deepEqual(unaskedSensitive('visit', { ...saved, summary: 'PrEP refill' }, [], seen), ['hiv']);
});

test('a transcript is read for private topics, line by line', () => {
  const visit = { type: 'Primary care', transcript: [{ t: 0, text: 'We can start PrEP today.' }, { t: 4, text: 'I had herpes' }, { t: 6, text: 'zoster vaccine given' }] };
  assert.deepEqual(sensitiveMatches('visit', visit), { hiv: ['prep', 'herpes'] }, 'a phrase does not run across lines');
  assert.deepEqual(unaskedSensitive('visit', visit), ['hiv'], 'a recording or a transcript added to an appointment asks');
  assert.deepEqual(unaskedSensitive('visit', visit, [], sensitiveWords('visit', visit)), [], 'and only about words the saved version lacks');
  assert.deepEqual(unaskedSensitive('visit', { ...visit, transcript: [...visit.transcript, { t: 9, text: 'Your chlamydia test was negative.' }] }, [], sensitiveWords('visit', visit)), ['hiv']);
  assert.deepEqual(suggestSensitive('visit', { type: 'Primary care', sensitive: ['sexual'], transcript: [{ text: 'Sleep is better.' }] }), [], 'the categories chosen are not words');
});

test('imports skip records already in the profile', () => {
  const existing = [{ kind: 'allergy', data: { substance: 'Latex' } }];
  const { fresh, dupes } = dedupe({ list: () => existing }, [{ kind: 'allergy', data: { substance: 'latex' } }, { kind: 'allergy', data: { substance: 'Peanut' } }], recordTitle, recordDate);
  assert.equal(dupes, 1);
  assert.equal(fresh[0].data.substance, 'Peanut');
});
