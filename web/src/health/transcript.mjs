// Appointment transcripts: read the formats phone recorders and transcription tools export, and
// pull out the sentences worth a second look (medicine changes, follow-ups, tests, warnings, and
// symptoms a person describes).
// This is pattern matching, not medical advice or AI: every highlight links back to the moment in
// the recording so the person can listen to exactly what was said.
import { localDay } from './model.mjs';

const clock = (t) => {
  const parts = t.replace(',', '.').split(':').map(Number);
  return parts.reduce((a, b) => a * 60 + b, 0);
};
const TIME = /(\d{1,2}:)?\d{1,2}:\d{2}([.,]\d{1,3})?/;

export function parseTranscript(text) {
  const t = text.replace(/^﻿/, '').trim();
  if (!t) return [];
  if (/^[{[]/.test(t)) {
    try {
      const j = JSON.parse(t);
      const segs = j.segments || j.results || (Array.isArray(j) ? j : null);
      if (segs) return segs.map((s) => ({ t: Number(s.start ?? s.t ?? s.offset ?? 0), text: String(s.text ?? s.transcript ?? '').trim(), speaker: typeof s.speaker === 'object' ? undefined : s.speaker || undefined })).filter((s) => s.text);
      if (j.text) return [{ t: 0, text: String(j.text).trim() }];
    } catch { /* fall through to plain text */ }
  }
  const cue = new RegExp(`^(${TIME.source})\\s*-->\\s*(${TIME.source})`);
  const lines = t.split(/\r?\n/);
  if (/^WEBVTT/.test(t) || lines.some((l) => cue.test(l.trim()))) {
    const out = [];
    for (let i = 0; i < lines.length; i++) {
      const m = cue.exec(lines[i].trim());
      if (!m) continue;
      const body = [];
      while (i + 1 < lines.length && lines[i + 1].trim()) body.push(lines[++i].trim());
      const text = body.join(' ').replace(/<[^>]+>/g, '').trim();
      const sp = /^<v\s+([^>]+)>/.exec(body[0] || '')?.[1] || /^([A-Z][\w .'-]{1,30}):\s/.exec(text)?.[1];
      if (text) out.push({ t: clock(m[1]), text: text.replace(/^([A-Z][\w .'-]{1,30}):\s/, ''), speaker: sp });
    }
    return out;
  }
  const out = [];
  for (const line of lines) {
    const l = line.trim();
    if (!l) continue;
    const m = /^\[?((\d{1,2}:)?\d{1,2}:\d{2})\]?\s*[-–]?\s*(.*)$/.exec(l);
    const body = m ? m[3] : l;
    const sp = /^([A-Z][\w .'-]{1,30}):\s/.exec(body);
    out.push({ t: m ? clock(m[1]) : null, text: sp ? body.slice(sp[0].length) : body, speaker: sp?.[1] });
  }
  return out;
}

export const fmtClock = (s) => {
  if (s === null || s === undefined || Number.isNaN(s)) return '';
  const total = Math.max(0, Math.floor(s));
  const h = Math.floor(total / 3600), m = Math.floor((total % 3600) / 60), sec = total % 60;
  return `${h ? `${h}:${String(m).padStart(2, '0')}` : m}:${String(sec).padStart(2, '0')}`;
};

export const transcriptText = (segments) => segments.map((s) => `${s.t !== null && s.t !== undefined ? `[${fmtClock(s.t)}] ` : ''}${s.speaker ? `${s.speaker}: ` : ''}${s.text}`).join('\n');

// Symptoms a person reports in their own words ("my feet look puffy", "the baby has had a fever"); the
// clinician rules below miss these. A match only means the words were said: the label says "Mentioned"
// and never "warning", and nothing here judges how serious something is. The phrases are phrases from
// these public lists and everyday wording for them (read 2026-12-19). No thresholds are taken from them
// (temperatures, counts, hours), so a number in a sentence is never compared with anything:
//   cdc  https://www.cdc.gov/hearher/maternal-warning-signs/index.html (urgent maternal warning signs)
//   pe   https://www.nhs.uk/conditions/pre-eclampsia/
//   u5   https://www.nhs.uk/baby/health/when-to-get-urgent-medical-help-for-babies-and-children-under-5/
//   fev  https://www.nhs.uk/symptoms/fever-in-children/
//   aap  https://www.healthychildren.org/English/health-issues/conditions/fever/Pages/When-to-Call-the-Pediatrician.aspx
//   dhy  https://www.healthychildren.org/English/health-issues/injuries-emergencies/Pages/dehydration.aspx
//   mov  https://www.nhs.uk/pregnancy/keeping-well/your-babys-movements/
// Precision over recall. A symptom counts only when the speaker, their child or their partner is said to
// have it, at most three words away ("I have a", "she's been", "my feet look", "the baby has had a").
// Left alone: other people ("my boss had a fever", "my friend's baby"), "you" (the clinician rules),
// questions about someone, "if" sentences, denials ("no fever", "my feet are not swollen", "free of
// headaches") and things that have passed ("the swelling is gone", "less and less"). Common complaints on
// none of the lists (tired, nauseous, a cough) are not matched. English only.
//   state:  can be denied or pass. event: can be denied ("I have never fainted"), and stays said once over.
//   absent: the "not" is part of the symptom ("hasn't had a wet diaper"), so only "if" sentences are skipped.
const SIGNS = [
  ['state', String.raw`headaches?|(?:my|his|her) head (?:hurts|is pounding)`], // cdc, pe, aap
  ['state', String.raw`blurr(?:y|ed|ing)|double vision|(?:seeing|see|saw) (?:spots|stars|double|flash\w*)|flashing lights|(?:vision|eyesight) (?:has |is |keeps )?(?:chang\w*|getting worse)`], // cdc, pe
  ['state', String.raw`(?:swollen|swelling|swelled|puffy|puffed up)[^.?!,]{0,25}?\b(?:face|hands?|feet|foot|ankles?|legs?|arms?|lips|tongue|throat|fingers)\b|\b(?:face|hands?|feet|foot|ankles?|legs?|arms?|lips|tongue|throat|fingers)\b[^.?!,]{0,25}?(?:swollen|swelling|swelled|puffy|puffed up)`], // cdc, pe, u5
  ['state', String.raw`dizz(?:y|iness)|light-?headed`], // cdc
  ['event', String.raw`fainted|fainting|passed out|pass(?:es|ing)? out|blacked out`], // cdc, u5
  ['state', String.raw`(?:trouble|difficulty|hard time|struggling) (?:with )?breathing|hard to breathe|short(?:ness)? of breath|breathing (?:really |very |so )?(?:fast|hard)|grunting|wheez\w*`], // cdc, u5, fev
  ['absent', String.raw`can't (?:breathe|catch (?:my|his|her|their) breath)`], // cdc, u5, fev
  ['event', String.raw`(?:stop(?:s|ped)?|paus(?:es|ed|ing)) (?:when |while )?breathing`], // u5
  ['state', String.raw`chest (?:pains?|hurts|hurting)|pains? in (?:my|his|her|their) chest|(?:heart|pulse) (?:is |was |has been |keeps |'s )?(?:racing|pounding|beating (?:really |very |so )?fast)|racing heart|palpitations`], // cdc
  ['state', String.raw`(?:throw(?:s|ing)?|threw) up(?! (?:my|his|her|their|our) hands)|vomit\w*`], // cdc, pe, u5
  ['absent', String.raw`can't keep (?:anything|food|water|fluids|liquids|it|milk) down`], // cdc
  ['state', String.raw`(?:belly|stomach|tummy|abdominal) (?:pains?|aches?|hurts|cramps?)|(?:stomach|tummy|belly) ?ache|pains?[^.?!,]{0,25}?\b(?:in|below|under|beneath) (?:my|his|her|their|the) (?:belly|stomach|tummy|ribs)`], // cdc, pe
  ['state', String.raw`bleeding|bled|spotting|leaking (?:fluid|water)|(?:fluid|water) (?:is |was |keeps )?leaking|soak(?:s|ed|ing)? (?:through )?(?:[\w']+ ){0,3}?pads?`], // cdc
  ['event', String.raw`waters? (?:has |have |just )?(?:broke|broken)`], // cdc (fluid leaking)
  ['state', String.raw`overwhelming(?:ly)? (?:tired\w*|exhaust\w*|fatigue)`], // cdc
  ['state', String.raw`fevers?|feverish|high temperature|running a temp\w*`], // cdc, u5, fev, aap
  ['state', String.raw`(?:is|was|been|seems?|seemed|looks?|looked|gone|went|go|goes|so|really|very|all) (?:floppy|limp)`], // u5
  ['state', String.raw`(?:hard|difficult) to wake`], // u5, fev
  ['absent', String.raw`(?<!\bi )(?:won't|wouldn't) wake(?: up)?|(?:can't|couldn't) (?:wake (?:him|her|them|the baby)(?: up)?|be woken)`], // u5
  ['state', String.raw`\b(?:lips|skin|tongue)\b[^.?!,]{0,20}?\b(?:blue|gr[ae]y|mottled|blotchy)\b|\b(?:blue|gr[ae]y|mottled|blotchy) (?:lips|skin|tongue)|(?:turn(?:s|ed|ing)?|went|gone|going) blue`], // u5, fev
  ['absent', String.raw`rash\b[^.?!]{0,40}?(?:doesn't|didn't|won't|isn't|not) (?:fade|go away when|disappear)`], // u5, fev
  ['event', String.raw`seizures?|seizing|convuls\w*|(?:had|having|has had|have had) (?:a |another )?(?:febrile )?fits?\b(?! (?:about|over|because|at|with)\b)`], // u5, fev, aap
  ['state', String.raw`(?:high[- ]?pitched|weak|continuous) (?:cry|crying|scream\w*)`], // u5
  ['absent', String.raw`(?:won't|doesn't|can't|didn't) stop crying`], // fev
  ['state', String.raw`(?:soft spot|fontanelles?)\b[^.?!,]{0,25}?\b(?:sunken|sunk|bulging|swollen)\b|\b(?:sunken|bulging) (?:soft spot|fontanelles?)`], // dhy (sunken), u5 (bulging)
  ['absent', String.raw`\b(?:baby|newborn|son|daughter|child|kid|he|she)\b[^.?!,]{0,25}?\b(?:mov(?:e|es|ing)|kick(?:s|ing)?|movements?)\b[^.?!,]{0,12}?\b(?:less|as much|anymore|any more|as often|slower)\b|(?:fewer|less|reduced|slower) (?:kicks|movements)|(?:stopped|slowed) (?:moving|kicking)|no (?:movements?|kicks|kicking|moving)(?: from (?:the|my|our) baby)?|(?:can't|haven't|hasn't|didn't|not) (?:feel|felt|feeling) (?:any|a single) (?:kicks?|movements?)|(?:can't|haven't|hasn't|didn't|not) (?:feel|felt|feeling) (?:the |my |our )?(?:baby|him|her) (?:move|moving|kick\w*)`], // cdc, mov
  ['absent', String.raw`(?:no|fewer|hardly any|barely any) wet (?:diapers?|nappies|nappy)|\w+n't (?:had|have|made|had any|been having) (?:a |any )?wet (?:diapers?|nappies|nappy)|(?:diapers?|nappies|nappy) (?:are |have been |were |has been |is |was )?(?:dry|not (?:very )?wet)|\w+n't (?:peed|pee'd|urinated|had a pee)`], // u5, dhy, fev
  ['absent', String.raw`\b(?:baby|newborn|son|daughter|child|kid|he|she)\b[^.?!,]{0,15}?(?:won't|isn't|wasn't|hasn't been|not|wouldn't|refus\w* to|stopped|doesn't want to) (?:feed|feeding|latch\w*|take (?:a |the |her |his )?bottle)`], // u5, fev
];
const alt = (parts) => String.raw`\b(?:${parts.join('|')})\b`;
const SIGN_RE = ['absent', 'event', 'state'].map((kind) => [kind, new RegExp(alt(SIGNS.filter(([k]) => k === kind).map(([, re]) => re)), 'gi')]);
// Who has it: the speaker, their child or partner. Not "my friend's baby" or "my boss", and not parents or
// siblings either, since family history is mostly told that way ("my mother had seizures").
const CHILD = String.raw`(?:baby|newborn|son|daughter|child|kid|toddler)`;
const FAMILY = String.raw`(?:${CHILD}|wife|husband|partner)`;
const PART = String.raw`(?:face|hands?|feet|foot|ankles?|legs?|arms?|lips|tongue|throat|fingers|head|eyes?|vision|eyesight|heart|pulse|chest|stomach|belly|tummy|ribs|skin|breath|breathing|temperature|temp|waters?|diapers?|nappies|nappy|soft spot|fontanelles?|headaches?|fevers?|rash|bleeding|swelling|pains?|vomiting|dizziness|seizures?|movements?|kicks|period)`;
const WHO = String.raw`\b(?:i|we|she|he|they|(?:(?:the|my|our|her|his|their) )?(?<!\w's )${FAMILY})(?:'m|'ve|'s|'re|'d)?\s+`;
const VERB = String.raw`(?:have|has|had|having|get|gets|got|getting|keep|keeps|kept|feel|feels|felt|feeling|been|is|are|was|were|am|look|looks|looked|seem|seems|seemed|start\w*|woke up with|(?:is|are|was|were|has|have|does|did)n't|won't|can't)`;
const OWN = String.raw`\b(?:my|our|her|his|their|(?:the |my |our )?(?:baby|son|daughter|child)'s)\s+(?:[\w-]+\s+)?${PART}\b`;
const SAYER = String.raw`(?:${WHO}(?:[\w']+\s+){0,2}?${VERB}\s+|\b(?:i'm|i've|we've|she's|he's|they're|they've)\s+|${OWN}\s*)`;
const FRAME = new RegExp(String.raw`(?:${SAYER}(?:[\w']+\s+){0,3}|${WHO}(?:(?:\w+ly|almost|just|also|then|still|even)\s+)?)$`, 'i');
const FRAME_IN = new RegExp(SAYER, 'i'); // inside the symptom: "the baby isn't moving", "catch my breath", "my left leg is swollen"
const NOT = /\b(?:no|not|never|nor|none|without|any|cannot|denies|denied|free of)\b|n't\b/i;
const SUPPOSE = /\b(?:if|whether|unless|in case)\b/i;
const PASSED = /^[^.?!;]{0,30}?\b(?:went away|gone away|is gone|are gone|has gone|have gone|was gone|went down|gone down|got better|is better|are better|getting better|cleared up|resolved|stopped|broke|less and less|back to normal|improving|improved|eased|easing|subsided)\b/i;
const ASKS_ABOUT = /^(?:do|does|did|has|have|had|is|are|was|were)\s+(?:s?he|they|the baby|your|her|his)\b[^?]*\?\s*$/i;
// Spellings read the same for matching: "cannot", "can not" and "cant" as "can't"; "has not" and "hasnt" as
// "hasn't"; "will not" as "won't"; "Ive" as "I've"; "thats" as "that's".
const plainForms = (t) => t.replace(/\bcan ?not\b/gi, "can't").replace(/\bwill not\b/gi, "won't")
  .replace(/\b(is|are|was|were|has|have|had|does|do|did|could|would|should) not\b/gi, "$1n't")
  .replace(/\b(is|are|was|were|has|have|had|does|do|did|could|would|should|ca|wo)nt\b/gi, "$1n't")
  .replace(/\b(i)ve\b/gi, "$1've").replace(/\b(i)m\b/gi, "$1'm").replace(/\b(that|she|he|there)s\b/gi, "$1's").replace(/\b(they)re\b/gi, "$1're");
/** The few words before `at`, in the same clause. */
const lead = (text, at) => text.slice(Math.max(0, at - 80), at).split(/[,;:]|\b(?:and|but|or|so|because)\b/i).pop()
  .replace(/\b(?:can't|couldn't|won't) stop\b/gi, 'keep').trim().split(/\s+/).slice(-4).join(' ');
function reported(sentence) {
  const text = plainForms(sentence);
  if (ASKS_ABOUT.test(text)) return false;
  for (const [kind, re] of SIGN_RE) {
    for (const m of text.matchAll(re)) {
      const before = text.slice(Math.max(0, m.index - 50), m.index);
      const near = `${before.split(/\s+/).slice(-3).join(' ')}${m[0]} `;
      if (!FRAME.test(before) && !FRAME_IN.test(near) && !(kind === 'absent' && /\b(?:the|my|our) baby\b/i.test(m[0]))) continue;
      const words = lead(text, m.index);
      if (SUPPOSE.test(words)) continue;
      if (kind !== 'absent' && (NOT.test(words) || NOT.test(m[0]))) continue;
      if (kind === 'state' && PASSED.test(text.slice(m.index + m[0].length, m.index + m[0].length + 40))) continue;
      return true;
    }
  }
  return false;
}

/** How many highlights the visit page shows. */
export const HIGHLIGHT_LIMIT = 40;

// The first rule that matches labels the sentence.
const RULES = [
  { type: 'warning', label: 'Warning sign', re: /\b(call (us|me|the office|your doctor|911)?\s*(right away |immediately )?if|go (straight )?to the (er|emergency)|seek (medical )?(care|help)|if (it|you|the \w+|this|that|symptoms?) (get|gets|getting|start|starts) worse|doesn'?t (get|start getting) better|warning signs?|red flags?)\b/i },
  { type: 'symptom', label: 'Mentioned symptom', test: reported },
  { type: 'medication', label: 'Medicine', re: /\b(\d+(\.\d+)?\s?(mg|mcg|milligrams?|micrograms?|ml|milliliters?|units?|puffs?|tablets?|pills?|capsules?|drops?)\b|(start|stop|increase|decrease|lower|raise|double|switch|refill|prescrib\w*|taper)\w*\b[^.?!]{0,60}\b(medicine|medication|meds|pill|dose|tablet|inhaler|cream|ointment|antibiotics?|prescription|\w+(pril|sartan|statin|olol|azole|cillin|cycline|mab|pine|done|zole|tidine|prazole))\b)/i },
  { type: 'followup', label: 'Follow-up', re: /\b(follow[- ]?up|come back|see (you|him|her|them) (again )?in|recheck|return in|schedule|book (a|an)|next (visit|appointment))\b/i },
  { type: 'test', label: 'Test or referral', re: /\b(blood (work|test)|labs?\b|lab work|x-?rays?|mri|ct scan|cat scan|ultrasound|biopsy|ekg|ecg|echo(cardiogram)?|mammogram|colonoscopy|urine (test|sample)|stool (test|sample)|refer(ral|ring)?|specialist|culture|swab)\b/i },
  { type: 'diagnosis', label: 'Finding', re: /\b(you have|(he|she|they) (has|have)|it looks like|it'?s (probably|likely|most likely)|diagnos\w*|consistent with|we (found|see)|the (results?|scan|x-?ray) (show|shows|came back))\b/i },
  { type: 'instruction', label: 'Instruction', re: /\b(you should|you'?ll need to|make sure|try to|avoid|don'?t|do not|keep (it|the)|apply|rest|drink (plenty|lots|more)|elevate|ice it|stretch|no (lifting|driving|alcohol|running|swimming)|until (it|the|you))\b/i },
];

function sentences(segments) {
  const out = [];
  for (const s of segments) {
    for (const part of s.text.split(/(?<=[.?!])\s+(?=[A-Z0-9"'])/)) if (part.trim().length > 3) out.push({ t: s.t, text: part.trim(), speaker: s.speaker });
  }
  return out;
}

export function highlights(segments, limit = HIGHLIGHT_LIMIT) {
  const out = [];
  for (const s of sentences(segments)) {
    const text = s.text.replace(/[\u2018\u2019\u02BC\uFF07`\u00B4]/g, "'"); // apostrophes as typed by apps and keyboards
    const rule = RULES.find((r) => (r.test ? r.test(text) : r.re.test(text)));
    if (rule) out.push({ ...s, type: rule.type, label: rule.label });
    if (out.length >= limit) break;
  }
  return out;
}

/**
 * A follow-up interval mentioned in a sentence, as the day (YYYY-MM-DD) it comes to after `from` where the person is,
 * if any. A date without a time ("2026-12-20") is that day, not midnight UTC.
 */
export function followUpDate(text, from = new Date()) {
  const words = { a: 1, an: 1, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, eight: 8, ten: 10, twelve: 12 };
  const m = /\b(\d+|a|an|one|two|three|four|five|six|eight|ten|twelve)\s+(day|week|month|year)s?\b/i.exec(text);
  if (!m) return '';
  const n = Number(m[1]) || words[m[1].toLowerCase()];
  // A date without a time, or only a month or a year (from an import), is that day, or its first day, where the person is.
  const d = new Date(/^\d{4}(-\d{2}){0,2}$/.test(from) ? `${`${from}-01-01`.slice(0, 10)}T00:00` : from);
  const unit = m[2].toLowerCase();
  if (unit === 'day') d.setDate(d.getDate() + n);
  if (unit === 'week') d.setDate(d.getDate() + 7 * n);
  if (unit === 'month') d.setMonth(d.getMonth() + n);
  if (unit === 'year') d.setFullYear(d.getFullYear() + n);
  return localDay(d);
}
