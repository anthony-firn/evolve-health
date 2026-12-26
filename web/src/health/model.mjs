// What a health record can be, for people and for pets. Records are plain field objects; FHIR R4
// is generated from them when sharing or exporting (see fhir.mjs).

const opt = (...values) => values.map((v) => (Array.isArray(v) ? { value: v[0], label: v[1] } : { value: v, label: v[0].toUpperCase() + v.slice(1) }));

export const VISIT_TYPES = {
  person: ['Primary care', 'Dentist', 'Eye doctor', 'Specialist', 'Urgent care', 'Emergency room', 'Hospital stay', 'Therapy or counseling', 'Physical therapy', 'Lab or imaging', 'Telehealth', 'Pharmacy', 'Other'],
  pet: ['Vet check-up', 'Vet sick visit', 'Emergency vet', 'Vet specialist', 'Dental cleaning', 'Grooming', 'Boarding or daycare', 'Training', 'Other'],
};

export const PROVIDER_ROLES = {
  person: ['Primary care', 'Dentist', 'Eye doctor', 'Pharmacy', 'Specialist', 'Therapist', 'Physical therapist', 'Hospital', 'Lab', 'Urgent care', 'Other'],
  pet: ['Veterinarian', 'Emergency vet', 'Vet specialist', 'Groomer', 'Boarding or daycare', 'Pet sitter', 'Trainer', 'Pet pharmacy', 'Other'],
};

export const DOCUMENT_TYPES = {
  person: ['Lab report', 'Imaging report', 'X-ray or scan image', 'Dental X-ray', 'Eyeglass or contact prescription', 'Visit summary', 'Discharge papers', 'Referral or letter', 'Insurance card', 'Advance directive', 'Vaccination record', 'Other'],
  pet: ['Vaccination certificate', 'Rabies certificate', 'Lab results', 'X-ray or scan image', 'Visit summary', 'Adoption or breeder papers', 'Microchip registration', 'License', 'Insurance policy', 'Other'],
};

export const VITAL_TYPES = [
  { value: 'blood-pressure', label: 'Blood pressure', unit: 'mmHg', two: true },
  { value: 'weight', label: 'Weight', unit: 'lb' },
  { value: 'height', label: 'Height', unit: 'in' },
  { value: 'heart-rate', label: 'Heart rate', unit: 'beats/min' },
  { value: 'temperature', label: 'Temperature', unit: '°F' },
  { value: 'glucose', label: 'Blood sugar', unit: 'mg/dL' },
  { value: 'oxygen', label: 'Oxygen saturation', unit: '%' },
];

/** Categories some people need to keep tightly held. Never preselected in any share. */
export const SENSITIVE = {
  mental: 'Mental health',
  reproductive: 'Reproductive health',
  sexual: 'Sexual health',
  substance: 'Substance use',
  genetic: 'Genetic testing',
  hiv: 'HIV and STIs',
};

// Words that suggest a record is about one of those categories. The person is only asked ("Mark it private" or
// "Not private"), so a word that is sometimes about something else still belongs here: a needless question costs
// one tap, a missed one can leave a private record preselectable in a share.
// Each term is matched as a whole word, ignoring case, and may take trailing digits or a plural "s" ("HIV1",
// "STIs"). A "*" at the end lets the word go on ("chlamydi*": chlamydia, chlamydial). A space between words also
// matches a hyphen, a non-breaking space or several spaces ("substance use" matches "Substance-use"). A leading
// "=" matches the case as written and is never taken out by NOT_SENSITIVE_TERMS ("=AIDS" is not "hearing aids").
export const SENSITIVE_TERMS = {
  mental: [
    'depress*', 'antidepressant', 'anxiety', 'anxious', 'panic*', 'bipolar', 'schizo*', 'psychosis', 'psychotic',
    'ptsd', 'post traumatic stress', 'posttraumatic stress', 'obsessive compulsive', 'ocd', 'adhd', 'attention deficit',
    'eating disorder', 'anorexia nervosa', 'bulimi*', 'suicid*', 'self harm',
    'psychiat*', 'psychotherap*', 'psychologist', 'therapy', 'therapies', 'therapist', 'therapeutic session',
    'counseled', 'counselled', 'counseling', 'counselling', 'counselor', 'counsellor',
    'sertraline', 'zoloft', 'fluoxetine', 'prozac', 'escitalopram', 'lexapro', 'bupropion', 'wellbutrin',
    'lithium', 'quetiapine', 'xanax', 'adderall', 'ketamine', 'esketamine', 'spravato',
    'alprazolam', 'seroquel', 'trazodone', 'desyrel', 'citalopram', 'celexa', 'duloxetine', 'cymbalta', 'venlafaxine', 'effexor',
    'clonazepam', 'klonopin', 'lorazepam', 'ativan', 'aripiprazole', 'abilify', 'methylphenidate', 'ritalin', 'concerta', 'vyvanse', 'lisdexamfetamine',
  ],
  reproductive: [
    'pregnan*', 'prenatal*', 'postpartum', 'obstetric*', 'miscarri*', 'abortion', 'mifepristone', 'misoprostol',
    'plan b', 'morning after pill', 'contracept*', 'birth control', 'iud', 'ivf', 'in vitro fertili*', 'fertility', 'infertil*',
    'vasectom*', 'tubal ligation', 'stillbirth', 'stillborn', 'nexplanon', 'mirena', 'depo provera',
  ],
  sexual: [
    'sexual*', 'erectile', 'sildenafil', 'viagra', 'tadalafil', 'cialis',
    'hormone therapy', 'hormone replacement therapy', 'gender affirming', 'gender dysphoria', 'transgender',
    'testosterone therap*', 'testosterone replacement therap*', 'estrogen therap*', 'estrogen replacement therap*', 'oestrogen therap*', 'oestrogen replacement therap*',
    'feminizing', 'feminising', 'masculinizing', 'masculinising',
  ],
  substance: [
    'substance use', 'substance abuse', 'substance misuse', 'substance dependence', 'substance related', 'psychoactive substance',
    'chemical dependen*', 'addict*', 'overdose*', 'detox*', 'rehab', 'drug rehabilitation', 'alcohol rehabilitation',
    'alcohol use', 'alcohol user', 'alcohol used', 'alcohol abuse', 'alcohol dependence', 'alcoholism', 'alcoholics anonymous', 'narcotics anonymous',
    'opioid use', 'opioid user', 'opioid abuse', 'opioid dependence', 'opioid replacement therapy', 'opioid substitution therapy', 'opioid agonist therapy',
    'use disorder', 'drug use', 'drug user', 'drug abuse',
    'naloxone', 'narcan', 'naltrexone', 'vivitrol', 'buprenorphine', 'suboxone', 'subutex', 'sublocade', 'methadone',
  ],
  genetic: [
    'genetic*', 'genomic*', 'genome*', 'pharmacogen*', 'gene test*', 'gene therap*', 'dna test*', 'brca*', 'apoe*', 'huntington*',
    '23andme', 'ancestrydna', 'ancestry dna', 'carrier screen*',
  ],
  hiv: [
    'hiv', 'human immunodeficiency virus', '=AIDS', 'prep', '=PrEP', 'pre exposure prophylaxis', 'post exposure prophylaxis',
    'truvada', 'descovy', 'biktarvy', 'apretude', 'emtricitabine', 'tenofovir', 'cabotegravir', 'chlamydi*', 'gonorrh*', 'gonococc*', 'syphili*', 'herpes*', 'hpv*',
    'hsv', 'trichomon*', 'std', 'sti', 'sexually transmitted', 'venereal',
  ],
};
// Phrases that hold one of a category's words and are clearly never about that category. They are taken out
// before that category is matched, so any other word in the record still counts. Same notation.
const NOT_SENSITIVE_TERMS = {
  mental: [
    ...['physical', 'occupational', 'speech', 'respiratory', 'radiation', 'oxygen', 'massage', 'vision', 'antibiotic', 'insulin',
      'steroid', 'biologic', 'targeted', 'laser', 'cpap', 'compression', 'wound', 'iv', 'infusion', 'medication',
      'replacement', 'hormone', 'testosterone', 'estrogen', 'oestrogen', 'gene'].map((w) => `${w} therap*`), // hormones, gene: asked as sexual or genetic
    'genetic counsel*', 'financial counsel*', 'respiratory depression', 'st depression', 'st segment depression', 'marrow depression',
    'depressed skull fracture', 'depressed fracture', 'tongue depressor', 'panic button', 'lithium batter*', 'lithium button batter*', 'lithium ion',
  ],
  sexual: ['thyroid hormone'],
  substance: ['cardiac', 'heart', 'pulmonary', 'lung', 'physical', 'stroke', 'knee', 'hip', 'shoulder', 'back', 'sports', 'injury'].map((w) => `${w} rehab`),
  genetic: ['huntington hospital', 'huntington beach', 'huntington park', 'huntington memorial', 'huntington bank'],
  hiv: [
    'herpes zoster', 'bowel prep', 'colon prep', 'colonoscopy prep', 'surgery prep', 'surgical prep', 'pre op prep', 'preop prep',
    'skin prep', 'meal prep', 'food prep', 'prep for surgery', 'prep for colonoscopy', 'prep for a colonoscopy', 'prep work',
  ],
};

const GAP = '[\\s\\u2010\\u2011-]+'; // \s includes the non-breaking space; U+2010 and U+2011 are hyphens
const termSource = (term) => {
  const stem = term.endsWith('*');
  const words = term.replace(/^=|\*$/g, '').split(' ').map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  return `${words.join(GAP)}${stem ? '\\w*' : '\\d*s?'}`;
};
const wordsRe = (terms, flags) => (terms.length ? new RegExp(`\\b(?:${terms.map(termSource).sort((a, b) => b.length - a.length).join('|')})\\b`, flags) : null);
const HINTS = Object.fromEntries(Object.entries(SENSITIVE_TERMS).map(([k, terms]) => [k, {
  words: wordsRe(terms.filter((t) => !t.startsWith('=')), 'gi'),
  exact: wordsRe(terms.filter((t) => t.startsWith('=')), 'g'),
  not: wordsRe(NOT_SENSITIVE_TERMS[k] || [], 'gi'),
}]));
const GAPS = new RegExp(GAP, 'g');
const said = (m) => m[0].toLowerCase().replace(GAPS, ' ');

/**
 * The words in a record that suggest each private category, as { category: ['therapy', ...] } (lower case): its text
 * fields and the lines of an appointment's transcript. Each is joined with " | ", which no phrase crosses: "Herpes" in
 * one field and "zoster" in the next is herpes.
 */
export function sensitiveMatches(kind, data) {
  const lines = Array.isArray(data?.transcript) ? data.transcript.map((s) => s?.text) : [];
  const text = [...Object.values(data || {}), ...lines].filter((v) => typeof v === 'string').join(' | ');
  const out = {};
  for (const [k, { words, exact, not }] of Object.entries(HINTS)) {
    const found = new Set([...(not ? text.replace(not, ' ') : text).matchAll(words)].map(said));
    if (exact) for (const m of text.matchAll(exact)) found.add(said(m));
    if (found.size) out[k] = [...found];
  }
  return out;
}

/** Suggest sensitivity labels from the words in a record (the person confirms them). */
export const suggestSensitive = (kind, data) => Object.keys(sensitiveMatches(kind, data));
/** Each word in a record that suggests a category, as "category:word". */
export const sensitiveWords = (kind, data) => new Set(Object.entries(sensitiveMatches(kind, data)).flatMap(([k, words]) => words.map((w) => `${k}:${w}`)));
/** The categories to ask about: not `marked` yet, and suggested by a word that is not in `seen` ("category:word"). */
export function unaskedSensitive(kind, data, marked = [], seen = new Set()) {
  const done = new Set(marked);
  return Object.entries(sensitiveMatches(kind, data)).filter(([k, words]) => !done.has(k) && words.some((w) => !seen.has(`${k}:${w}`))).map(([k]) => k);
}

const notes = { k: 'notes', label: 'Notes', type: 'textarea' };

export const KINDS = {
  condition: {
    label: 'Condition', plural: 'Conditions', icon: 'pulse', petLabel: 'Condition',
    fields: [
      { k: 'name', label: 'Condition', required: true, placeholder: 'e.g. Asthma' },
      { k: 'status', label: 'Status', type: 'select', options: opt('active', 'managed', 'resolved'), default: 'active' },
      { k: 'onset', label: 'Started', type: 'date' },
      { k: 'resolved', label: 'Resolved', type: 'date', when: (d) => d.status === 'resolved' },
      notes,
    ],
    title: (d) => d.name, sub: (d) => cap(d.status), date: (d) => d.onset,
  },
  medication: {
    label: 'Medication', plural: 'Medications', icon: 'pill',
    fields: [
      { k: 'name', label: 'Medicine', required: true, placeholder: 'e.g. Lisinopril' },
      { k: 'dose', label: 'Dose', placeholder: 'e.g. 10 mg' },
      { k: 'frequency', label: 'How often', placeholder: 'e.g. once a day' },
      { k: 'type', label: 'Type', type: 'select', options: opt('prescription', ['otc', 'Over the counter'], 'supplement', ['preventative', 'Preventative (flea, tick, heartworm)']), default: 'prescription' },
      { k: 'reason', label: 'For', placeholder: 'What it treats' },
      { k: 'prescriber', label: 'Prescribed by' },
      { k: 'pharmacy', label: 'Pharmacy' },
      { k: 'status', label: 'Status', type: 'select', options: opt('active', ['as-needed', 'As needed'], 'stopped'), default: 'active' },
      { k: 'start', label: 'Started', type: 'date' },
      { k: 'end', label: 'Stopped', type: 'date', when: (d) => d.status === 'stopped' },
      notes,
    ],
    title: (d) => d.name, sub: (d) => [d.dose, d.frequency].filter(Boolean).join(', ') || cap(d.status), date: (d) => d.start,
  },
  allergy: {
    label: 'Allergy', plural: 'Allergies', icon: 'alert',
    fields: [
      { k: 'substance', label: 'Allergic to', required: true, placeholder: 'e.g. Penicillin' },
      { k: 'category', label: 'Kind', type: 'select', options: opt('medication', 'food', 'environment', 'insect', 'latex', 'other'), default: 'medication' },
      { k: 'reaction', label: 'Reaction', placeholder: 'e.g. Hives, swelling' },
      { k: 'severity', label: 'Severity', type: 'select', options: opt('mild', 'moderate', 'severe', ['life-threatening', 'Life-threatening']), default: 'moderate' },
      { k: 'noted', label: 'First noticed', type: 'date' },
      notes,
    ],
    title: (d) => d.substance, sub: (d) => [cap(d.severity), d.reaction].filter(Boolean).join(' · '), date: (d) => d.noted,
  },
  immunization: {
    label: 'Vaccine', plural: 'Vaccines', icon: 'shield',
    fields: [
      { k: 'vaccine', label: 'Vaccine', required: true, placeholder: 'e.g. Flu, Rabies, DHPP' },
      { k: 'date', label: 'Given on', type: 'date', required: true },
      { k: 'dose', label: 'Dose number' },
      { k: 'lot', label: 'Lot number' },
      { k: 'givenBy', label: 'Given by' },
      { k: 'tag', label: 'Tag number', pet: true },
      { k: 'due', label: 'Next due', type: 'date' },
      notes,
    ],
    title: (d) => d.vaccine, sub: (d) => (d.due ? `Next due ${fmtDate(d.due)}` : d.givenBy || ''), date: (d) => d.date,
  },
  result: {
    label: 'Test result', plural: 'Test results', icon: 'flask',
    fields: [
      { k: 'test', label: 'Test', required: true, placeholder: 'e.g. Hemoglobin A1c' },
      { k: 'value', label: 'Result', placeholder: 'e.g. 5.6' },
      { k: 'unit', label: 'Unit', placeholder: 'e.g. %' },
      { k: 'range', label: 'Normal range', placeholder: 'e.g. 4.0–5.6' },
      { k: 'flag', label: 'Flag', type: 'select', options: opt('normal', 'high', 'low', 'abnormal'), default: 'normal' },
      { k: 'date', label: 'Date', type: 'date', required: true },
      { k: 'orderedBy', label: 'Ordered by' },
      notes,
    ],
    title: (d) => d.test, sub: (d) => [[d.value, d.unit].filter(Boolean).join(' '), d.flag && d.flag !== 'normal' ? cap(d.flag) : ''].filter(Boolean).join(' · '), date: (d) => d.date,
  },
  vital: {
    label: 'Measurement', plural: 'Measurements', icon: 'gauge',
    fields: [
      { k: 'type', label: 'Measurement', type: 'select', options: VITAL_TYPES.map(({ value, label }) => ({ value, label })), default: 'blood-pressure' },
      { k: 'value', label: 'Value', type: 'number', required: true, labelFor: (d) => (d.type === 'blood-pressure' ? 'Systolic (top number)' : 'Value') },
      { k: 'value2', label: 'Diastolic (bottom number)', type: 'number', when: (d) => d.type === 'blood-pressure' },
      { k: 'unit', label: 'Unit', placeholder: 'Leave blank for the usual unit' },
      { k: 'date', label: 'Date', type: 'date', required: true },
      notes,
    ],
    title: (d) => VITAL_TYPES.find((v) => v.value === d.type)?.label || 'Measurement',
    sub: (d) => vitalText(d), date: (d) => d.date,
  },
  visit: {
    label: 'Appointment', plural: 'Appointments', icon: 'calendar',
    fields: [
      { k: 'date', label: 'When', type: 'datetime-local', required: true },
      { k: 'type', label: 'Kind of visit', type: 'select', optionsFor: (kind) => VISIT_TYPES[kind].map((v) => ({ value: v, label: v })) },
      { k: 'provider', label: 'With', placeholder: 'Doctor, dentist, vet…' },
      { k: 'reason', label: 'Reason' },
      { k: 'status', label: 'Status', type: 'select', options: opt(['planned', 'Upcoming'], ['finished', 'Done'], ['cancelled', 'Cancelled']), default: 'finished' },
      { k: 'summary', label: 'What they said', type: 'textarea', placeholder: 'Diagnosis, findings, anything you want to remember' },
      { k: 'instructions', label: 'Instructions', type: 'textarea', placeholder: 'What to do next' },
      { k: 'followUp', label: 'Follow up by', type: 'date' },
      { k: 'questions', label: 'Questions for next time', type: 'textarea' },
    ],
    title: (d) => d.type || 'Appointment', sub: (d) => [d.provider, d.reason].filter(Boolean).join(' · '), date: (d) => d.date,
  },
  procedure: {
    label: 'Procedure', plural: 'Procedures and surgeries', icon: 'scalpel',
    fields: [
      { k: 'name', label: 'Procedure', required: true, placeholder: 'e.g. Hip replacement, crown, spay' },
      { k: 'type', label: 'Type', type: 'select', options: opt('surgery', ['dental', 'Dental work'], 'imaging', ['implant', 'Implant or device'], 'other'), default: 'surgery' },
      { k: 'date', label: 'Date', type: 'date' },
      { k: 'provider', label: 'Done by' },
      { k: 'site', label: 'Body part or tooth' },
      notes,
    ],
    title: (d) => d.name, sub: (d) => [cap(d.type), d.provider].filter(Boolean).join(' · '), date: (d) => d.date,
  },
  vision: {
    label: 'Vision prescription', plural: 'Vision prescriptions', icon: 'eye', person: true,
    fields: [
      { k: 'type', label: 'For', type: 'select', options: opt('glasses', 'contacts'), default: 'glasses' },
      { k: 'date', label: 'Written on', type: 'date', required: true },
      { k: 'odSph', label: 'Right eye (OD) sphere' }, { k: 'odCyl', label: 'OD cylinder' }, { k: 'odAxis', label: 'OD axis' }, { k: 'odAdd', label: 'OD add' },
      { k: 'osSph', label: 'Left eye (OS) sphere' }, { k: 'osCyl', label: 'OS cylinder' }, { k: 'osAxis', label: 'OS axis' }, { k: 'osAdd', label: 'OS add' },
      { k: 'pd', label: 'Pupil distance (PD)' },
      { k: 'provider', label: 'Prescribed by' },
      { k: 'expires', label: 'Expires', type: 'date' },
      notes,
    ],
    title: (d) => `${cap(d.type || 'glasses')} prescription`, sub: (d) => `OD ${d.odSph || '—'} / OS ${d.osSph || '—'}`, date: (d) => d.date,
  },
  document: {
    label: 'Document', plural: 'Documents', icon: 'file',
    fields: [
      { k: 'title', label: 'Title', required: true },
      { k: 'type', label: 'Type', type: 'select', optionsFor: (kind) => DOCUMENT_TYPES[kind].map((v) => ({ value: v, label: v })) },
      { k: 'date', label: 'Date', type: 'date' },
      { k: 'provider', label: 'From' },
      { k: 'file', label: 'File', type: 'file' },
      notes,
    ],
    title: (d) => d.title, sub: (d) => [d.type, d.file ? fmtSize(d.file.size) : ''].filter(Boolean).join(' · '), date: (d) => d.date,
  },
  provider: {
    label: 'Care team member', plural: 'Care team', icon: 'people',
    fields: [
      { k: 'name', label: 'Name', required: true, placeholder: 'Person or practice' },
      { k: 'role', label: 'Role', type: 'select', optionsFor: (kind) => PROVIDER_ROLES[kind].map((v) => ({ value: v, label: v })) },
      { k: 'organization', label: 'Practice or clinic' },
      { k: 'phone', label: 'Phone', type: 'tel' },
      { k: 'email', label: 'Email', type: 'email' },
      { k: 'address', label: 'Address', type: 'textarea' },
      { k: 'portal', label: 'Patient portal link', type: 'url' },
      { k: 'current', label: 'Current', type: 'select', options: opt(['yes', 'Current'], ['no', 'Former']), default: 'yes' },
      notes,
    ],
    title: (d) => d.name, sub: (d) => [d.role, d.organization].filter(Boolean).join(' · '),
  },
  insurance: {
    label: 'Insurance', plural: 'Insurance', icon: 'card',
    fields: [
      { k: 'type', label: 'Covers', type: 'select', options: opt('medical', 'dental', 'vision', 'pharmacy', 'pet', 'other'), default: 'medical' },
      { k: 'carrier', label: 'Insurer', required: true },
      { k: 'plan', label: 'Plan' },
      { k: 'member', label: 'Member ID' },
      { k: 'group', label: 'Group number' },
      { k: 'phone', label: 'Phone', type: 'tel' },
      { k: 'holder', label: 'Policy holder' },
      { k: 'card', label: 'Card photo', type: 'file' },
      notes,
    ],
    title: (d) => d.carrier, sub: (d) => [cap(d.type), d.member ? `ID ${d.member}` : ''].filter(Boolean).join(' · '),
  },
  family: {
    label: 'Family history', plural: 'Family history', icon: 'tree', person: true,
    fields: [
      { k: 'relation', label: 'Relative', required: true, placeholder: 'e.g. Mother' },
      { k: 'condition', label: 'Condition', required: true },
      { k: 'age', label: 'Age when diagnosed', type: 'number' },
      notes,
    ],
    title: (d) => `${d.relation}: ${d.condition}`, sub: (d) => (d.age ? `Diagnosed at ${d.age}` : ''),
  },
  contact: {
    label: 'Contact', plural: 'Emergency contacts', icon: 'phone',
    fields: [
      { k: 'name', label: 'Name', required: true },
      { k: 'relation', label: 'Relationship' },
      { k: 'phone', label: 'Phone', type: 'tel' },
      { k: 'email', label: 'Email', type: 'email' },
      notes,
    ],
    title: (d) => d.name, sub: (d) => [d.relation, d.phone].filter(Boolean).join(' · '),
  },
  note: {
    label: 'Note', plural: 'Notes and journal', icon: 'note',
    fields: [
      { k: 'title', label: 'Title', required: true, placeholder: 'e.g. Headaches after lunch' },
      { k: 'date', label: 'Date', type: 'date' },
      { k: 'body', label: 'Note', type: 'textarea' },
    ],
    title: (d) => d.title, sub: (d) => (d.body || '').slice(0, 80), date: (d) => d.date,
  },
};

/** Which record kinds appear for a person or a pet, in display order. */
export const ORDER = {
  person: ['visit', 'medication', 'condition', 'allergy', 'immunization', 'result', 'vital', 'procedure', 'vision', 'document', 'provider', 'insurance', 'family', 'contact', 'note'],
  pet: ['visit', 'medication', 'condition', 'allergy', 'immunization', 'result', 'vital', 'procedure', 'document', 'provider', 'insurance', 'contact', 'note'],
};

export const PET_LABELS = { medication: 'Medicines and preventatives', vital: 'Weight and measurements', provider: 'Vet and care team', contact: 'Emergency contacts' };
export const pluralFor = (kind, profileKind) => (profileKind === 'pet' && PET_LABELS[kind]) || KINDS[kind].plural;

export const PROFILE_FIELDS = {
  person: [
    { k: 'name', label: 'Name', required: true },
    { k: 'birthDate', label: 'Date of birth', type: 'date' },
    { k: 'sex', label: 'Sex', type: 'select', options: opt(['', 'Prefer not to say'], 'female', 'male', 'intersex', 'other') },
    { k: 'bloodType', label: 'Blood type', type: 'select', options: opt(['', 'Not known'], 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-').map((o) => ({ ...o, label: o.value || o.label })) },
    { k: 'languages', label: 'Preferred language' },
    { k: 'organDonor', label: 'Organ donor', type: 'select', options: opt(['', 'Not recorded'], 'yes', 'no') },
    { k: 'notes', label: 'Important notes for anyone treating me', type: 'textarea', placeholder: 'e.g. Has a pacemaker; hard of hearing; advance directive on file' },
  ],
  pet: [
    { k: 'name', label: 'Name', required: true },
    { k: 'species', label: 'Species', placeholder: 'e.g. Dog, Cat, Rabbit', required: true },
    { k: 'breed', label: 'Breed' },
    { k: 'birthDate', label: 'Birthday (or best guess)', type: 'date' },
    { k: 'sex', label: 'Sex', type: 'select', options: opt(['', 'Not recorded'], 'female', 'male') },
    { k: 'neutered', label: 'Spayed or neutered', type: 'select', options: opt(['', 'Not recorded'], 'yes', 'no') },
    { k: 'color', label: 'Color and markings' },
    { k: 'microchip', label: 'Microchip number' },
    { k: 'license', label: 'License or tag number' },
    { k: 'diet', label: 'Food and feeding', type: 'textarea' },
    { k: 'behavior', label: 'Handling and behavior notes', type: 'textarea', placeholder: 'e.g. Nervous at the vet; muzzle for nail trims' },
    { k: 'notes', label: 'Other notes', type: 'textarea' },
  ],
};

// ---- what a stored record may hold ----
// Records come from every member's device and the views put their values into the page. An object or a
// list where the page shows text could set attributes instead of showing text, and lists or file
// references of the wrong shape break the views, so a record holding one is not used (the profile says
// how many it could not read). Everything else is used as this app and earlier versions write it: text
// up to TEXT_LIMIT characters (transcript lines have no limit of their own), numbers and true/false where
// text is expected (shown as text), values outside a choice list, and plain values in fields this version
// does not know. Kinds it does not know are not used.

export const TEXT_LIMIT = 1000000;
const BAD = Symbol('bad');
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const scalar = (v) => (typeof v === 'number' ? Number.isFinite(v) : typeof v === 'boolean');
/** Text as the views use it: numbers and true/false become text. */
const text = (max = TEXT_LIMIT) => (v) => (typeof v === 'string' ? (v.length <= max ? v : BAD) : scalar(v) ? String(v) : BAD);
/** A plain value kept as it is: number fields, times, counts. */
const plain = (v) => (typeof v === 'string' ? (v.length <= TEXT_LIMIT ? v : BAD) : scalar(v) ? v : BAD);
const oneOf = (values) => (v) => (values.includes(v) ? v : BAD);
const listOf = (item) => (v) => { if (!Array.isArray(v)) return BAD; const out = v.map(item); return out.includes(BAD) ? BAD : out; };
/** An object with `fields` checked as given and other fields as `rest`; null stays null. Fields are copied as own properties. */
const shape = (fields, { rest = text(), required = [] } = {}) => (v) => {
  if (!isObject(v) || required.some((k) => v[k] == null)) return BAD;
  const out = Object.entries(v).map(([k, x]) => [k, x === null ? null : (Object.hasOwn(fields, k) ? fields[k] : rest)(x)]);
  return out.some(([, x]) => x === BAD) ? BAD : Object.fromEntries(out);
};

const hash = (v) => (typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v) ? v : BAD); // 32 bytes, base64url
const fileRef = shape({ k: hash, h: listOf(hash), size: plain }, { required: ['k', 'h'] });
const COMMON = { sensitive: listOf(text()), source: shape({ verified: plain }), codes: listOf(shape({}, { required: ['system', 'code'] })) };
const EXTRA = {
  profile: { kind: oneOf(['person', 'pet']) },
  result: { value: plain }, // FHIR imports keep numbers as numbers
  immunization: { dose: plain },
  visit: {
    recordings: listOf(shape({ file: fileRef, duration: plain, markers: listOf(shape({ t: plain })), consent: shape({}) }, { required: ['file'] })),
    transcript: listOf(shape({
      t: plain, rec: plain, text: text(Infinity),
      speaker: (v) => (typeof v === 'object' ? null : text()(v)), // earlier versions stored a JSON file's speaker as it was: an object is dropped, the line kept
    }, { required: ['text'] })),
  },
  share: { createdAt: plain, expiresAt: plain, withdrawnAt: plain, count: plain, files: plain, withdrawn: plain, kinds: shape({}, { rest: plain }) },
};
const LABELS = { sensitive: 'Private', source: 'Imported from', codes: 'Codes', recordings: 'Recordings', transcript: 'Transcript', kind: 'Kind', recipient: 'Who will receive it', purpose: 'Reason' };
const fieldCheck = (f) => (f.type === 'number' ? plain : f.type === 'file' ? fileRef : text());
const checks = (fields, extra) => ({ ...COMMON, ...Object.fromEntries(fields.map((f) => [f.k, fieldCheck(f)])), ...extra });
const fieldsOf = (kind) => (kind === 'profile' ? [...PROFILE_FIELDS.person, ...PROFILE_FIELDS.pet] : KINDS[kind]?.fields || []);
const RECORDS = {
  ...Object.fromEntries(Object.keys(KINDS).map((kind) => [kind, shape(checks(fieldsOf(kind), EXTRA[kind]), { rest: plain })])),
  profile: shape(checks(fieldsOf('profile'), EXTRA.profile), { rest: plain }),
  share: shape(checks([], EXTRA.share), { rest: plain }),
};

/**
 * A record as stored (after JSON), as the views use it: `data` with text fields as text, or null when
 * `bad` names the first field that holds what no view can show ('kind' for a kind this version does not know).
 */
export function readRecord(kind, data) {
  if (!Object.hasOwn(RECORDS, kind)) return { data: null, bad: 'kind' };
  const out = RECORDS[kind](data);
  if (out !== BAD) return { data: out, bad: null };
  return { data: null, bad: isObject(data) ? Object.keys(data).find((k) => RECORDS[kind]({ [k]: data[k] }) === BAD) ?? 'data' : 'data' };
}
export const badField = (kind, data) => readRecord(kind, data).bad;

/** Why a record cannot be saved, in words: the field's label and, for text, the limit. */
export function unfit(kind, data, k) {
  const label = fieldsOf(kind).find((f) => f.k === k)?.label || LABELS[k] || k;
  return typeof data?.[k] === 'string' && data[k].length > TEXT_LIMIT
    ? `"${label}" is longer than ${TEXT_LIMIT.toLocaleString('en-US')} characters`
    : `"${label}" holds a value this app cannot show`;
}

/** The notice a profile shows while some of its entries, or their latest changes, could not be read. */
export const unreadNotice = (n) => (n ? `${n} ${n === 1 ? 'entry' : 'entries'} could not be read by this version of Evolve Health. Where an older copy exists, it is shown instead. Updating the app may help.` : null);
/** What an entry's page says, and saving it asks about, while its latest change could not be read. */
export const STALE_NOTICE = 'A newer change to this entry could not be read by this version of Evolve Health, so this is the older copy. Changing or deleting it here replaces the newer change on every device.';

// ---- display helpers ----

export function cap(s) { return s ? String(s)[0].toUpperCase() + String(s).slice(1).replace(/-/g, ' ') : ''; }

const pad = (n) => String(n).padStart(2, '0');
/** The day it is here, as YYYY-MM-DD (toISOString gives the day in UTC, which is tomorrow or yesterday for part of the day). */
export const localDay = (d = new Date()) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
/** A year, or a month of a year, as imports may give a date ("2019", "2019-03"). */
export const PARTIAL_DATE = /^\d{4}(-(0[1-9]|1[0-2]))?$/;

/**
 * Every date the app shows, one way ("Mar 14, 2026" in US English): a YYYY-MM-DD day, an ISO time or a timestamp.
 * A month or a year alone is shown as just that ("Mar 2019", "2019"), never as a day.
 */
export function fmtDate(value, withTime = false) {
  if (!value) return '';
  if (typeof value === 'string' && PARTIAL_DATE.test(value)) {
    const [y, m] = value.split('-').map(Number);
    return m ? new Date(y, m - 1, 1).toLocaleDateString(undefined, { year: 'numeric', month: 'short' }) : value;
  }
  const day = typeof value === 'string' && value.length === 10;
  const d = new Date(day ? `${value}T12:00:00` : value);
  if (Number.isNaN(d.getTime())) return value;
  const opts = { year: 'numeric', month: 'short', day: 'numeric' };
  if (withTime && !day) return d.toLocaleString(undefined, { ...opts, hour: 'numeric', minute: '2-digit' });
  return d.toLocaleDateString(undefined, opts);
}

/** "1 record", "2 records". */
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function fmtSize(n) {
  if (!n && n !== 0) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}

export function vitalText(d) {
  const meta = VITAL_TYPES.find((v) => v.value === d.type);
  const unit = d.unit || meta?.unit || '';
  return d.type === 'blood-pressure' ? `${d.value ?? '—'}/${d.value2 ?? '—'} ${unit}` : `${d.value ?? '—'} ${unit}`.trim();
}

export function ageFrom(birthDate, at = new Date()) {
  if (!birthDate) return null;
  const b = new Date(`${birthDate}T12:00:00`);
  let years = at.getFullYear() - b.getFullYear();
  const m = at.getMonth() - b.getMonth();
  if (m < 0 || (m === 0 && at.getDate() < b.getDate())) years--;
  if (years < 2) {
    const months = Math.max(0, (at.getFullYear() - b.getFullYear()) * 12 + at.getMonth() - b.getMonth() - (at.getDate() < b.getDate() ? 1 : 0));
    return months < 24 ? `${months} month${months === 1 ? '' : 's'}` : `${years} years`;
  }
  return `${years}`;
}

export const recordTitle = (r) => KINDS[r.kind]?.title(r.data) || r.kind;
export const recordSub = (r) => KINDS[r.kind]?.sub?.(r.data) || '';
export const recordDate = (r) => KINDS[r.kind]?.date?.(r.data) || '';
export const isSensitive = (r) => Array.isArray(r.data?.sensitive) && r.data.sensitive.length > 0;
export const isActive = (r) => {
  const d = r.data;
  if (r.kind === 'medication') return d.status !== 'stopped';
  if (r.kind === 'condition') return d.status !== 'resolved';
  if (r.kind === 'provider') return d.current !== 'no';
  return true;
};

/** Short, dated entries for the timeline view, newest first. */
export function timeline(space) {
  return space.list().filter((r) => KINDS[r.kind] && recordDate(r)).map((r) => ({ r, date: recordDate(r) }))
    .sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
}

export function searchRecords(space, query) {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  return space.list().filter((r) => KINDS[r.kind] && JSON.stringify(r.data).toLowerCase().includes(q));
}
