// Add and edit forms for records and profiles, generated from the field lists in health/model.mjs.
import { h, icon, button, field, toast, pickFiles, readFileBytes, confirmDialog } from '../dom.mjs';
import { app as appState, go } from '../main.mjs';
import { addOptions } from './home.mjs';
import { KINDS, PROFILE_FIELDS, SENSITIVE, unaskedSensitive, sensitiveWords, fmtSize, fmtDate, localDay, PARTIAL_DATE, STALE_NOTICE } from '../../health/model.mjs';

/** Asks before saving over a newer change to `rid` that this version could not read; true to go ahead. */
export async function saveOverOk(space, rid, note) {
  return !space.hasUnread(rid) || confirmDialog('Save over a newer change?', [STALE_NOTICE, ...(note ? [note] : [])], { ok: 'Save anyway', danger: true });
}

function control(f, value, profileKind, onChange) {
  let el;
  if (f.type === 'textarea') el = h('textarea', { rows: 3, placeholder: f.placeholder });
  else if (f.type === 'select') {
    const options = f.optionsFor ? f.optionsFor(profileKind) : f.options;
    el = h('select', options.map((o) => h('option', { value: o.value }, o.label)));
    if (value !== undefined && value !== '' && !options.some((o) => o.value === value)) el.append(h('option', { value }, value));
  } else el = h('input', { type: f.type || 'text', placeholder: f.placeholder, step: f.type === 'number' ? 'any' : undefined, inputmode: f.type === 'number' ? 'decimal' : undefined });
  if (value !== undefined && value !== null) el.value = String(value);
  else if (f.default !== undefined) el.value = f.default;
  if (f.required) el.required = true;
  el.addEventListener('input', onChange);
  el.addEventListener('change', onChange);
  return el;
}

// Category names inside a sentence: "mental health", "HIV and STIs".
const topics = (list) => list.map((s) => SENSITIVE[s].replace(/^[A-Z](?![A-Z])/, (c) => c.toLowerCase())).join(' or ');
/** Asks before a record about `list` is saved: true for "Mark it private", false for "Not private", undefined when closed. */
export const askPrivate = (list, note) => confirmDialog('Mark this record private?', [`It may be about ${topics(list)}.`, 'Private records are never preselected when you share, whoever you share with.', ...(note ? [note] : [])], { ok: 'Mark it private', cancel: 'Not private' });

// Fields for a new record taken from another one (a sentence of a transcript, an appointment to follow up). They are
// kept in memory, not in the address bar, which would put them in the browser's history; leaving the page drops them.
let prefill = null;
addEventListener('hashchange', () => { if (prefill?.at !== location.hash) prefill = null; });
/** Open the form for a new record of `kind` with `data` filled in. */
export function newRecord(space, kind, data) {
  prefill = { at: `#/p/${space.id}/new/${kind}`, data };
  go(prefill.at);
}

function readValue(f, el) {
  const v = el.value.trim();
  if (f.type === 'number') return v === '' ? undefined : Number(v);
  return v;
}

export async function recordForm(app, space, kindArg, rid) {
  const existing = rid ? space.get(rid) : null;
  const kind = existing?.kind || kindArg;
  const meta = KINDS[kind];
  if (!meta || !space.canWrite()) return h('div', h('h1', 'You can’t add records here'), h('p', 'Your access to this profile is view only.'));
  const pk = space.membership.kind;
  const data = existing ? structuredClone(existing.data) : {};
  if (!existing && prefill?.at === location.hash) for (const [k, v] of Object.entries(prefill.data)) if (v && !(k in data)) data[k] = v;
  if (!existing && !data.date && meta.fields.some((f) => f.k === 'date')) {
    const f = meta.fields.find((x) => x.k === 'date');
    data.date = f.type === 'datetime-local' ? new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) : localDay();
  }

  const rows = [];
  const controls = new Map();
  let newFile = null;
  let fileCleared = false;
  const sensitive = new Set(data.sensitive || []);
  const dismissed = new Set(); // words the person said are not private here, as "category:word"
  const sensitiveBoxes = new Map();
  const suggestion = h('p.hint.suggest', { 'aria-live': 'polite' });
  // Suggested from the wording, and neither ticked nor set aside yet. "Not private" sets aside the words it was about,
  // not the category, so a word written later asks again ("Hand therapy", then "started sertraline for depression").
  const pending = (v) => (pk === 'person' ? unaskedSensitive(kind, v, sensitive, dismissed) : []);
  const dismiss = (v, list) => { for (const w of sensitiveWords(kind, v)) if (list.includes(w.split(':')[0])) dismissed.add(w); };
  const saved = existing ? sensitiveWords(kind, existing.data) : new Set(); // an edit asks only about words the saved version did not have
  const mark = (list) => { for (const s of list) { sensitive.add(s); sensitiveBoxes.get(s).checked = true; } };

  const values = () => {
    const out = { ...data };
    for (const [k, { f, el, keep }] of controls) { const v = readValue(f, el); out[k] = v === '' && keep ? keep : v; }
    return out;
  };
  const refresh = () => {
    appState.hold = true;
    const v = values();
    for (const row of rows) {
      row.wrap.hidden = row.f.when ? !row.f.when(v) : false;
      if (row.f.labelFor) row.wrap.querySelector('label').textContent = row.f.labelFor(v);
    }
    const found = pending(v);
    // Rebuilt only when it changes: leaving a field refreshes too, and a button replaced on the way to a click loses the click.
    if (suggestion.dataset.for === found.join()) return;
    suggestion.dataset.for = found.join();
    suggestion.textContent = found.length ? `This may be about ${topics(found)}. ` : '';
    if (found.length) suggestion.append(button('Mark it private', () => { mark(found); refresh(); }, { small: true, iconName: 'lock' }),
      button('Not private', () => { dismiss(values(), found); refresh(); }, { small: true, kind: 'ghost' }));
  };

  for (const f of meta.fields) {
    if (f.pet && pk !== 'pet') continue;
    if (f.type === 'file') {
      const current = h('span.muted', data[f.k] ? `${data[f.k].name} (${fmtSize(data[f.k].size)})` : 'No file attached');
      const wrap = h('div.field', h('label', f.label), h('div.row', current,
        button('Choose file', async () => {
          const [file] = await pickFiles({ multiple: false, accept: f.k === 'card' ? 'image/*,application/pdf' : '' });
          if (!file) return;
          if (file.size > 200 * 1024 * 1024) { toast('Files up to 200 MB are supported', 'error'); return; }
          newFile = file; fileCleared = false;
          current.textContent = `${file.name} (${fmtSize(file.size)}) — will be encrypted when you save`;
          appState.hold = true;
        }, { small: true, iconName: 'upload' }),
        data[f.k] ? button('Remove', () => { fileCleared = true; newFile = null; current.textContent = 'File will be removed'; }, { small: true, kind: 'ghost' }) : null));
      rows.push({ f, wrap });
      continue;
    }
    const el = control(f, data[f.k], pk, refresh);
    // A date input cannot show a month or a year alone (from an import): it stays as it is unless a day is chosen.
    const keep = f.type?.startsWith('date') && PARTIAL_DATE.test(data[f.k] || '') ? data[f.k] : undefined;
    if (keep) el.required = false;
    controls.set(f.k, { f, el, keep });
    const wrap = field({ label: f.labelFor ? f.labelFor(data) : f.label + (f.required ? '' : ''), hint: keep && `Recorded as ${fmtDate(keep)}. Leave it empty to keep that, or choose a day.` }, el);
    rows.push({ f, wrap });
  }

  const sensitiveSet = pk === 'person' ? h('fieldset.sensitive',
    h('legend', icon('lock', { size: 16 }), ' Private categories'),
    h('p.hint', 'Private records are never preselected when you share, whoever you share with. Use this for anything you want to keep tightly held.'),
    h('div.check-grid', Object.entries(SENSITIVE).map(([k, label]) => {
      const box = h('input', { type: 'checkbox', checked: sensitive.has(k) });
      box.addEventListener('change', () => { if (box.checked) sensitive.add(k); else { sensitive.delete(k); dismiss(values(), [k]); } refresh(); });
      sensitiveBoxes.set(k, box);
      return h('label.check', box, ` ${label}`);
    })), suggestion) : null;

  const error = h('p.error', { role: 'alert' });
  const form = h('form.stack.record-form', {
    onSubmit: async (e) => {
      e.preventDefault();
      error.textContent = '';
      const out = values();
      for (const { f } of rows) if (f.required && f.type !== 'file' && (out[f.k] === undefined || out[f.k] === '')) { error.textContent = `${f.label} is required`; controls.get(f.k)?.el.focus(); return; }
      for (const k of Object.keys(out)) if (out[k] === '' || out[k] === undefined) delete out[k];
      if (pk === 'person') {
        // Nothing is marked private on its own: an open suggestion asks first.
        const ask = unaskedSensitive(kind, out, sensitive, new Set([...dismissed, ...saved]));
        if (ask.length) {
          const yes = await askPrivate(ask);
          if (yes === undefined) return;
          if (yes) mark(ask); else dismiss(out, ask);
          refresh();
        }
        out.sensitive = [...sensitive];
        if (!out.sensitive.length) delete out.sensitive;
      }
      if (existing && !(await saveOverOk(space, existing.rid))) return;
      const submit = form.querySelector('button[type=submit]');
      submit.disabled = true;
      try {
        const fileField = meta.fields.find((f) => f.type === 'file');
        let file = null;
        if (fileField && newFile) out[fileField.k] = file = await space.saveFile(await readFileBytes(newFile), { name: newFile.name, type: newFile.type || 'application/octet-stream' });
        else if (fileField && fileCleared) delete out[fileField.k];
        const id = await space.put(kind, out, existing?.rid, file ? [file] : []);
        const madePrivate = out.sensitive?.length && !(data.sensitive || []).length;
        toast(madePrivate ? 'Saved and marked private' : 'Saved');
        appState.hold = false;
        go(`#/p/${space.id}/r/${id}`);
      } catch (err) {
        error.textContent = err.message;
        submit.disabled = false;
      }
    },
  },
  h('a.back', { href: existing ? `#/p/${space.id}/r/${existing.rid}` : `#/p/${space.id}/k/${kind}` }, icon('back', { size: 16 }), 'Back'),
  h('h1', existing ? `Edit ${meta.label.toLowerCase()}` : `Add ${meta.label.toLowerCase()}`),
  h('div.form-grid', rows.map((r) => r.wrap)),
  sensitiveSet,
  error,
  h('div.actions.sticky-actions', button('Cancel', () => { appState.hold = false; history.back(); }), button('Save', null, { kind: 'primary', type: 'submit', iconName: 'check' })));
  queueMicrotask(refresh);
  appState.hold = false;
  const first = rows.find((r) => !r.wrap.hidden)?.wrap.querySelector('input,select,textarea');
  first?.setAttribute('autofocus', '');
  return h('div.page-inner', form);
}

export async function profileForm(app, { kind: kindArg, space } = {}) {
  const kind = space?.membership.kind || kindArg;
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  const data = space ? structuredClone(space.profile) : { ...(q.get('self') ? { name: app.vault.keyring.name || '' } : {}) };
  const controls = new Map();
  const fields = PROFILE_FIELDS[kind].map((f) => {
    const el = control(f, data[f.k], kind, () => { appState.hold = true; });
    controls.set(f.k, { f, el });
    return field({ label: f.label }, el);
  });
  const error = h('p.error', { role: 'alert' });
  const first = q.get('first') === '1';
  const welcome = first ? h('div.callout.ok', { tabindex: '-1' }, icon('check'), h('div', h('strong', 'Kit saved. Now add your first profile.'), h('p', 'Start with yourself, someone you care for, or a pet. You can add more later.'))) : null;
  const choices = first ? addOptions(kind === 'pet' ? 'pet' : q.get('self') ? 'self' : 'person') : null;
  const chose = first && document.activeElement?.closest?.('.add-options'); // the page before this one, still on screen
  const form = h('form.stack', {
    onSubmit: async (e) => {
      e.preventDefault();
      const out = { ...data, kind };
      for (const [k, { f, el }] of controls) { const v = readValue(f, el); if (v === '' || v === undefined) delete out[k]; else out[k] = v; }
      if (!out.name) { error.textContent = 'A name is required'; return; }
      if (space && !(await saveOverOk(space, 'profile'))) return;
      try {
        let target = space;
        if (space) await space.put('profile', out, 'profile');
        else target = await app.vault.createProfile(out);
        appState.hold = false;
        toast(space ? 'Saved' : `${out.name} added`);
        go(`#/p/${target.id}`);
      } catch (err) { error.textContent = err.message; }
    },
  },
  welcome,
  choices,
  h('h1', space ? 'Edit details' : kind === 'pet' ? 'Add a pet' : q.get('self') ? 'Add yourself' : 'Add a person'),
  kind === 'person' && !space && !q.get('self') ? h('p.muted', 'For a child, a parent you help care for, or anyone whose records you keep. If they want their own vault, they can create one and invite you instead.') : null,
  h('div.form-grid', fields),
  error,
  // A new profile's Cancel goes home: going back could land on the Emergency Kit page again.
  h('div.actions.sticky-actions', button('Cancel', () => { appState.hold = false; if (space) history.back(); else go('#/'); }), button(space ? 'Save' : 'Add', null, { kind: 'primary', type: 'submit', iconName: 'check' })));
  // The first profile opens at the top, so "Who is this profile for?" is not skipped; after a choice, focus stays on it.
  if (!first) fields[0]?.querySelector('input')?.setAttribute('autofocus', '');
  else if (chose) choices.querySelector('[aria-pressed=true]')?.setAttribute('autofocus', '');
  else welcome.setAttribute('autofocus', '');
  return space ? h('div.page-inner', form) : h('div.page.narrow', form);
}
