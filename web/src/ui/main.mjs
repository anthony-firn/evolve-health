// App shell: routing, rendering, auto-lock, service worker.
import { Vault } from '../core/vault.mjs';
import { supportsModernCurves } from '../lib/crypto.mjs';
import { scriptURL } from '../lib/tt.mjs';
import { fill, h, clear, icon, button, toast, confirmDialog, closeDialogs } from './dom.mjs';
import { nodeLabel } from '../core/sync.mjs';

export const app = {
  vault: null, sample: false, hold: false, pendingInvite: null, pendingKit: null, flash: null,
  appUrl: new URL('./', location.href).href.replace(/index\.html$/, ''),
};
app.viewerUrl = `${app.appUrl}share/`;

let views;
const loadViews = async () => (views ??= {
  start: await import('./views/start.mjs'),
  home: await import('./views/home.mjs'),
  profile: await import('./views/profile.mjs'),
  forms: await import('./views/forms.mjs'),
  share: await import('./views/share.mjs'),
  visit: await import('./views/visit.mjs'),
  access: await import('./views/access.mjs'),
  settings: await import('./views/settings.mjs'),
  importer: await import('./views/import.mjs'),
});

export function go(hash) {
  app.hold = false;
  if (location.hash === hash) render(); else location.hash = hash;
}

/** Parse "#/p/<id>/<section>/<arg>" into parts. */
function route() {
  const hash = location.hash.replace(/^#/, '') || '/';
  const [path, query] = hash.split('?');
  return { parts: path.split('/').filter(Boolean), query: new URLSearchParams(query || '') };
}

let renderToken = 0;
let renderQueued = false;
let navigating = 0; // the token of a navigation draw on its way
let redrawAfter = false; // a background redraw was asked for while it was
let shownLocked = false; // the page on screen was drawn with the vault locked
const lockedUnder = () => !app.vault.session && !shownLocked; // a page drawn unlocked is still up over a locked vault

export function scheduleRender() {
  if (renderQueued || (app.hold && !lockedUnder())) return;
  renderQueued = true;
  requestAnimationFrame(() => { renderQueued = false; if (!app.hold || lockedUnder()) render({ keepScroll: true }); });
}

// A background redraw (keepScroll: sync and other changes) never takes the place of a navigation draw on its way: it
// waits for it, then draws. It never redraws a locked screen either: nothing changes in the background while locked,
// and a second draw of the lock screen would take away the passphrase field its own draw focused. But when the vault
// locks under a page drawn unlocked and nothing has replaced it, the redraw replaces it, as a navigation
// does, whether or not the page holds redraws: a lock never leaves records on screen.
export async function render({ keepScroll = false } = {}) {
  if (keepScroll && !app.vault.session) { if (!shownLocked) await drawLocked(); return; }
  if (keepScroll && navigating) { redrawAfter = true; return; }
  const token = ++renderToken;
  if (!keepScroll) navigating = token;
  try { await draw(token, keepScroll); } finally {
    if (navigating === token) {
      navigating = 0;
      if (redrawAfter) { redrawAfter = false; scheduleRender(); }
    }
  }
}

// The vault locked, with no navigation, under a page drawn unlocked or one still being drawn: the locked page takes
// its place as a navigation draw, and no question about a record stays open over it.
function drawLocked() {
  closeDialogs();
  app.hold = false;
  return render();
}

async function draw(token, keepScroll) {
  const v = await loadViews();
  const { parts, query } = route();
  const vault = app.vault;
  const locked = !vault.session;
  let node;
  try {
    if (locked) {
      node = await v.start.view(app, parts, query);
    } else if (parts[0] === 'p' && parts[1]) {
      const space = vault.space(parts[1]);
      if (!space) node = h('div.page', h('h1', 'That profile is not available'), h('p', 'It may have been removed, or your access ended.'), button('Back to profiles', () => go('#/'), { kind: 'primary' }));
      else {
        const [, , section = 'overview', arg, arg2] = parts;
        const framed = (active, content) => v.profile.shell(app, space, active, content);
        if (section === 'new') node = framed(arg, await v.forms.recordForm(app, space, arg, null));
        else if (section === 'edit' && arg === 'profile') node = framed('about', await v.forms.profileForm(app, { space }));
        else if (section === 'edit') node = framed(space.get(arg)?.kind, await v.forms.recordForm(app, space, null, arg));
        else if (section === 'share') node = framed('share', await v.share.wizard(app, space, query));
        else if (section === 'record') node = framed('visit', await v.visit.recorder(app, space, arg));
        else if (section === 'access') node = framed('access', await v.access.view(app, space));
        else if (section === 'import') node = framed('import', await v.importer.view(app, space));
        else node = await v.profile.view(app, space, section, arg, arg2);
      }
    } else if (parts[0] === 'new') node = await v.forms.profileForm(app, { kind: parts[1] || 'person' });
    else if (parts[0] === 'settings') node = await v.settings.view(app, parts[1]);
    else if (parts[0] === 'kit') node = await v.start.kitPage(app, query);
    else if (parts[0] === 'accept') node = await v.access.acceptView(app);
    else node = await v.home.view(app);
  } catch (err) {
    console.error(err);
    node = h('div.page', h('h1', 'Something went wrong'), h('p.error', err.message), button('Back to start', () => go('#/'), { kind: 'primary' }));
  }
  if (token !== renderToken) return;
  if (!locked && !vault.session) return drawLocked(); // it locked while this page was being drawn
  if (keepScroll && app.hold) return; // a background redraw never replaces what is being typed
  const scroll = window.scrollY;
  const main = document.getElementById('view');
  fill(main, node);
  shownLocked = locked;
  renderChrome();
  if (keepScroll) window.scrollTo(0, scroll); else window.scrollTo(0, 0);
  if (!keepScroll) main.querySelector('[autofocus]')?.focus();
  if (removals.length) offerRemoval();
}

function renderChrome() {
  const bar = clear(document.getElementById('bar'));
  const vault = app.vault;
  const brand = h('a.brand', { href: '#/' }, icon('heart', { size: 22 }), h('span', 'Evolve Health'));
  bar.append(brand);
  if (vault.session) {
    const nodes = vault.nodesInUse();
    const states = nodes.map((n) => vault.nodeStatus.get(n));
    const failing = states.some((s) => s && !s.ok);
    const label = !nodes.length ? 'This device only' : failing ? 'Sync problem' : states.every(Boolean) ? 'Synced' : 'Syncing…';
    bar.append(h('nav.bar-actions',
      h('a.sync-pill', { href: '#/settings/sync', class: failing ? 'warn' : '', title: nodes.length ? nodes.map(nodeLabel).join(', ') : 'Records are stored only in this browser' }, icon(nodes.length ? 'sync' : 'lock', { size: 16 }), h('span', label)),
      h('a.icon-btn', { href: '#/settings', title: 'Settings', 'aria-label': 'Settings' }, icon('settings')),
      h('button.icon-btn', { type: 'button', title: 'Lock', 'aria-label': 'Lock', onClick: () => lockNow() }, icon('lock'))));
  }
  const banner = document.getElementById('banner');
  clear(banner);
  banner.hidden = !app.sample;
  if (app.sample) banner.append(h('span', 'Sample data. Nothing you enter here is saved; closing this tab erases it.'), h('a', { href: './', onClick: (e) => { e.preventDefault(); location.href = app.appUrl; } }, 'Leave the sample'));
}

export function lockNow(reason) {
  closeDialogs(); // a question about a record must not stay over the lock screen
  app.recording = false; // a recording on its page ends as the page is left (visit.mjs)
  app.vault.lock();
  if (app.sample) { location.href = app.appUrl; return; }
  if (reason) toast(reason);
  go('#/');
}

// ---- a field reached with Tab is never left under the sticky top bar or the sticky Save or Next bar (WCAG 2.4.11) ----
// app.css sets scroll-padding for this, but Chrome does not scroll for Tab when the field is already partly on screen.
let tabbing = false;
addEventListener('keydown', (e) => { tabbing = e.key === 'Tab'; }, true);
addEventListener('pointerdown', () => { tabbing = false; }, true);
addEventListener('focusin', (e) => {
  if (tabbing && e.target instanceof Element && !e.target.closest('.topbar, .sticky-actions, .sticky-bar, dialog')) e.target.scrollIntoView({ block: 'nearest' });
});

// ---- auto-lock after inactivity ----
let lastActive = Date.now();
for (const ev of ['pointerdown', 'keydown', 'scroll', 'touchstart']) addEventListener(ev, () => { lastActive = Date.now(); }, { passive: true });
export const autoLockMinutes = () => app.vault?.session?.keyring.prefs?.autoLockMinutes ?? 10;
export const SAVING_GRACE = 3; // a recording waiting on a question (app.recording === 'saving') waits this many times as long
export function autoLock() {
  if (!app.vault?.session || app.recording === true) return; // a recording goes on as long as it needs to
  const minutes = autoLockMinutes();
  if (minutes > 0 && Date.now() - lastActive > minutes * 60000 * (app.recording ? SAVING_GRACE : 1)) lockNow('Locked after a period of inactivity');
}
setInterval(autoLock, 15000);

/** Take one-time secrets (Emergency Kit, invite) out of the address bar right away. */
function captureLinks() {
  const hash = location.hash;
  if (hash.startsWith('#kit?')) { app.pendingKit = hash.slice(1); history.replaceState(null, '', `${location.pathname}#/signin`); }
  else if (hash.startsWith('#invite=')) { app.pendingInvite = hash.slice('#invite='.length); history.replaceState(null, '', `${location.pathname}#/accept`); }
}

async function boot() {
  const main = document.getElementById('view');
  if (!globalThis.crypto?.subtle || !(await supportsModernCurves()) || !globalThis.indexedDB) {
    fill(main, h('div.page.narrow', h('h1', 'This browser can’t run Evolve Health'),
      h('p', 'Evolve Health needs a current browser with modern encryption (Ed25519 and X25519 in Web Crypto) and a secure (https) connection. Recent versions of Chrome, Edge, Firefox and Safari all work.')));
    return;
  }
  captureLinks();
  addEventListener('hashchange', () => { closeDialogs(); captureLinks(); app.hold = false; app.recording = false; render(); });
  app.vault = await Vault.open();
  bindVault();
  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
    navigator.serviceWorker.register(scriptURL(`${app.appUrl}sw.js`), { scope: app.appUrl }).catch(() => {});
  }
  render();
}

export function bindVault() {
  app.vault.on((what) => {
    if (what === 'request') toast('Someone accepted an invite and is waiting for your approval');
    if (what === 'joined') toast('Access granted: a shared profile was added');
    if (what === 'lock') views?.profile.forgetSearches();
    if (what === 'undone') {
      const r = { acct: app.vault.session.acct, id: app.vault.undone.space.id, accts: app.vault.undone.accts };
      if (!removals.some((q) => q.acct === r.acct && q.id === r.id && String(q.accts) === String(r.accts))) removals.push(r);
      offerRemoval();
    }
    scheduleRender();
  });
}

// A removal made at the same moment as another change did not hold (Vault.applyMembership): offer to make it again.
// Each one waits its turn, none replaces another. An offer stays until it is answered: closed by a lock, a page change
// or Escape, it comes back on another page or after unlocking (every draw offers it: the first after unlocking can be a
// background redraw that landed first).
const removals = [];
let offering = false;
async function offerRemoval() {
  const s = app.vault.session;
  // A removal queued for a profile this account no longer holds (deleted, or its access removed) is dropped.
  const gone = (r) => r.acct === s?.acct && (!s.keyring.spaces[r.id] || Boolean(s.keyring.spaces[r.id].removed));
  for (let i = removals.length; i--;) if (gone(removals[i])) removals.splice(i, 1);
  const removal = removals.find((r) => r.acct === s?.acct && app.vault.space(r.id) && !(r.closed?.session === s && r.closed.hash === location.hash));
  if (!removal || offering) return;
  const space = app.vault.space(removal.id);
  const done = () => { const i = removals.indexOf(removal); if (i >= 0) removals.splice(i, 1); };
  let next = false;
  offering = true;
  try {
    const { accts } = removal;
    const shown = { session: s, hash: location.hash };
    const names = (await app.vault.members(space)).filter((m) => accts.includes(m.acct)).map((m) => m.name);
    if (!names.length) { done(); next = true; return; }
    const body = `${names.join(', ')} can open ${space.profile.name || 'this profile'} again: they were removed at the same moment as another change to who has access, and that change was kept. What was written here after their removal stays hidden from them.`;
    const again = await confirmDialog('A removal did not hold', body, { ok: 'Remove again', danger: true });
    if (again === undefined) { removal.closed = shown; return; }
    done();
    next = true;
    if (!again) return;
    try {
      for (const acct of accts) if (space.membership.members.some((m) => m.acct === acct)) await app.vault.removeMember(space, acct);
      toast('Removed');
    } catch (err) { toast(err.message, 'error'); }
  } finally {
    offering = false;
    if (next) offerRemoval();
  }
}

/** Swap in a different vault (the in-memory sample). */
export function useVault(vault, { sample = false } = {}) {
  app.vault = vault;
  app.sample = sample;
  bindVault();
}

boot();
