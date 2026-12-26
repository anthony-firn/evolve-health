"""End-to-end test in Chromium against a real storage node (no sample data, no mocks).

Rosa signs up, adds records and a node, invites Sam as a helper; Sam signs up from the invite,
they compare safety codes, Rosa approves; Sam records an appointment with a fake microphone;
Rosa plays it (fetched encrypted from the node), removes Sam, signs in on a second device with
her Emergency Kit, sends and withdraws a hosted pharmacy share, opens one with a PIN, and imports records;
a change this version cannot read is counted on the profile pages and marked on its entry, which asks
before saving over or deleting it.

    pip install playwright && playwright install chromium
    python3 tests/browser_test.py [--shots DIR] [--fixtures DIR]

--fixtures may point at a folder with the SMART Health Cards example file
(example-00-e-file.smart-health-card) and an HL7 C-CDA example (ccd1.xml) to import as well.
"""
import argparse
import json
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
PASS_ROSA = 'velvet-harbor-cocoa-meteor-tulip-zebra'
PASS_SAM = 'lantern-quartz-pebble-onion-violet-falcon'
CLIP = "navigator.clipboard.writeText = async (t) => { window.__copied = t; };"


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--shots')
    ap.add_argument('--fixtures')
    args = ap.parse_args()
    shots = Path(args.shots) if args.shots else None
    if shots:
        shots.mkdir(parents=True, exist_ok=True)
    port = free_port()
    data = tempfile.mkdtemp(prefix='eh-e2e-')
    server = subprocess.Popen(['node', 'node/server.mjs', '--app', 'web', '--port', str(port), '--data', data], cwd=ROOT, stdout=subprocess.DEVNULL)
    base = f'http://localhost:{port}/'
    node = f'http://localhost:{port}'
    errors = []
    try:
        time.sleep(0.6)
        with sync_playwright() as p:
            flags = ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream', '--autoplay-policy=no-user-gesture-required']
            try:  # system Chrome: Playwright's headless shell crashes on media and speech APIs
                browser = p.chromium.launch(channel='chrome', args=flags)
            except Exception:
                browser = p.chromium.launch(args=flags)

            def ctx(**kw):
                c = browser.new_context(viewport={'width': 1200, 'height': 900}, permissions=['microphone'], locale='en-US', **kw)
                c.add_init_script(CLIP)
                return c

            def page_of(c, tag):
                pg = c.new_page()
                pg.on('pageerror', lambda e: errors.append(f'{tag}: {e}'))
                pg.on('console', lambda m: errors.append(f'{tag}: {m.text}') if m.type == 'error' and 'Failed to load resource' not in m.text else None)
                return pg

            def shot(pg, name):
                if shots:
                    pg.screenshot(path=str(shots / f'{name}.png'), full_page=True)

            def copied(pg):
                return pg.evaluate('window.__copied')

            def sync(pg):
                pg.goto(base + '#/settings/sync')
                pg.click('button:has-text("Sync now")')
                pg.wait_for_timeout(400)

            def sign_up(pg, name, pw):
                pg.click('text=Create your free vault')
                pg.fill('input[autocomplete=name]', name)
                pg.fill('input[autocomplete=new-password] >> nth=0', pw)
                pg.fill('input[autocomplete=new-password] >> nth=1', pw)
                pg.check('label.check.important input')
                pg.click('button:has-text("Create vault")')
                pg.wait_for_selector('text=Evolve Health Emergency Kit', timeout=60000)

            # ---- Rosa signs up and adds records ----
            a = ctx()
            rosa = page_of(a, 'rosa')
            rosa.goto(base)
            sign_up(rosa, 'Rosa', PASS_ROSA)
            shot(rosa, 'e2e-01-kit')
            rosa.click('text=I saved it, continue')
            # the first profile can be her, someone she cares for or a pet; Cancel goes to the home screen
            expect(rosa.locator('h1')).to_have_text('Add yourself')
            expect(rosa.locator('.add-options button[aria-pressed=true]')).to_have_text('Me')
            expect(rosa.locator('.add-options button:has-text("A pet")')).to_be_visible()
            # it opens at the top, not on the name field past the choice; after a choice, focus stays on it
            expect(rosa.locator('form .callout.ok')).to_be_focused()
            rosa.click('.add-options button:has-text("A pet")')
            expect(rosa.locator('h1')).to_have_text('Add a pet')
            expect(rosa.locator('.add-options button[aria-pressed=true]')).to_be_focused()
            rosa.click('button:has-text("Cancel")')
            rosa.wait_for_selector('.add-card')
            # the home screen says who can see the records and leads to the erase control
            expect(rosa.locator('.notice')).to_contain_text('Your records open with your passphrase on this device. Other people see them only if you, or anyone with access to a profile, invites them')
            rosa.click('text=Erase the copy in this browser')
            expect(rosa.locator('#erase')).to_be_focused()
            expect(rosa.locator('.danger-zone')).to_contain_text('It does not remove:')
            expect(rosa.locator('.danger-zone')).to_contain_text('Shares you made. Withdraw hosted shares')
            expect(rosa.locator('.danger-zone')).to_contain_text('Once one expires the viewer refuses to open it, but a copy of the file that someone kept still exists.')
            expect(rosa.locator('.danger-zone')).to_contain_text('asks your sync nodes to delete it too and names any node that did not confirm')
            expect(rosa.locator('button:has-text("Erase everything in this browser")')).to_be_visible()
            expect(rosa.get_by_role('textbox', name='Your name')).to_have_value('Rosa')
            rosa.goto(base + '#/')
            rosa.click('.add-card button:has-text("Me")')
            rosa.fill('.form-grid input >> nth=0', 'Rosa Rivera')
            rosa.fill('input[type=date] >> nth=0', '1951-02-03')
            rosa.click('button:has-text("Add")')
            rosa.wait_for_selector('.emergency')
            rosa.select_option('.add-select', 'allergy')
            rosa.fill('input[placeholder="e.g. Penicillin"]', 'Sulfa drugs')
            rosa.fill('input[placeholder="e.g. Hives, swelling"]', 'Hives')
            rosa.click('button:has-text("Save")')
            rosa.wait_for_selector('h1:has-text("Sulfa drugs")')
            assert rosa.locator('.callout.private').count() == 0, 'an allergy with hives was marked private'
            sulfa_page = rosa.url
            profile_url = rosa.url.split('/r/')[0]
            pid = profile_url.split('#/p/')[1]
            # deleting a profile does not claim to end access a node may still give
            rosa.goto(profile_url + '/about')
            expect(rosa.locator('.danger-zone')).to_contain_text('People you gave access to keep what is on their devices, and can still sync the profile through any node that does not delete it.')
            expect(rosa.locator('.danger-zone')).not_to_contain_text('ends everyone')
            # a record about a private topic is marked private only when she says so
            rosa.goto(profile_url + '/new/medication')
            rosa.fill('input[placeholder="e.g. Lisinopril"]', 'Sertraline')
            rosa.click('form.record-form button[type=submit]')
            expect(rosa.locator('dialog')).to_contain_text('It may be about mental health.')
            rosa.click('dialog button:has-text("Mark it private")')
            rosa.wait_for_selector('h1:has-text("Sertraline")')
            expect(rosa.locator('.callout.private')).to_contain_text('Mental health')
            # a search stays out of the address bar, and so out of the browser's history
            rosa.fill('input[aria-label="Search this profile"]', 'Sertraline')
            rosa.press('input[aria-label="Search this profile"]', 'Enter')
            expect(rosa.locator('.row-link:has-text("Sertraline")')).to_be_visible()
            assert rosa.url == profile_url + '/search', rosa.url
            expect(rosa.locator('input[aria-label="Search this profile"]')).to_have_value('Sertraline')
            # and a lock forgets it
            rosa.click('button[aria-label=Lock]')
            rosa.fill('input[autocomplete=current-password]', PASS_ROSA)
            rosa.click('button:has-text("Unlock")')
            rosa.wait_for_selector('.profile-card:has-text("Rosa Rivera")', timeout=60000)
            rosa.goto(profile_url + '/search')
            expect(rosa.locator('input[aria-label="Search this profile"]')).to_have_value('')
            expect(rosa.locator('.row-link:has-text("Sertraline")')).to_have_count(0)
            # "Not private" beside the categories sets aside the words it was about; a new word asks again
            rosa.goto(profile_url + '/new/condition')
            rosa.fill('input[placeholder="e.g. Asthma"]', 'Hand therapy')
            expect(rosa.locator('.suggest')).to_contain_text('This may be about mental health.')
            rosa.click('.suggest button:has-text("Not private")')
            expect(rosa.locator('.suggest')).to_have_text('')
            rosa.fill('form.record-form textarea', 'Started sertraline for depression')
            expect(rosa.locator('.suggest')).to_contain_text('This may be about mental health.')
            # the question opens on its heading, so a second Enter does not answer it; Escape goes back to the form
            rosa.press('input[placeholder="e.g. Asthma"]', 'Enter')
            expect(rosa.locator('dialog h2')).to_be_focused()
            rosa.keyboard.press('Enter')
            expect(rosa.locator('dialog')).to_contain_text('It may be about mental health.')
            rosa.keyboard.press('Escape')
            expect(rosa.locator('dialog')).to_have_count(0)
            expect(rosa.locator('input[placeholder="e.g. Asthma"]')).to_have_value('Hand therapy')
            rosa.click('form.record-form button[type=submit]')
            rosa.click('dialog button:has-text("Not private")')
            rosa.wait_for_selector('h1:has-text("Hand therapy")')
            assert rosa.locator('.callout.private').count() == 0, 'saved as private after "Not private"'
            # an edit asks only about words the saved version did not have
            rosa.click('.record button:has-text("Edit")')
            rosa.fill('form.record-form textarea', 'Started sertraline for depression. PrEP refill next week.')
            rosa.click('form.record-form button[type=submit]')
            expect(rosa.locator('dialog')).to_contain_text('It may be about HIV and STIs.')
            rosa.click('dialog button:has-text("Mark it private")')
            rosa.wait_for_selector('h1:has-text("Hand therapy")')
            expect(rosa.locator('.callout.private')).to_have_text('Private: HIV and STIs. Never preselected when you share.')
            # a question does not stay open over the lock screen, and nothing it asked about is saved
            rosa.goto(profile_url + '/new/medication')
            rosa.fill('input[placeholder="e.g. Lisinopril"]', 'Prozac')
            rosa.click('form.record-form button[type=submit]')
            expect(rosa.locator('dialog')).to_contain_text('It may be about mental health.')
            rosa.evaluate("import('./src/ui/main.mjs').then((m) => m.lockNow())")
            expect(rosa.locator('dialog')).to_have_count(0)
            rosa.fill('input[autocomplete=current-password]', PASS_ROSA)
            rosa.click('button:has-text("Unlock")')
            rosa.wait_for_selector('.profile-card:has-text("Rosa Rivera")', timeout=60000)
            rosa.goto(profile_url + '/k/medication')
            rosa.wait_for_selector('.row-link')
            assert 'Prozac' not in rosa.inner_text('.profile-main'), 'a record was saved behind the lock screen'
            # an import offers "Mark it private" ticked; unticked, the record comes in unmarked
            rosa.goto(profile_url + '/import')
            # emptied again, the box no longer holds back redraws
            rosa.fill('.importer textarea', 'x')
            rosa.fill('.importer textarea', '')
            rosa.evaluate("import('./src/ui/main.mjs').then(({ app }) => { document.querySelector('.importer textarea').dataset.drawn = 'before'; app.vault.emit('sync'); })")
            expect(rosa.locator('.importer textarea:not([data-drawn])')).to_have_count(1)
            rosa.fill('.importer textarea', json.dumps({'resourceType': 'Bundle', 'type': 'collection', 'entry': [
                {'resource': {'resourceType': 'Condition', 'code': {'text': 'Generalized anxiety disorder'}, 'onsetDateTime': '2019-03'}},
                {'resource': {'resourceType': 'Condition', 'code': {'text': 'Chlamydial infection'}}}]}))
            # a background sync while text is in the box does not redraw the page and empty it
            rosa.evaluate("import('./src/ui/main.mjs').then(({ app }) => { app.vault.emit('sync'); return new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))); })")
            expect(rosa.locator('.importer textarea')).not_to_have_value('')
            rosa.click('button:has-text("Read pasted text")')
            rosa.wait_for_selector('text=Review the import')
            expect(rosa.locator('.importer li:has-text("Generalized anxiety") label.check.small')).to_contain_text('Mark it private: Mental health')
            unticked = rosa.locator('.importer li:has-text("Chlamydial infection") label.check.small')
            expect(unticked).to_contain_text('Mark it private: HIV and STIs')
            unticked.locator('input').uncheck()
            rosa.click('button:has-text("Import 2 records")')
            rosa.wait_for_selector('h1:has-text("Timeline")', timeout=20000)
            for name, private in [('Generalized anxiety disorder', 'Mental health'), ('Chlamydial infection', None)]:
                rosa.goto(profile_url + '/k/condition')
                rosa.click(f'.row-link:has-text("{name}")')
                rosa.wait_for_selector(f'h1:has-text("{name}")')
                if private:
                    expect(rosa.locator('.callout.private')).to_contain_text(private)
                else:
                    assert rosa.locator('.callout.private').count() == 0, f'{name} was marked private after unticking'
            # an edit keeps a month the import gave, unless a day is chosen
            rosa.goto(profile_url + '/k/condition')
            rosa.click('.row-link:has-text("Generalized anxiety disorder")')
            rosa.click('.record button:has-text("Edit")')
            expect(rosa.locator('form.record-form')).to_contain_text('Recorded as Mar 2019. Leave it empty to keep that, or choose a day.')
            rosa.click('form.record-form button[type=submit]')
            rosa.wait_for_selector('h1:has-text("Generalized anxiety disorder")')
            assert rosa.evaluate("(id) => import('./src/ui/main.mjs').then(({ app }) => app.vault.space(id).list('condition').find((c) => c.data.name === 'Generalized anxiety disorder').data.onset)", pid) == '2019-03'
            # recording a "Therapy or counseling" appointment asks the same question
            def visits():
                return rosa.evaluate("(id) => import('./src/ui/main.mjs').then(({ app }) => app.vault.space(id).list('visit').length)", pid)
            def record_therapy():
                rosa.goto(profile_url + '/record')
                rosa.select_option('.form-grid select', 'Therapy or counseling')
                rosa.check('.consent input[type=checkbox]')
                rosa.click('button:has-text("Start recording")')
                rosa.wait_for_selector('text=Mark a moment')
                rosa.wait_for_timeout(1200)
                rosa.click('button:has-text("Stop and save")')
                expect(rosa.locator('dialog')).to_contain_text('It may be about mental health.')
            # leaving the page, or locking, while it records ends the recording: the microphone goes off and
            # auto-lock works again
            rosa.evaluate("""() => import('./src/ui/main.mjs').then(({ app }) => {
                window.__app = app;
                window.__mics = [];
                const get = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
                navigator.mediaDevices.getUserMedia = async (c) => { const s = await get(c); window.__mics.push(...s.getTracks()); return s; };
            })""")
            mic_off = "() => window.__app.recording === false && window.__mics.length > 0 && window.__mics.every((t) => t.readyState === 'ended')"
            for leave in [rosa.go_back, lambda: rosa.click('button[aria-label=Lock]')]:
                rosa.goto(profile_url + '/record')
                rosa.check('.consent input[type=checkbox]')
                rosa.click('button:has-text("Start recording")')
                rosa.wait_for_selector('text=Mark a moment')
                assert rosa.evaluate("() => window.__app.recording && window.__mics.some((t) => t.readyState === 'live')")
                leave()
                rosa.wait_for_function(mic_off)
            def unlock_rosa():
                rosa.fill('input[autocomplete=current-password]', PASS_ROSA)
                rosa.click('button:has-text("Unlock")')
                rosa.wait_for_selector('.profile-card:has-text("Rosa Rivera")', timeout=60000)
            unlock_rosa()
            # so does leaving, cancelling or locking while the browser is still opening the microphone (its permission
            # prompt) or the wake lock: nothing records out of sight once they arrive. A double click on Start opens one
            # microphone. The test holds both back and lets them through, so the order is forced, not timed.
            rosa.evaluate("""() => {
                const get = navigator.mediaDevices.getUserMedia;
                Object.assign(window, { __gates: [], __wakes: [], __released: 0, __hashes: 0 });
                addEventListener('hashchange', () => { window.__hashes++; }); // runs after the app's own listeners
                navigator.mediaDevices.getUserMedia = (c) => new Promise((go) => window.__gates.push(go)).then(() => get(c));
                Object.defineProperty(navigator, 'wakeLock', { configurable: true, value: { request: () =>
                    new Promise((go) => window.__wakes.push(go)).then(() => ({ release: async () => { window.__released++; } })) } });
                window.__ungate = () => { navigator.mediaDevices.getUserMedia = get; delete navigator.wakeLock; };
            }""")
            let_through = "(held) => window[held].splice(0).forEach((go) => go())"
            mic_off_since = "(n) => window.__app.recording === false && window.__mics.length > n && window.__mics.every((t) => t.readyState === 'ended')"
            lock = lambda: rosa.click('button[aria-label=Lock]')
            for leave, held in [(rosa.go_back, '__gates'), (lambda: rosa.click('button:has-text("Cancel")'), '__gates'), (lock, '__gates'), (lock, '__wakes')]:
                rosa.goto(profile_url + '/record')
                rosa.check('.consent input[type=checkbox]')
                mics = rosa.evaluate("() => window.__mics.length")
                rosa.click('button:has-text("Start recording")')
                rosa.wait_for_function("() => window.__gates.length === 1")
                if held == '__wakes':
                    rosa.evaluate(let_through, '__gates')
                    rosa.wait_for_function("() => window.__wakes.length === 1")
                hashes = rosa.evaluate("() => window.__hashes")
                leave()
                rosa.wait_for_function("(n) => window.__hashes > n", arg=hashes)  # the app has seen the page change
                if held == '__wakes':
                    rosa.wait_for_function(mic_off_since, arg=mics)  # off at once, before the wake lock settles
                rosa.evaluate(let_through, held)
                rosa.wait_for_function(mic_off_since, arg=mics)
                expect(rosa.locator('text=Mark a moment')).to_have_count(0)
                if held == '__wakes':
                    rosa.wait_for_function("() => window.__released === 1")  # the wake lock is let go too
                if leave is lock:
                    expect(rosa.locator('input[autocomplete=current-password]')).to_be_visible()
                    unlock_rosa()
            rosa.goto(profile_url + '/record')
            rosa.check('.consent input[type=checkbox]')
            mics = rosa.evaluate("() => window.__mics.length")
            rosa.dblclick('button:has-text("Start recording")')
            assert rosa.evaluate("() => window.__gates.length") == 1, 'a double click on Start asked for the microphone twice'
            rosa.evaluate(let_through, '__gates')
            rosa.wait_for_function("() => window.__wakes.length === 1")
            rosa.evaluate(let_through, '__wakes')
            rosa.wait_for_selector('text=Mark a moment')
            rosa.go_back()
            rosa.wait_for_function(mic_off_since, arg=mics)
            rosa.evaluate("() => window.__ungate()")
            before = visits()
            # a lock while it asks saves nothing
            record_therapy()
            rosa.evaluate("import('./src/ui/main.mjs').then((m) => m.lockNow())")
            expect(rosa.locator('dialog')).to_have_count(0)
            rosa.fill('input[autocomplete=current-password]', PASS_ROSA)
            rosa.click('button:has-text("Unlock")')
            rosa.wait_for_selector('.profile-card:has-text("Rosa Rivera")', timeout=60000)
            assert visits() == before, 'a recording was saved after the vault locked during its question'
            # a lock while it is encrypting, before the question, asks nothing over the lock screen and saves nothing;
            # nor does a lock after the question is answered, before the appointment is written
            rosa.goto(profile_url + '/record')
            rosa.select_option('.form-grid select', 'Therapy or counseling')
            rosa.check('.consent input[type=checkbox]')
            rosa.click('button:has-text("Start recording")')
            rosa.wait_for_selector('text=Mark a moment')
            rosa.evaluate("""() => import('./src/ui/main.mjs').then((m) => {
                const stop = MediaRecorder.prototype.stop;
                MediaRecorder.prototype.stop = function () { MediaRecorder.prototype.stop = stop; m.lockNow(); return stop.call(this); };
            })""")
            rosa.click('button:has-text("Stop and save")')
            expect(rosa.locator('input[autocomplete=current-password]')).to_be_visible()
            rosa.wait_for_function("() => window.__mics.every((t) => t.readyState === 'ended')")  # the recorder has stopped
            rosa.wait_for_timeout(500)  # and a question would have followed by now
            expect(rosa.locator('dialog')).to_have_count(0)
            unlock_rosa()
            assert visits() == before, 'a recording was saved after the vault locked while it was encrypting'
            chunks = "(id) => import('./src/ui/main.mjs').then(({ app }) => app.vault.db.blobHashes(id)).then((h) => h.length)"
            kept = rosa.evaluate(chunks, pid)
            record_therapy()
            rosa.evaluate("""(id) => import('./src/ui/main.mjs').then((m) => {
                const space = m.app.vault.space(id), save = space.saveFile;
                space.saveFile = async function (...a) { delete this.saveFile; const file = await save.apply(this, a); m.lockNow(); return file; };
            })""", pid)
            rosa.click('dialog button:has-text("Mark it private")')
            expect(rosa.locator('input[autocomplete=current-password]')).to_be_visible()
            unlock_rosa()
            assert visits() == before, 'a recording was saved after the vault locked before it was written'
            assert rosa.evaluate(chunks, pid) == kept, 'the encrypted parts of a recording no record holds were kept'
            # auto-lock never stops a recording, waits three times as long while its question is open (which says so),
            # then locks and saves nothing; the clock is moved forward rather than waited for
            idle = """(minutes) => import('./src/ui/main.mjs').then((m) => {
                const now = Date.now;
                Date.now = () => now() + minutes * 60000;
                try { m.autoLock(); } finally { Date.now = now; }
                return Boolean(m.app.vault.session);
            })"""
            rosa.goto(profile_url + '/record')
            rosa.select_option('.form-grid select', 'Therapy or counseling')
            rosa.check('.consent input[type=checkbox]')
            rosa.click('button:has-text("Start recording")')
            rosa.wait_for_selector('text=Mark a moment')
            assert rosa.evaluate(idle, 120), 'auto-lock stopped a recording'
            rosa.wait_for_timeout(1200)
            rosa.click('button:has-text("Stop and save")')
            expect(rosa.locator('dialog')).to_contain_text('If you leave this unanswered for 30 minutes, Evolve Health locks and the recording is discarded.')
            assert rosa.evaluate(idle, 29), 'auto-lock did not wait three times as long while the recording asked'
            assert not rosa.evaluate(idle, 31), 'auto-lock never came while the recording asked'
            expect(rosa.locator('dialog')).to_have_count(0)
            unlock_rosa()
            assert visits() == before, 'a recording was saved after auto-lock closed its question'
            # leaving the page while it is encrypting still brings the recording back to its page if it is not saved
            rosa.goto(profile_url + '/record')
            rosa.select_option('.form-grid select', 'Therapy or counseling')
            rosa.check('.consent input[type=checkbox]')
            rosa.click('button:has-text("Start recording")')
            rosa.wait_for_selector('text=Mark a moment')
            rosa.wait_for_timeout(1200)
            rosa.evaluate("""(hash) => {
                const stop = MediaRecorder.prototype.stop;
                MediaRecorder.prototype.stop = function () { MediaRecorder.prototype.stop = stop; location.hash = hash; return stop.call(this); };
            }""", f'#/p/{pid}')
            rosa.click('button:has-text("Stop and save")')
            expect(rosa.locator('dialog')).to_contain_text('It may be about mental health.')
            rosa.keyboard.press('Escape')
            expect(rosa.locator('.recorder .callout.warn')).to_contain_text('The recording was not saved')
            assert rosa.url == profile_url + '/record', rosa.url
            assert visits() == before, 'a recording was saved after its question was closed'
            rosa.goto(profile_url)
            # Escape saves nothing and keeps the audio: download it, or try again
            record_therapy()
            rosa.keyboard.press('Escape')
            expect(rosa.locator('.recorder .callout.warn')).to_contain_text('The recording was not saved')
            expect(rosa.locator('.recorder .callout.warn')).to_contain_text('It is discarded if you leave this page or Evolve Health locks, so download it or try again before then.')
            assert visits() == before, 'a recording was saved after its question was closed'
            with rosa.expect_download() as download:
                rosa.click('button:has-text("Download the recording")')
            day = rosa.evaluate("import('./src/health/model.mjs').then((m) => m.localDay())")
            assert re.fullmatch(f'appointment-{day}\\.(webm|m4a|ogg)', download.value.suggested_filename), download.value.suggested_filename
            # leaving the page while it asks comes back to the recording
            rosa.click('button:has-text("Try again")')
            expect(rosa.locator('dialog')).to_contain_text('It may be about mental health.')
            rosa.go_back()
            expect(rosa.locator('.recorder .callout.warn')).to_contain_text('The recording was not saved')
            assert visits() == before, 'a recording was saved after its page was left'
            rosa.click('button:has-text("Try again")')
            rosa.click('dialog button:has-text("Mark it private")')
            rosa.wait_for_selector('.recording', timeout=15000)
            expect(rosa.locator('.callout.private')).to_contain_text('Mental health')
            assert visits() == before + 1
            # closing the question about a newer change with Escape says so, rather than that she kept the newer change
            therapy = rosa.url
            newer = "([id, yes]) => import('./src/ui/main.mjs').then(({ app }) => { const s = app.vault.space(id); if (yes) s.hasUnread = () => true; else delete s.hasUnread; })"
            rosa.evaluate(newer, [pid, True])
            rosa.goto(profile_url + '/record/' + therapy.split('/r/')[1])
            rosa.check('.consent input[type=checkbox]')
            rosa.click('button:has-text("Start recording")')
            rosa.wait_for_selector('text=Mark a moment')
            rosa.wait_for_timeout(1200)
            rosa.click('button:has-text("Stop and save")')
            expect(rosa.locator('dialog')).to_contain_text('Save over a newer change?')
            expect(rosa.locator('dialog')).to_contain_text('If you leave this unanswered for 30 minutes, Evolve Health locks and the recording is discarded.')
            rosa.keyboard.press('Escape')
            expect(rosa.locator('.recorder .callout.warn')).to_contain_text('The question about the newer change was closed before it was answered.')
            rosa.evaluate(newer, [pid, False])
            rosa.goto(therapy)
            rosa.go_back()  # as the page says, leaving it discarded the recording
            rosa.wait_for_selector('h1:has-text("Record an appointment")')
            expect(rosa.locator('.recorder .callout.warn')).to_have_count(0)
            rosa.goto(therapy)
            # a transcript added afterwards asks about its words
            rosa.click('button:has-text("Add a transcript")')
            rosa.fill('dialog textarea', 'Take 2 tablets of Truvada every morning.\nRest and drink plenty of fluids.')
            rosa.click('dialog button:has-text("Save")')
            expect(rosa.locator('dialog')).to_contain_text('It may be about HIV and STIs.')
            rosa.click('dialog button:has-text("Not private")')
            expect(rosa.locator('.transcript')).to_contain_text('Take 2 tablets of Truvada')
            # a sentence added to the instructions asks only about its own words, not the transcript's other lines
            rosa.locator('.highlight:has-text("fluids") button:has-text("Add to instructions")').click()
            expect(rosa.locator('.panel:has(h2:has-text("Instructions"))')).to_contain_text('Rest and drink plenty of fluids.')
            expect(rosa.locator('dialog')).to_have_count(0)
            # and so does one of its sentences added to the summary: closed, nothing is added
            highlight = rosa.locator('.highlight:has-text("Truvada")')
            highlight.locator('button:has-text("Add to summary")').click()
            expect(rosa.locator('dialog')).to_contain_text('It may be about HIV and STIs.')
            rosa.keyboard.press('Escape')
            expect(rosa.locator('dialog')).to_have_count(0)
            assert 'summary' not in rosa.evaluate("(id) => import('./src/ui/main.mjs').then(({ app }) => app.vault.space(id).list('visit').find((v) => v.data.type === 'Therapy or counseling').data)", pid)
            highlight.locator('button:has-text("Add to summary")').click()
            rosa.click('dialog button:has-text("Not private")')
            expect(rosa.locator('.panel:has(h2:has-text("What they said"))')).to_contain_text('Take 2 tablets of Truvada')
            # "Add medicine" fills in the sentence without putting it in the address bar, where history would keep it
            highlight.locator('button:has-text("Add medicine")').click()
            expect(rosa.get_by_label('Notes')).to_have_value(re.compile('Take 2 tablets of Truvada'))
            assert rosa.url == profile_url + '/new/medication', rosa.url
            rosa.click('button:has-text("Cancel")')
            rosa.wait_for_selector('.highlight')
            rosa.goto(profile_url + '/new/medication')
            expect(rosa.get_by_label('Notes')).to_have_value('')
            # a recording that fails to save after a lock and a new unlock does not come back; one written while the
            # vault locks is saved, but says nothing and goes nowhere over the lock screen
            def record_visit():  # an eye doctor visit: Sam's "Primary care" appointment is looked up by its kind later
                rosa.goto(profile_url + '/record')
                rosa.select_option('.form-grid select', 'Eye doctor')
                rosa.check('.consent input[type=checkbox]')
                rosa.click('button:has-text("Start recording")')
                rosa.wait_for_selector('text=Mark a moment')
                rosa.wait_for_timeout(1200)
            def settled():  # the hash once every step already due has run
                return rosa.evaluate("() => new Promise((done) => setTimeout(() => done(location.hash), 0))")
            before = visits()
            record_visit()
            rosa.evaluate("""(id) => import('./src/ui/main.mjs').then((m) => {
                const space = m.app.vault.space(id);
                space.saveFile = async function () { delete this.saveFile; m.lockNow(); await new Promise((go) => { window.__fail = go; }); throw new Error('The disk is full.'); };
            })""", pid)
            rosa.click('button:has-text("Stop and save")')
            unlock_rosa()
            rosa.evaluate("() => window.__fail()")
            assert settled() == '#/', 'a recording from before the lock came back after a new unlock'
            expect(rosa.locator('button:has-text("Download the recording")')).to_have_count(0)
            record_visit()
            rosa.evaluate("""(id) => import('./src/ui/main.mjs').then((m) => {
                const space = m.app.vault.space(id), put = space.put;
                document.getElementById('toast').textContent = '';
                space.put = async function (...a) { delete this.put; m.lockNow(); const rid = await put.apply(this, a); window.__put = rid; return rid; };
            })""", pid)
            rosa.click('button:has-text("Stop and save")')
            rosa.wait_for_function("() => window.__put")
            assert settled() == '#/', 'a recording written while the vault locked opened its record over the lock screen'
            assert 'Recording saved' not in rosa.evaluate("() => document.getElementById('toast').textContent")
            expect(rosa.locator('input[autocomplete=current-password]')).to_be_visible()
            unlock_rosa()
            assert visits() == before + 1
            # a recording whose appointment cannot be written (here she became a viewer once the file was stored) keeps no
            # encrypted parts, so a failed save, or each "Try again", leaves no copy behind
            kept = rosa.evaluate(chunks, pid)
            record_visit()
            rosa.evaluate("""(id) => import('./src/ui/main.mjs').then((m) => {
                const space = m.app.vault.space(id), save = space.saveFile;
                space.saveFile = async function (...a) { delete this.saveFile; const file = await save.apply(this, a); this.canWrite = () => false; return file; };
            })""", pid)
            rosa.click('button:has-text("Stop and save")')
            expect(rosa.locator('.recorder .callout.warn')).to_contain_text('You can view this profile but not change it')
            assert rosa.evaluate(chunks, pid) == kept, 'the encrypted parts of a recording that could not be written were kept'
            rosa.evaluate("(id) => import('./src/ui/main.mjs').then(({ app }) => { delete app.vault.space(id).canWrite; })", pid)
            rosa.click('button:has-text("Try again")')
            rosa.wait_for_selector('.recording', timeout=15000)
            assert rosa.evaluate(chunks, pid) > kept
            # nor does a document, from its form or from an import
            no_write = """(id) => import('./src/ui/main.mjs').then((m) => {
                const space = m.app.vault.space(id), save = space.saveFile;
                space.saveFile = async function (...a) { delete this.saveFile; const file = await save.apply(this, a); this.canWrite = () => false; return file; };
            })"""
            can_write = "(id) => import('./src/ui/main.mjs').then(({ app }) => { delete app.vault.space(id).canWrite; })"
            scan = {'name': 'knee-scan.pdf', 'mimeType': 'application/pdf', 'buffer': b'%PDF-1.4 invented sample scan'}
            kept = rosa.evaluate(chunks, pid)
            rosa.goto(profile_url + '/new/document')
            rosa.get_by_label('Title').fill('Knee scan')
            with rosa.expect_file_chooser() as fc:
                rosa.click('button:has-text("Choose file")')
            fc.value.set_files(scan)
            rosa.evaluate(no_write, pid)
            rosa.click('form.record-form button[type=submit]')
            expect(rosa.locator('form.record-form [role=alert]')).to_have_text('You can view this profile but not change it')
            assert rosa.evaluate(chunks, pid) == kept, 'the encrypted parts of a document that could not be written were kept'
            rosa.evaluate(can_write, pid)
            rosa.click('form.record-form button[type=submit]')
            rosa.wait_for_selector('h1:has-text("Knee scan")')
            assert rosa.evaluate(chunks, pid) == kept + 1
            kept += 1
            # an import that stops on its second document keeps the first and says so
            shin = {'name': 'shin-scan.pdf', 'mimeType': 'application/pdf', 'buffer': b'%PDF-1.4 another invented sample scan'}
            rosa.goto(profile_url + '/import')
            with rosa.expect_file_chooser() as fc:
                rosa.click('button:has-text("Choose files")')
            fc.value.set_files([scan, shin])
            rosa.wait_for_selector('text=Review the import')
            rosa.evaluate("""(id) => import('./src/ui/main.mjs').then((m) => {
                const space = m.app.vault.space(id), save = space.saveFile;
                let n = 0;
                space.saveFile = async function (...a) { const file = await save.apply(this, a); if (++n === 2) { delete this.saveFile; this.canWrite = () => false; } return file; };
            })""", pid)
            rosa.click('button:has-text("Import 2 records")')
            expect(rosa.locator('.importer [role=alert]')).to_have_text('Stopped after importing 1 of 2 records: You can view this profile but not change it')
            assert rosa.evaluate(chunks, pid) == kept + 1, 'the encrypted parts of the imported document that could not be written were not kept'
            rosa.evaluate(can_write, pid)
            # one that saved its records but not the missing profile details says that
            rosa.click('.importer button:has-text("Start over")')
            rosa.fill('.importer textarea', json.dumps({'resourceType': 'Bundle', 'type': 'collection', 'entry': [
                {'resource': {'resourceType': 'Patient', 'gender': 'female'}},
                {'resource': {'resourceType': 'Condition', 'code': {'text': 'Mild tinnitus'}}}]}))
            rosa.click('button:has-text("Read pasted text")')
            rosa.wait_for_selector('text=Review the import')
            expect(rosa.locator('.importer label.check:has-text("Fill in missing")')).to_contain_text('Sex: female')
            rosa.evaluate("""(id) => import('./src/ui/main.mjs').then(({ app }) => {
                const space = app.vault.space(id), put = space.put;
                space.put = function (kind, ...a) { if (kind === 'profile') { delete this.put; this.canWrite = () => false; } return put.call(this, kind, ...a); };
            })""", pid)
            rosa.click('button:has-text("Import 1 record")')
            expect(rosa.locator('.importer [role=alert]')).to_have_text('Imported 1 record, but the missing profile details were not filled in: You can view this profile but not change it')
            rosa.evaluate(can_write, pid)

            # ---- adds a node, invites Sam ----
            rosa.goto(base + '#/settings/sync')
            rosa.fill('input[type=url]', node)
            rosa.click('.field + button:has-text("Add"), button:has-text("Add") >> nth=0')
            rosa.wait_for_selector('text=Synced', timeout=15000)
            rosa.goto(base + '#/kit')
            rosa.click('text=Copy sign-in link')
            kit_link = copied(rosa)
            assert node in kit_link.replace('%3A', ':').replace('%2F', '/') or 'n=' in kit_link, kit_link
            rosa.goto(profile_url + '/access')
            rosa.fill('input[placeholder="e.g. Sam (my daughter)"]', 'Sam')
            rosa.click('text=Create invite link')
            rosa.click('button:has-text("Copy link")')
            invite = copied(rosa)
            assert '#invite=' in invite
            shot(rosa, 'e2e-02-invite')

            # ---- Sam accepts ----
            b = ctx()
            sam = page_of(b, 'sam')
            sam.goto(invite)
            sam.wait_for_selector('text=invited you to help')
            sign_up(sam, 'Sam', PASS_SAM)
            sam.click('text=I saved it, continue')
            sam.wait_for_selector('text=Help with Rosa Rivera')
            sam.click('button:has-text("Accept invite")')
            sam.wait_for_selector('.callout.ok, .toast.error', timeout=20000)
            assert sam.locator('text=Request sent').count() == 1, sam.inner_text('body')[:400]
            sam_code = sam.locator('.code-big').inner_text().strip()

            # ---- Rosa compares the safety code and approves ----
            sync(rosa)
            rosa.goto(base + '#/')
            rosa.wait_for_selector('text=Waiting for your approval')
            shown = rosa.locator('.request .mono').inner_text().strip()
            assert shown == sam_code, (shown, sam_code)
            shot(rosa, 'e2e-03-approve')
            rosa.click('button:has-text("Approve")')
            rosa.wait_for_selector('text=now has access')
            # a removal that did not hold is offered again after a lock, until it is answered
            rosa.evaluate("""(id) => import('./src/ui/main.mjs').then(async ({ app }) => {
                const space = app.vault.space(id);
                const other = (await app.vault.members(space)).find((m) => m.acct !== app.vault.session.acct);
                app.vault.undone = { space, accts: [other.acct] };
                app.vault.emit('undone');
            })""", pid)
            expect(rosa.locator('dialog')).to_contain_text('A removal did not hold')
            # A background redraw (sync, the lock itself) is forced into each order with a page's own draw: before
            # it, during it and after it. The passphrase field the lock screen focused keeps what is typed, and the
            # first page after unlocking offers the removal again.
            on_main = lambda body: "() => import('./src/ui/main.mjs').then(async (m) => { const nav = () => { m.app.hold = false; return m.render(); }; " + body + " })"
            passphrase = rosa.locator('input[autocomplete=current-password]')
            for lock, first in [
                ('m.lockNow(); await nav(); await m.render({ keepScroll: true });', 'await nav(); await m.render({ keepScroll: true });'),
                ('m.lockNow(); await Promise.all([nav(), m.render({ keepScroll: true })]);', 'await Promise.all([nav(), m.render({ keepScroll: true })]);'),
                ('const bg = m.render({ keepScroll: true }); m.lockNow(); await bg;', 'const bg = m.render({ keepScroll: true }); await nav(); await bg;'),
            ]:
                rosa.evaluate(on_main(lock))
                expect(rosa.locator('dialog')).to_have_count(0)
                expect(passphrase).to_be_focused()
                rosa.keyboard.type(PASS_ROSA)
                expect(passphrase).to_have_value(PASS_ROSA)
                # the first draws once the vault is open, ahead of the unlock button's own
                rosa.evaluate(on_main('const unlock = m.app.vault.unlock; m.app.vault.unlock = async function (...a) { delete this.unlock; const s = await unlock.apply(this, a); ' + first + ' return s; };'))
                rosa.click('button:has-text("Unlock")')
                expect(rosa.locator('dialog')).to_contain_text('A removal did not hold', timeout=60000)
                rosa.keyboard.press('Escape')
                expect(rosa.locator('dialog')).to_have_count(0)
            rosa.goto(profile_url + '/access')
            expect(rosa.locator('dialog')).to_contain_text('A removal did not hold')
            rosa.click('dialog button:has-text("Cancel")')
            rosa.wait_for_selector('.member:has-text("Sam")')
            # a background redraw that starts while a page's own draw is on its way does not take its place
            rosa.evaluate(on_main(f"history.replaceState(null, '', '#/p/{pid}/new/medication'); await Promise.all([nav(), m.render({{ keepScroll: true }})]);"))
            expect(rosa.locator('h1:has-text("Add medication")')).to_be_visible()
            expect(rosa.locator('#view [autofocus]')).to_be_focused()
            # a lock that does not navigate (one that fails on its way, or any other caller) still takes the record off
            # the screen and leaves the lock screen ready to type in, also from a page that holds redraws, and closes
            # a question about the record without saving anything
            for page in [sulfa_page, sulfa_page.replace('/r/', '/edit/')]:
                rosa.goto(page)
                rosa.wait_for_selector('h1:has-text("Sulfa drugs"), form.record-form')
                if '/edit/' in page:
                    rosa.fill('input[placeholder="e.g. Hives, swelling"]', 'Hives after an HIV test')
                    rosa.click('form.record-form button[type=submit]')
                    expect(rosa.locator('dialog')).to_contain_text('It may be about HIV')
                rosa.evaluate("import('./src/ui/main.mjs').then(({ app }) => app.vault.lock())")
                expect(passphrase).to_be_focused()
                expect(rosa.locator('dialog')).to_have_count(0)
                expect(rosa.locator('#view')).not_to_contain_text('Sulfa drugs')
                expect(rosa.locator('form.record-form')).to_have_count(0)
                rosa.keyboard.type(PASS_ROSA)
                rosa.click('button:has-text("Unlock")')
                rosa.wait_for_selector('button[aria-label=Lock]', timeout=60000)
            rosa.goto(sulfa_page)
            expect(rosa.locator('#view')).to_contain_text('Hives')
            expect(rosa.locator('#view')).not_to_contain_text('HIV test')
            # a lock that lands while the first page after unlocking is still being drawn: that page is not drawn
            # over the locked vault (it reads the vault, so it would come up as an error page), the lock screen is
            rosa.evaluate(on_main('m.lockNow();'))
            expect(passphrase).to_be_focused()
            rosa.evaluate("""([id, pw]) => import('./src/ui/main.mjs').then(async (m) => {
                await m.app.vault.unlock((await m.app.vault.listAccounts())[0].acct, pw);
                history.replaceState(null, '', `#/p/${id}/access`);
                const members = m.app.vault.members;
                m.app.vault.members = async function (...a) {
                    delete this.members;
                    const out = await members.apply(this, a);
                    this.lock(); // and the lock's own redraw comes and goes before the page is filled
                    await new Promise((r) => requestAnimationFrame(() => setTimeout(r)));
                    return out;
                };
                m.app.hold = false;
                await m.render();
            })""", [pid, PASS_ROSA])
            expect(passphrase).to_be_focused()
            expect(rosa.locator('#view')).not_to_contain_text('Sam')
            expect(rosa.locator('#view')).not_to_contain_text('Something went wrong')
            errors[:] = [e for e in errors if "reading 'acct'" not in e]  # the access page's own failure, as the vault went
            rosa.keyboard.type(PASS_ROSA)
            rosa.click('button:has-text("Unlock")')
            rosa.wait_for_selector('button[aria-label=Lock]', timeout=60000)
            rosa.goto(profile_url + '/access')
            rosa.wait_for_selector('.member:has-text("Sam")')
            expect(rosa.locator('dialog')).to_have_count(0)

            # ---- Sam sees Rosa's profile and records an appointment ----
            sync(sam)
            sam.goto(base + '#/')
            sam.wait_for_selector('.profile-card:has-text("Rosa Rivera")', timeout=15000)
            sam.click('.profile-card:has-text("Rosa Rivera")')
            expect(sam.locator('.emergency')).to_contain_text('Sulfa drugs')
            sam.click('text=Record an appointment')
            sam.check('.consent input[type=checkbox]')
            sam.click('button:has-text("Start recording")')
            sam.wait_for_selector('text=Mark a moment')
            sam.wait_for_timeout(1500)
            sam.click('.mark-buttons button:has-text("Medicine")')
            sam.wait_for_timeout(1500)
            shot(sam, 'e2e-04-recording')
            sam.click('button:has-text("Stop and save")')
            sam.wait_for_selector('.recording', timeout=15000)
            sam.click('.recording button:has-text("Play recording")')
            sam.wait_for_selector('.recording audio')
            shot(sam, 'e2e-05-visit')

            # ---- Rosa plays it (chunks fetched from the node), then removes Sam ----
            sync(sam)
            sync(rosa)
            rosa.goto(profile_url + '/k/visit')
            rosa.click('.row-link:has-text("Primary care")')
            rosa.wait_for_selector('.recording')
            assert 'Last changed by Sam' in rosa.inner_text('.record'), rosa.inner_text('.record')
            rosa.click('.recording button:has-text("Play recording")')
            rosa.wait_for_selector('.recording audio')
            duration = rosa.evaluate("new Promise(r => { const a = document.querySelector('.recording audio'); a.readyState >= 1 ? r(a.duration) : a.addEventListener('loadedmetadata', () => r(a.duration)); })")
            assert duration > 1, duration
            rosa.goto(profile_url + '/access')
            rosa.click('.member:has-text("Sam") button:has-text("Remove")')
            rosa.click('dialog button:has-text("Remove access")')
            rosa.wait_for_selector('text=no longer has access')
            sync(sam)
            sam.goto(base + '#/')
            sam.wait_for_timeout(500)
            assert sam.locator('.profile-card:has-text("Rosa Rivera")').count() == 0, 'Sam still sees the profile'

            # ---- Rosa on a second device, with the Emergency Kit ----
            c = ctx()
            laptop = page_of(c, 'laptop')
            gone = f'http://127.0.0.1:{free_port()}'  # a second node on the kit, which she leaves out
            laptop.goto(kit_link + '+' + quote(gone, safe=''))
            laptop.wait_for_selector('text=Sign in with your Emergency Kit')
            other = laptop.locator('fieldset:has-text("Other nodes on your kit") input[type=checkbox]')
            expect(other).to_have_count(1)
            expect(other).to_be_checked()
            other.uncheck()
            laptop.fill('input[autocomplete=current-password]', PASS_ROSA)
            laptop.click('button:has-text("Sign in")')
            laptop.wait_for_selector('.profile-card:has-text("Rosa Rivera")', timeout=20000)
            laptop.click('.profile-card:has-text("Rosa Rivera")')
            expect(laptop.locator('.emergency')).to_contain_text('Sulfa drugs')

            # ---- hosted pharmacy share, opened by someone without an account, then withdrawn ----
            rosa.goto(profile_url + '/share')
            expect(rosa.locator('.share-wizard h1')).to_be_focused()
            rosa.click('.preset:has-text("Pharmacy")')
            rosa.click('text=Next: review what to include')
            expect(rosa.locator('.share-wizard h1')).to_be_focused()
            rosa.click('text=Next: how to send')
            expect(rosa.locator('.method:has-text("Link and QR code")')).to_contain_text('localhost')
            rosa.click('button:has-text("Create share")')
            rosa.wait_for_selector('.share-done')
            done = rosa.inner_text('.share-done .callout')
            m = re.search(r'Expires [A-Z][a-z]{2} \d{1,2}, \d{4}\. (\d+) (records?)\.', done)  # one date format, "1 record"
            assert m and (m.group(1) == '1') == (m.group(2) == 'record'), done
            rosa.click('button:has-text("Copy link")')
            share_link = copied(rosa)
            assert '#n.' in share_link
            d = browser.new_context()
            pharmacist = page_of(d, 'pharmacy')
            pharmacist.goto(share_link)
            pharmacist.wait_for_selector('.viewer', timeout=15000)
            assert 'Sulfa drugs' in pharmacist.inner_text('.viewer')
            shot(pharmacist, 'e2e-06-pharmacy-view')
            rosa.goto(profile_url + '/shares')
            rosa.click('button:has-text("Opens")')
            expect(rosa.locator('.share-row').first).to_contain_text('Opened 1 time')
            rosa.click('button:has-text("Withdraw")')
            rosa.click('dialog button:has-text("Withdraw")')
            rosa.wait_for_selector('text=Withdrawn')
            pharmacist.reload()
            pharmacist.wait_for_selector('text=can’t be opened')

            # ---- the same share with a PIN: the node checks it and counts wrong tries ----
            rosa.goto(profile_url + '/share')
            rosa.click('.preset:has-text("Pharmacy")')
            rosa.click('text=Next: review what to include')
            rosa.click('text=Next: how to send')
            rosa.check('label.check:has-text("6-digit PIN") input')
            rosa.click('button:has-text("Create share")')
            rosa.wait_for_selector('.share-done')
            pin = rosa.inner_text('.share-done .code-big').strip()
            rosa.click('button:has-text("Copy link")')
            pin_link = copied(rosa)
            assert '#n.' in pin_link and len(pin) == 6
            caller = page_of(browser.new_context(), 'pharmacy-pin')
            caller.goto(pin_link)
            caller.wait_for_selector('text=Enter the PIN')
            caller.fill('input[autocomplete=one-time-code]', '000000' if pin != '000000' else '111111')
            caller.click('button:has-text("Open")')
            caller.wait_for_selector('text=4 tries left')
            caller.fill('input[autocomplete=one-time-code]', pin)
            caller.click('button:has-text("Open")')
            caller.wait_for_selector('.viewer', timeout=15000)
            assert 'Sulfa drugs' in caller.inner_text('.viewer')

            # ---- on a phone, Save and Next are on screen, and the share opens at its heading ----
            rosa.set_viewport_size({'width': 390, 'height': 844})

            def on_screen(sel):
                box = rosa.locator(sel).bounding_box()
                top = rosa.locator('.topbar').bounding_box()['height']
                return box is not None and box['y'] >= top - 1 and box['y'] + box['height'] <= 844

            rosa.goto(profile_url + '/new/allergy')
            rosa.wait_for_selector('form.record-form')
            assert on_screen('form.record-form button[type=submit]'), 'Save is off screen'
            rosa.goto(profile_url + '/share')
            rosa.click('.preset:has-text("Pharmacy")')
            assert on_screen('.share-wizard h1'), 'the share step opened past its heading'
            assert on_screen('button:has-text("Next: review what to include")'), 'Next is off screen'
            # at 200% zoom on that phone, tabbing never leaves the focused field under the top bar or the Save bar
            rosa.set_viewport_size({'width': 195, 'height': 422})
            rosa.goto(profile_url + '/new/medication')
            rosa.wait_for_selector('form.record-form')
            rosa.focus('input[placeholder="e.g. Lisinopril"]')
            for _ in range(16):
                rosa.keyboard.press('Tab')
                at = rosa.evaluate("""() => {
                  const el = document.activeElement, r = el.getBoundingClientRect();
                  return { what: el.outerHTML.slice(0, 80), top: r.top, bottom: r.bottom, inBar: !!el.closest('.sticky-actions'),
                    below: document.querySelector('.topbar').getBoundingClientRect().bottom, above: document.querySelector('.sticky-actions').getBoundingClientRect().top };
                }""")
                assert at['inBar'] or (at['top'] >= at['below'] - 1 and at['bottom'] <= at['above'] + 1), at
            rosa.set_viewport_size({'width': 1200, 'height': 900})

            # ---- two removals that did not hold are both offered, one after the other (sample household) ----
            demo = page_of(ctx(), 'demo')
            demo.goto(base)
            demo.click('button:has-text("Explore with sample data")')
            demo.wait_for_selector('.profile-card:has-text("Biscuit")', timeout=60000)
            demo.evaluate("""() => import('./src/ui/main.mjs').then(async ({ app }) => {
                const v = app.vault;
                for (const r of v.requests()) await v.approveRequest(r.id);
                for (const name of ['Rosa Rivera', 'Biscuit']) {
                    const space = v.profiles().find((p) => p.name === name).space;
                    v.undone = { space, accts: (await v.members(space)).filter((m) => !m.you).map((m) => m.acct) };
                    v.emit('undone');
                }
            })""")
            for name in ['Rosa Rivera', 'Biscuit']:
                expect(demo.locator('dialog')).to_contain_text(f'can open {name} again')
                demo.click('dialog button:has-text("Cancel")')
            expect(demo.locator('dialog')).to_have_count(0)
            demo.context.close()

            # ---- imports ----
            if args.fixtures:
                fx = Path(args.fixtures)
                rosa.goto(profile_url + '/import')
                with rosa.expect_file_chooser() as fc:
                    rosa.click('button:has-text("Choose files")')
                fc.value.set_files([str(fx / 'example-00-e-file.smart-health-card'), str(fx / 'ccd1.xml')])
                rosa.wait_for_selector('text=Review the import')
                shot(rosa, 'e2e-07-import')
                rosa.click('button:has-text("Import ")')
                rosa.wait_for_selector('h1:has-text("Timeline")', timeout=20000)
                text = rosa.inner_text('.profile-main')
                assert 'COVID-19 (Moderna)' in text and 'Hemoglobin' in text, text[:400]

            # ---- a change this version cannot read is counted on every profile page and marked on its entry ----
            sulfa = laptop.evaluate("""async () => {
              const { app } = await import('./src/ui/main.mjs');
              const { seal, sign, pad } = await import('./src/lib/crypto.mjs');
              const { b64url, utf8, randomId } = await import('./src/lib/bytes.mjs');
              const { space } = app.vault.profiles().find((p) => p.name === 'Rosa Rivera');
              const { rid } = space.list('allergy').find((r) => r.data.substance === 'Sulfa drugs');
              const env = { v: 1, space: space.id, id: randomId(16), epoch: space.epoch, author: space.session.acct };
              const aad = `EHop1|${env.space}|${env.id}|${env.epoch}|${env.author}`;
              const op = { rid, kind: 'allergy', data: { substance: { class: 'x' } }, del: false, hlc: space.clock.now() };
              env.c = b64url(await seal(await space.key(space.epoch), pad(utf8(JSON.stringify(op))), aad));
              env.sig = b64url(await sign(space.session.signer, `${aad}|${env.c}`));
              await space.db.addOps(space.id, [env]);
              await space.ingest([env]);
              return rid;
            }""")
            for page in ['/k/allergy', '/timeline', '']:
                laptop.goto(profile_url + page)
                expect(laptop.locator('.profile-main .unread')).to_contain_text('1 entry could not be read by this version')
            expect(laptop.locator('.emergency')).to_contain_text('Sulfa drugs')
            # the entry shows its older copy, says so, and asks before saving over the newer change
            laptop.goto(profile_url + '/r/' + sulfa)
            expect(laptop.locator('.record .stale')).to_contain_text('newer change to this entry could not be read')
            laptop.click('.record button:has-text("Edit")')
            laptop.click('form.record-form button[type=submit]')
            expect(laptop.locator('dialog')).to_contain_text('Save over a newer change?')
            laptop.click('dialog button:has-text("Cancel")')
            expect(laptop.locator('form.record-form')).to_be_visible()
            laptop.goto(profile_url + '/r/' + sulfa)
            laptop.click('.record button:has-text("Delete")')
            expect(laptop.locator('dialog')).to_contain_text('Changing or deleting it here replaces the newer change')
            laptop.click('dialog button:has-text("Cancel")')
            expect(laptop.locator('.record .stale')).to_be_visible()

            browser.close()
    finally:
        server.terminate()
    real = [e for e in errors if 'net::ERR' not in e]
    if real:
        print('\n'.join(real))
        sys.exit(1)
    print('browser end-to-end: ok')


if __name__ == '__main__':
    main()
