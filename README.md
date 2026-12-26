# Evolve Health

Free, open-source health records for you, your family and your pets. Keep visits, medicines, allergies,
test results, vaccines and documents in one place; give each doctor, dentist, eye doctor, pharmacy, vet
or groomer exactly what they need; let caregivers help; and record appointments so you don't have to
remember everything that was said.

Records are encrypted in the browser before they are stored or synced. There is no company server that
holds your records: they live on your devices and, if you choose, on storage nodes that you or someone
you trust runs. A node holds them only in encrypted form, along with the metadata listed in
[SECURITY.md](SECURITY.md).

**Try it:** [evolvetech.dev/play/evolve-health](https://www.evolvetech.dev/play/evolve-health/) (choose
*Explore with sample data* to look around without entering anything; for real records,
[run your own copy](#run-your-own) on an origin no other app uses) |
[Project page](https://www.evolvetech.dev/projects/evolve-health/)

<p>
<a href="https://www.evolvetech.dev/play/evolve-health/"><img src="docs/images/home.webp" width="49%" alt="The sample home screen: a request from Alex to view Biscuit with a 12-digit safety code to compare, and cards for Jordan Rivera, Biscuit the dog and Rosa Rivera"></a>
<a href="https://www.evolvetech.dev/play/evolve-health/"><img src="docs/images/share.webp" width="49%" alt="The share review step for a dentist: allergies, current medicines and conditions are ticked; sertraline and generalized anxiety are unticked and labeled Private: Mental health"></a>
</p>

[![CI](https://github.com/anthony-firn/evolve-health/actions/workflows/ci.yml/badge.svg)](https://github.com/anthony-firn/evolve-health/actions/workflows/ci.yml)

**Status: working prototype.** The crypto, sync, sharing, caregiver access, imports and recording are
implemented and tested (see [Checks](#checks)), but it has not had an independent security audit. It is
not a medical device and gives no medical advice.

## What it does

- **Profiles for people and pets.** Conditions, medicines (and pet preventatives), allergies, vaccines,
  test results, measurements, procedures, vision prescriptions, documents and photos, care team,
  insurance, family history, emergency contacts and a journal. An emergency card sits on top of each profile.
- **Share with a professional.** Pick *Dentist*, *Eye doctor*, *Pharmacy*, *Urgent care*, *Vet*,
  *Boarding*, *Groomer* and others; Evolve Health preselects what they usually need and you review every
  item. Send a revocable hosted link with an open count, a self-contained link, an encrypted file with a
  share code, or a printout. An optional 6-digit PIN: a node you trust to enforce it deletes a hosted link after 5 wrong tries; a
  self-contained link or file only slows guessing, so send its PIN another way and keep it short-lived. The
  recipient needs no account and can download the records as a FHIR R4 bundle for their own system.
- **Caregivers and family.** Invite someone with their own vault as a *Viewer*, *Helper* (can add records
  and record visits) or *Manager* (can also share and invite helpers). Both sides compare a 12-digit safety
  code before approval. Removing someone rotates the profile key.
- **Record appointments.** With everyone's consent, record a visit, tap to mark medicine changes,
  instructions, follow-ups and questions, and keep the audio encrypted with the visit. Live transcription
  runs only when the browser reports that it can do it on the device (Chrome's on-device Web Speech);
  Evolve Health cannot verify what a browser does internally. Otherwise import a transcript from your
  phone's recorder (.txt, .vtt, .srt, Whisper .json). Sentences about medicines, follow-ups, tests and
  warning signs are highlighted by word matching, each linked to its moment in the recording, and so are
  some symptoms from public warning-sign lists (CDC, NHS, AAP) when someone describes them in English.
  Word matching misses things, can't always tell whose symptom it is or when it happened, and does not
  judge how serious anything is.
- **Import what you already have.** Patient-portal downloads (C-CDA XML and MyChart-style ZIPs), SMART
  Health Cards (vaccine QR cards, with optional issuer-signature checking), FHIR R4 JSON/NDJSON, PDFs and photos.
- **Export everything** as FHIR R4, or as an encrypted backup file.

## Privacy, and insurers

People reasonably worry that health data can be used to price or judge them, for example by life,
disability or long-term-care insurers, who are not covered by GINA's genetic-information protections.
Evolve Health is designed so the system itself adds as little as possible for anyone to buy, subpoena or
mine:

- No company copy of your records, no analytics, no ads, no third-party scripts, no data sales.
- No account tied to your identity: no email, phone or real name is required.
- Storage nodes see ciphertext padded to size buckets and the public keys they need to enforce access, plus
  metadata: which accounts belong to each profile, how much is stored and when it changes, and the network
  address of whoever connects. The bundled node keeps no request log unless started with `--log`.
- Records you mark private (mental health, reproductive and sexual health, substance use, genetic testing,
  HIV and STIs) are never preselected by any share preset. When a record you add or import mentions one of
  these topics, Evolve Health suggests marking it private, and you choose before it is saved.
- Sharing with an *Insurer, employer or lawyer* preselects nothing and explains the stakes first. Evolve
  Health does not help anyone leave things off an application: answering truthfully matters, because
  misstatements can void a policy.
- Every share carries a purpose-of-use notice (treatment; not for underwriting, employment or marketing),
  is labeled with who it was for, and the FHIR bundle is tagged with HL7 `TREAT` and `NORDSCLCD`.

What it cannot do: stop an insurer from asking your doctors for their records when you apply, or stop a
recipient from keeping what you gave them. See [SECURITY.md](SECURITY.md) for the full threat model.

## How it works

```
 your browser (each device)                     storage nodes (optional, any number)
 +------------------------------+               +----------------------------------+
 | passphrase -Argon2id-+       |  signed HTTPS | accounts: public keys + sealed   |
 | Secret Key ----------+> AMK  | <-----------> |   keyring                        |
 | keyring: Ed25519, X25519 and |               | profiles: membership (signed),   |
 |   ML-KEM keys, profile keys  |               |   padded encrypted operations,   |
 | profile = signed, encrypted  |               |   encrypted file chunks          |
 |   operation log (CRDT)       |               | shares: one sealed package each  |
 +------------------------------+               +----------------------------------+
```

- Signing up creates an Ed25519 signing key, an X25519 key and an ML-KEM-1024 key on the device. The keyring is sealed with
  AES-256-GCM under a key derived from **both** the passphrase (Argon2id, 64 MiB, 3 passes, in WebAssembly)
  and a random 128-bit **Secret Key** printed on the Emergency Kit, so a node cannot guess passphrases offline.
- Each profile has its own key. Every change is an operation encrypted with it, padded, and signed by its
  author. The newest operation per record wins (hybrid logical clock), so devices and nodes can exchange
  operations in any order and converge.
- A signed membership document says who can read or write a profile and carries each member's copy of the
  profile keys, wrapped to their X25519 and ML-KEM-1024 keys together (a hybrid, so the copies nodes keep stay
  safe if either one is broken, including by a future quantum computer). Nodes enforce roles on requests; clients verify the document
  and check every operation's author against it, including when a viewer's or removed member's write access ended.
- Files are split into 256 KiB chunks, each encrypted with a per-file key and stored by its hash.
- Shares are compressed, padded and encrypted with a fresh key that no node ever sees (it travels in
  the link's `#fragment`, or in the share code for a file; the profile's share history keeps hosted
  links, share codes and PINs, encrypted like any record).

Details: [docs/protocol.md](docs/protocol.md).

## Run your own

The app is static files; the node is one dependency-free Node.js program. Either:

```sh
docker compose up -d                                         # http://localhost:8787 on this computer
DOMAIN=health.example.org docker compose --profile https up -d   # public, with automatic HTTPS
```

or, with Node.js 22:

```sh
node node/server.mjs --app web            # app + node on http://localhost:8787
node node/server.mjs --host 0.0.0.0       # node only, for the hosted app to sync with
```

Browsers only allow the app's encryption on `https://` or `localhost`, so put anything reachable from
other devices behind HTTPS. [node/README.md](node/README.md) covers Caddy, Tailscale and Cloudflare
Tunnel, registration codes, quotas and backups.

## Development

No build step: `web/` is served as is. Node.js 22+ for tests; no npm packages, not even for development.

```sh
npm test               # unit and integration tests (Node)
python3 tests/browser_test.py --shots /tmp/shots   # end-to-end in Chrome (Playwright)
tools/build_wasm.sh    # rebuild web/src/lib/argon2.wasm (needs rustup; uses the Rust pinned in crates/argon2-wasm)
```

`web/src/lib/argon2.wasm` (Argon2id and ML-KEM-1024) is the only compiled file, and its build is reproducible: the script accepts only the
pinned toolchain, enforces `Cargo.lock`, builds offline from the crates in `crates/argon2-wasm/vendor`
(crates.io's files unchanged; crates that are never compiled, only named by the lock file for other
configurations, are kept as their manifest alone; `python3 tools/check_vendor.py --registry` compares
them, and [THIRD_PARTY.json](THIRD_PARTY.json) records them), runs no optimizer afterwards and rewrites the build machine's
paths to fixed names. To check the committed module, run it; `git status` should show no change (CI checks this
on Linux x86-64; other hosts have not been tried).

| Path | |
|---|---|
| `web/src/lib/` | bytes, WebCrypto wrappers, Argon2id and ML-KEM-1024 loaders, QR encoder |
| `web/src/core/` | accounts, local storage, profiles (spaces), membership, sync |
| `web/src/node/core.mjs` | storage-node logic shared by the server and the in-browser relay |
| `web/src/health/` | record model, presets, FHIR, C-CDA, SMART Health Cards, ZIP, transcripts |
| `web/src/share/` | share packages |
| `web/src/ui/` | the interface (DOM APIs only; Trusted Types enforced) and the recipient viewer |
| `node/` | HTTP server, file-system store, Caddyfile |
| `crates/argon2-wasm/` | Argon2id and ML-KEM-1024 (libcrux) compiled to WebAssembly with raw exports |

## Checks

- `tests/core.test.mjs`: Argon2id against the RFC 9106 vector; unlock, tampering, padding, files; two
  devices converging through a real node; Emergency Kit sign-in; caregiver invite, approve, contribute,
  role change, removal with key rotation; forged membership rejected; malformed or out-of-window operations
  skipped; records with an object where text is shown not used and counted, an older copy shown marked,
  records earlier versions wrote still open; membership rollback refused on a device whose keyring holds the pin
  (at Emergency Kit sign-in only when a node in the Kit answers with the current keyring, see SECURITY.md); hosted
  shares; a node's 403 alone never removes a profile;
  keyrings from before ML-KEM migrating on unlock (also on two devices at once) and a lost key recovered from a
  node, v1 grants and invite replies still read, the key upgrade running by itself and removing v1 grants from
  the node, v1 grants refused after it, members without a usable ML-KEM key (or with one failing the FIPS 203
  check) caught up later without holding up removals, a new key used only once a node took it, a member's
  other key replacing the one in their entry at most once a day; a device that loses a race with the key
  upgrade taking the winner's document with every record still readable, membership changes no node took
  changing nothing (with why), same-version documents settling on the home node's, profile keys never
  dropped (grants bringing another key, keyring merges), the ML-KEM key recovered on restore and kit sign-in,
  a v1 grant written through an old node after the upgrade replaced at once; the home node taking a change
  only on top of the document it holds (a stale base, a skipped version, an old app, copies), a device that
  missed a removal unable to undo it, versions a lying node cannot freeze, a device without the current key
  changing no grants; with two nodes, the home node deciding simultaneous rotations, a lost answer retried,
  changes taken only from the home node, copies the home node refuses and copies that cannot jump far ahead, a
  table of every way a device gets a profile (a new device, one that missed changes, a restored backup, an
  invitee) across home changes and a home node that is up, down, wiped or restored from a backup, a home node
  that lost its data (devices register there again, and the owner confirms re-linking it, never to another
  node's id, at most once a day), a home move a stale device cannot undo, a one-node profile whose node is
  gone getting a new home and removing someone, and a removal made on the old home during the move offered
  again without its records reaching the person removed.
- `tests/crypto.test.mjs`: ML-KEM-1024 against NIST ACVP known answers (`tests/mlkem1024-acvp.json`) in the
  WebAssembly build, and the public key check that runs without it; hybrid key wrapping, v1 key wrapping, AES-256-GCM and Ed25519 reject a wrong key, a wrong
  context or any changed byte, and hybrid boxes reject a removed, replaced or swapped half and v1 boxes relabelled
  as v2; padding buckets; the account key needs both the passphrase and the Secret Key.
- `tests/node.test.mjs`: registration codes, quotas, manager limits, erasure, request freshness, CORS,
  hosted share PIN tries, body limits before reading, body bytes counted as they arrive per client address
  and in total with stalled uploads holding only what they sent, the smallest in-flight limit, rate limits
  behind a trusted proxy.
- `tests/web.test.mjs`: which attachment types open in a tab, the CSP meta tag, the service worker's caches,
  the copy of NOTICE served with the app, and dates and counts written one way across the interface.
- `tests/health.test.mjs`: SMART Health Card signing/verification and tampering, numeric QR text, C-CDA
  (negation, narrative references, no DTD expansion), ZIP and decompression limits, share packages and PINs, transcripts, no
  share preset preselecting a record marked private, and private topics suggested from whole words only.
- `tests/fhir.test.mjs`: R4 required elements, references, time zones, dates that are not dates left out
  and counted, and an export-import round trip.
- `tests/qr.test.mjs`: the QR encoder matches, module for module, 76 matrices recorded from the `qrcode` package
  (`tests/qr-vectors.json` says how).
- `tests/browser_test.py`: the whole flow in Chrome against a node, including recording with a fake microphone.
- CI (Linux x86-64) checks the vendored crates against crates.io, then builds `web/src/lib/argon2.wasm` twice
  with `tools/build_wasm.sh`, offline, from different directories and cargo homes, and fails if either build
  differs from the committed file by a byte or holds a path of the build machine; the Argon2id and ML-KEM tests
  then run against that build.

During development the importers were also run against the official SMART Health Cards spec examples
(signatures verified with the spec issuer's keys) and HL7's C-CDA example documents. The HL7 FHIR
validator has not been run as part of these checks; to run it yourself:
`java -jar validator_cli.jar bundle.json -version 4.0.1`.

## Limits

- No direct connection to providers' systems yet (SMART on FHIR patient access would be next).
- Live transcription depends on the browser offering on-device speech recognition; there is no bundled
  speech model yet.
- Expiry of self-contained links and files is enforced by the viewer; only hosted shares can be withdrawn.
- People removed from a profile keep whatever they already synced.
- There is no time-delayed emergency access yet.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
