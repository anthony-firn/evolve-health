# Security model

Evolve Health keeps health records encrypted on people's own devices and lets them sync through storage
nodes that cannot read record content; nodes do see the metadata listed below. This document says what
that protects against, how, and where it stops. It has not had an independent audit.

## Reporting a problem

Please use GitHub's private vulnerability reporting on this repository rather than a public issue.

## What is protected, and from whom

| Who | What they get | Why |
|---|---|---|
| A storage-node operator, or anyone who copies a node's disk | Account public keys, sealed keyrings, profile ids, membership (public keys and roles), padded ciphertext, share sizes and open times | Content is AES-256-GCM encrypted on the device; keyrings need the passphrase **and** the 128-bit Secret Key, which the node never receives |
| A node trying to read or join a profile | Nothing | Membership documents are signed by the owner or an owner-certified manager; clients verify signatures, pin the inviter's keys from the invite link, and pin each profile's owner and the newest membership version and epoch a node has held in the sealed keyring, so a node cannot swap the owner, or roll membership back on a device whose keyring has that pin (see Known gaps) |
| A node altering or replaying data | Altered or forged operations are rejected; an operation seen before is ignored | Every operation is signed (Ed25519) and authenticated (GCM with the profile, operation id, epoch and author as associated data). A node can still withhold operations, replay a member's signed request to another node within 5 minutes, and, together with a viewer or removed member, add records dated before that person's write access ended, which can delete or overwrite any record not edited since then (see Known gaps) |
| A helper with bad intent, or a buggy device | What helpers can do: add and change records | Clients check every operation on its own and skip malformed ones, so one cannot stop a vault from opening; clock readings are checked so no record can be frozen against later edits |
| Anyone who can reach a node | Storage up to the node's limits per account, and, while they keep sending, a stop to everyone else's uploads | Everything an account stores counts against its quota in bytes: operations and file chunks as stored, membership documents, shares and the account record. Inbox messages do not, so strangers cannot use up someone's quota; each inbox holds at most 200 messages of 16 KiB; request bodies are limited per route before they are read, and their bytes count as they arrive against a total of which one client address may hold a quarter, so connections that stall hold only what they sent and are dropped after 30 seconds of silence. Four client addresses, with no account, that each keep a quarter of the total arriving (under 1 MB/s for all four at the default limit) make every other upload, sync included, answer 503 for as long as they keep it up; reading (GET) keeps working, and one IPv6 client can have many addresses. Rate limits are per client address (behind a reverse proxy, with `--trust-proxy`). With open registration anyone can create accounts: use registration codes on the internet |
| Someone on the network | Nothing beyond what the node sees | HTTPS; requests are signed with a timestamp and expire after 5 minutes, and a node accepts each signed change once (it remembers them in memory, so not across a restart) |
| Someone who gets a share link | The share, until it expires or is withdrawn | That is what a link is. Add a PIN so the link alone is not enough |
| Someone who gets a hosted share link but not the PIN | Nothing from a node you trust to enforce the PIN, unless they guess it in 5 tries (1 in 200,000) | A node you trust to enforce it hands out the encrypted share only for a proof of the PIN and deletes it after 5 wrong tries in a row (the app publishes PIN shares only to nodes that say they do); it stores only a hash of the proof and never has the link's secret, so it cannot test PINs itself |
| Someone who gets a self-contained link or share file but not the PIN | The share, after guessing the PIN offline | The link or file contains the encrypted share. The PIN is stretched with Argon2id (19 MiB, 2 passes) and mixed into the key, which slows guessing, but trying all 1,000,000 PINs takes hours on one computer |
| A person removed from a profile | What they already had | The profile key is rotated, so records a device adds once it has synced the change use a key they never receive (see Known gaps for a device handed an older membership), and clients reject records from them dated after their write access ended |
| Someone with a stolen, locked device | Ciphertext, until they guess the passphrase | Argon2id (64 MiB, 3 passes) per guess; the Secret Key is on the device, so the passphrase is the only barrier there |
| A malicious imported or attached file | Rendered as text | The interface never uses `innerHTML`; Trusted Types and a strict Content Security Policy are enforced, sent as a header by the bundled server and as a meta tag in both pages (the tag cannot set `frame-ancestors`); attachments open in a tab only as PDF, PNG, JPEG, WebP, GIF or plain text, anything else downloads; decompression is capped and nested archives are opened two levels deep; the XML reader ignores DTDs |
| EvolveTech | Nothing | There is no EvolveTech server with your data; the public site serves static files |

## What is not protected

- **A compromised device or browser.** Malware, a malicious extension or someone using your unlocked
  device can read what you can read. Evolve Health locks after inactivity (10 minutes by default).
- **The code you run.** Like every web app, the code comes from the site that serves it. If that site were
  compromised it could serve code that leaks keys. To remove that trust, run your own copy (`node
  node/server.mjs --app web`) or install it from a reviewed checkout. The one compiled file, the Argon2id and
  ML-KEM-1024 module `web/src/lib/argon2.wasm`, builds reproducibly from `crates/argon2-wasm` and the crates vendored there
  (unchanged from crates.io, which CI checks): CI rebuilds it offline with the pinned Rust toolchain and fails
  unless the committed file is byte-identical, and `tools/build_wasm.sh`
  rebuilds it for your own check (CI checks this on Linux x86-64; other hosts have not been tried).
- **Metadata.** Nodes learn which account owns which profile, who is a member, how many operations and
  chunks exist and when they change, and the network address of whoever connects. Sizes are padded to
  buckets but not hidden. A recording that was not saved, because Evolve Health locked while saving it or
  its appointment could not be written, leaves nothing readable on the device, but a node that a sync sent
  some of its chunks to first keeps them, unreadable, until the profile is deleted or the node's operator
  deletes them; their number shows roughly how long the recording was. The bundled server does not log
  requests unless started with `--log`. People removed from a profile can still fetch its membership
  document (account ids, roles and public keys, not names or records), so their devices can verify the
  removal.
- **Recipients.** Anything you share can be kept, copied or printed by the recipient. Self-contained links
  and files enforce expiry in the viewer only. The profile's share history keeps a hosted link together
  with its PIN, encrypted like any record, so anyone with access to the profile, viewers included, can
  open that share until it expires or is withdrawn.
- **Lost credentials.** No one can reset a passphrase. Losing the passphrase, or losing both the device and
  the Emergency Kit, means losing the records.
- **Live transcription.** It is used only when the browser reports on-device recognition. Evolve Health
  never falls back to cloud recognition, but it cannot verify what a browser does internally.
- **Legal process against providers.** Your doctors' own records are outside this system.

## Cryptography

| Purpose | Construction |
|---|---|
| Passphrase stretching | Argon2id, m = 64 MiB, t = 3, p = 1, 16-byte salt (Rust `argon2` crate compiled to WebAssembly, run in a worker). Settings that come with an account (from a node, a stored record or a backup) are used only within 1 to 4 lanes, 1 to 10 passes and 8 KiB per lane up to 256 MiB, with a 16-byte salt; others are refused, not clamped, and nodes take no others, so a node cannot make signing in hang or run out of memory |
| Account key | HKDF-SHA-256(Argon2id(passphrase) followed by the Secret Key, info = account id), used as an AES-256-GCM key |
| Node sign-in proof | HKDF-SHA-256(Secret Key); the node stores only its SHA-256 |
| Identity | Ed25519 signing key and X25519 key per account (Web Crypto), and an ML-KEM-1024 key (FIPS 203, libcrux-ml-kem compiled to WebAssembly) whose public key the account signs; account id = first 128 bits of SHA-256(Ed25519 public key) |
| Profile data | Random 256-bit key per profile epoch; operations padded to buckets from 256 B to 64 KiB, AES-256-GCM, Ed25519-signed |
| Files | Random 256-bit key per file, 256 KiB chunks, AES-256-GCM, addressed by SHA-256 of ciphertext |
| Key sharing | Hybrid: ephemeral X25519 and ML-KEM-1024 encapsulation to each member's two keys; HKDF-SHA-256 over both shared secrets, bound to both ciphertexts, both public keys and the context; AES-256-GCM (exact construction in docs/protocol.md). Grants from before (X25519 alone) are still read until the profile's key upgrade, which replaces the profile key and removes them from the document |
| Invites | 128-bit invite secret; acceptance is HMAC'd and sealed to the inviter; 12-digit safety code from both parties' keys |
| Shares | Random 128-bit secret, plus Argon2id(PIN) (m = 19 MiB, t = 2), into HKDF-SHA-256, then AES-256-GCM over deflated, padded JSON; salt from HKDF(secret). Hosted shares with a PIN: a separate HKDF proof of the PIN, of which the node stores only the SHA-256 |
| Requests to nodes | Ed25519 over method, path, timestamp and SHA-256 of the body |

Signing and X25519 operations use non-extractable Web Crypto key handles. ML-KEM runs in a fresh WebAssembly
instance per operation: the buffers it is given through `eh_alloc` (seed, private key, ciphertext, shared
secret) are zeroed by `eh_free` before the instance is dropped, but the rest of its memory, such as the stack
of the key derivation, is left to garbage collection. The ML-KEM seeds stay in page memory while the vault is
unlocked: as text in the decrypted keyring, and as one byte array per key, which locking zeroes (as does a
keyring change that drops a key). While a vault
is unlocked, the decrypted keyring (which includes those private keys and the profile keys) is held in page
memory, because it must be re-sealed when it changes and profile keys must be re-wrapped for new members.
Locking drops it; text copies are released, not zeroed.

## Known gaps

- Manager certificates are not individually revocable; a client that has never seen a newer membership
  version relies on the node to refuse documents from removed managers.
- A viewer or removed member who controls or colludes with a node can still add records dated before
  their write access ended. Such a record can delete or overwrite any record nobody has edited since then,
  and clients cannot tell it from real history. The window ends at the clock reading of whoever changed
  their access; records they wrote dated up to 10 minutes ahead can move that reading, and so the end of
  their window, up to 10 minutes later. Nodes cannot read the dates and do not apply this check.
- Pins travel in the sealed keyring, which the nodes store. A new device signing in with the Emergency Kit
  asks every node the Kit lists and opens the newest keyring they hold (its version is sealed with it, so a
  node cannot make an older one look newer), so it gets the current pins only when at least one of those
  nodes answers with the current keyring. When none does, a node that keeps an older keyring together with
  an older membership document can hand them to that device: it then trusts the older membership, for
  example one that still lists a removed helper, and seals new records with a key that helper holds, until
  it syncs with a node that has the newer document. Any node in the Kit can stop that sign-in by sending a
  keyring that does not open under a higher version: the app then names that node and opens no older keyring
  until the person leaves it out.
  Keyrings saved before membership pinning pin only each profile's owner until a node confirms its
  document. Viewers listed before write windows existed are limited to the document's last change.
- Record fields are checked on each device before a record is used. A record that holds an object or a
  list where a view shows text, text over 1,000,000 characters, a number that is not finite, a list or
  attachment of the wrong shape, or a kind this version does not know is not used: the profile says how
  many entries it could not read, and where an older version of such an entry exists, the older one is
  shown, its page says so, and changing or deleting it asks first, since that replaces the newer change on
  every device. The count cannot be cleared, and entries with no older copy are not listed anywhere, so
  each unreadable entry a member adds under a new id stays counted on every member's device. Records
  written by earlier versions open as before: numbers and true/false where text is expected are shown as
  text, choice fields take any text, transcripts have no length limit of their own, and a transcript
  speaker that is not text is left out, the line kept. One an earlier version wrote that fails the check
  (an object from a malformed import file, or a paste or import of over 1,000,000 characters) is kept, not
  deleted, and counted the same way. The app does not save what it would not read: it names the field and,
  for text, the limit; imports shorten text over the limit and leave out values that are not text, and say
  so. Not checked: dates are any text; required fields can be missing; fields the app does not know can
  hold any text, number or true/false; a member can still write wrong but well-formed content; and share
  packages are not checked when the viewer opens them, so a hand-made package can still put an object
  where text is shown (the Content Security Policy blocks scripts).
- Signed requests do not name the node they are for: within the 5 minutes a signature is valid, a node can
  replay a member's request to another node that holds the same account, for example to list its inbox or
  delete a share there (metadata and availability, not record content). Each node accepts a signed change
  only once (until it restarts), but it cannot know whether another node has seen it.
- "Signature valid" on a SMART Health Card means it was signed by the key published at the URL named in
  the card; the issuer is not checked against a list of recognized issuers.
- The 12-digit safety code is about 40 bits; someone holding an invite link could search for a key that
  matches it with days of computing.
- Requests and invites decided on one device are kept as decided in the keyring (an invite until it expires,
  a request for a year, at most 1,000 entries): a keyring merge does not bring them back, and an approved or
  cancelled invite takes its other replies with it. Another device of the account can still approve a request
  it holds, or another reply to that invite, until its keyring has merged the one with the decision; a merge
  made by an app from before this list can bring them back; and a request kept on a device away for more
  than a year shows again. An approval is still refused when the profile lists the person as added or
  removed since the request came in.
- A manager can change another member's encryption key entry or the node list; membership documents have
  no member limit, so a very large one is slow to verify. An ML-KEM key in an entry must carry the member's
  own signature, but that signature is Ed25519.
- Post-quantum protection covers key wrapping only. Signatures (membership, operations, requests, a
  member's signature on their ML-KEM key) are Ed25519, which a quantum computer could forge; that needs an
  active attacker at that time, not stored copies. The Secret Key and share secrets are 128 bits.
- What stays exposed to someone who keeps copies today and breaks X25519 later (harvest now, decrypt later),
  for profiles shared before hybrid wrapping:
  - Until the profile's key upgrade, the grants in its membership document wrap the profile keys to X25519
    alone, and records and files written meanwhile use a key that is in them. The upgrade happens by itself
    on the owner's or a manager's device at its next sync once every member's app has an ML-KEM key; one
    member who does not update holds it up until the owner or a manager chooses "Update anyway" on the
    Access page (which names who it waits for).
  - After the upgrade, records and files written from then on use a key that was only ever wrapped in
    hybrid grants. Those written before it are not re-encrypted, and nodes keep them: they stay readable
    with keys from copies of the old grants (a node's own storage or backups, or anyone who copied them),
    which the upgrade removes from the document but cannot recall.
  - After the upgrade, an app from before hybrid wrapping can still put a v1 grant of the current key in the
    document through a node from before version 0.3.0 (newer nodes refuse it). Updated apps refuse that
    document; the next sync of the owner's or a manager's device takes the change and replaces the key at
    once, without waiting for anyone. Records and files written in between use the exposed key.
  Profiles created since, and profiles never shared, have no such grants.
- ML-KEM keys cannot be rotated or revoked yet: a member's signature on their key never expires, and the
  oldest key in their keyring stays the one published. Someone with a member's ML-KEM seed (and X25519 key)
  can open grants sealed to that member until their account is replaced.
- A member whose app has no usable ML-KEM key (none yet, or a published one that fails the FIPS 203 check)
  gets no grant when the key is rotated, and cannot read records written after it until their app
  publishes one and an owner's or manager's device adds their grant.
- Each profile has one home node, named in its signed membership document by address and by the random id the node
  gives itself (the first node when it was made; only the owner can change it). A membership change or key
  rotation names the document it was built on, and the home node takes it only as the next version of the document
  it holds; otherwise the device loads that one, and the change can be made again on top of it. It is then copied
  to the other nodes. The home node takes no copies but the owner's (so a home node restored from a backup catches
  up, however far behind it is) and the owner's move of the home away from it; elsewhere a copy more than 64
  versions ahead must be the owner's and bring a new key. A node that no longer knows the account is given it
  again. Only the owner sets or changes the home node's id: if the home node lost its data and made itself a new
  id, the owner is asked to confirm re-linking it, which happens only once the account is registered there again,
  never with an id another of the profile's nodes reports, and at most once a day (other devices report it and
  wait). (A document without the id, from before it, is recognized by its home node only through a configured
  public address, `--public-url`, which a node warns about at start when it is missing; the owner's device adds the
  id at its next sync with the home node, once a newer app has written `home`.) Devices take changes only from the home node, and from other nodes only a later
  move of it, so neither two devices at once nor a device that missed a change can undo another's change, and a
  device that missed a move cannot move the home back. A new device or an invitee takes a profile only from its
  home node: another node's document only points there, and is followed when it names the home the account's
  keyring records, or when it is the owner's and newer, in version and home move, than what the keyring recorded;
  a node the device does not use is contacted for nothing else. While that node does not answer, the device waits
  and names it. (If the keyring's home is gone and the newest document is a manager's, a new device waits for the
  owner's next change.) The cost: while the home node is down, changes to who has access wait, and a device that
  missed one gets it once the home node answers (records still sync through the other nodes). If the home node is
  gone for good, the owner adds another node as the home node (Settings); that move replaces the profile key, and
  the old home stays listed so that devices still using it get the move once it answers. A change the old home
  takes, from a device that has not seen the move, stays there until a later change of the owner's reaches it and
  replaces it. If that change was a removal, the owner's or a manager's device on that side is asked whether to
  remove the person again, and nothing written on that side after the removal is given to them.
- The home node decides which of two simultaneous changes wins, can refuse or delay changes or hold back the
  newest one, and can show different devices different validly signed documents of the same version (they
  follow it). It cannot forge or alter a membership document, add anyone, or read anything, like any other
  node.
- Apps and nodes from before version 0.3.0. A 0.3.0 node refuses a membership change that names no base
  document (from an app before 0.3.0) once a newer app has changed the profile, saying to update the app. A
  node from before 0.3.0 takes any newer valid document: through it, an older app can still replace a change
  made at the same time, and that node's copy, which decides whom it lets read, can differ from the home node's
  until a newer change replaces it; newer devices take nothing from that copy unless the node is the home node. A home node from before
  0.3.0 does not compare base documents: two newer devices still cannot both change a profile (each change is
  the next version), but one built on the other side of a split an older app made can replace a change.
- A device never drops a profile key. Where it holds two for one epoch (the two sides of a split), both open
  records, and the document's public fingerprint of its current key decides which one writes. At the same
  version, a document from the other side gives way to the home node's. An owner's or manager's device that
  holds keys from the other side grants them to everyone except a person that side had removed whom the document
  still lists from before the removal: they get none of those keys unless they are removed and invited again.
- Storage is isolated per origin: serve the app from an origin no other app uses.
- No time-delayed emergency access yet.
- No independent audit by a third party, and no fuzzing beyond the tests in `tests/`.
