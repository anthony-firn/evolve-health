# Evolve Health protocol (v1, with v2 key wrapping)

Encodings: base64url without padding for binary fields; JSON bodies; Ed25519 signatures (64 bytes);
AES-256-GCM output is `iv (12 bytes) ‖ ciphertext ‖ tag (16 bytes)`. `lp(x)` is the length of `x` as 4
bytes, big-endian, followed by `x`. ML-KEM-1024 is FIPS 203 (libcrux-ml-kem, compiled into
`web/src/lib/argon2.wasm`): encapsulation key 1,568 bytes, decapsulation key 3,168 bytes, ciphertext
1,568 bytes, shared secret 32 bytes.

## Accounts

```
signPub, boxPub   Ed25519 / X25519 public keys (raw, 32 bytes each)
kemPub, kemSig    ML-KEM-1024 encapsulation key (1,568 bytes, passing the FIPS 203 encapsulation key check)
                  and Ed25519(account, "EHkem1|" + acct + "|" + kemPub)
acct              base64url(SHA-256(signPub)[0..16])
kdf               { alg: "argon2id", m: 65536, t: 3, p: 1, salt }
secretKey         16 random bytes, shown as EH1-XXXXX-… (Crockford base32); never sent to a node
AMK               HKDF-SHA-256(ikm = Argon2id(NFKC(passphrase), salt) ‖ secretKey, salt, info = "evolve-health/v1/account|" + acct)
header            { version, c: AES-GCM(AMK, keyring JSON, aad = "evolve-health/v1/keyring|" + acct + "|" + version) }
nodeAuth          HKDF-SHA-256(secretKey, info = "evolve-health/v1/node-auth|" + acct); nodes store SHA-256(nodeAuth)
```

Signing in with the Emergency Kit, a new device asks every node the Kit lists (at most 8) for `header`, passing over
one that does not answer within 15 seconds, sends more than 2 MiB and 64 KiB, or sends an answer of another shape or
with `kdf` out of range (no stretching is spent on those), and opens the highest version first, which a node cannot
raise (it is in the associated data). Only headers of that version are tried, stretching once per `kdf`: when none
opens, no older one is, and the device names the nodes that sent them, so that the person can leave them out.

The keyring holds the private keys (PKCS#8), the profile keys by epoch, node addresses, open invites,
pending acceptances and preferences. Concurrent keyring edits from two devices are merged as a union. A
profile key is never replaced: where the two hold different keys for one epoch, the merging device's stays
in use and the other is kept in the entry's `otherKeys: { epoch: [key] }`, used only to open records sealed
with it. Requests and invites decided on one device (approved, declined, cancelled, or dropped because another
device decided first) are listed in `decided: { id: until }`, which a merge applies to both sides, so neither
comes back, nor a request made with a decided invite; an invite's entry lasts until the invite expires, a
request's for a year, at most 1,000 entries.
A request records the membership version it came in on (`v`); approving it is refused when the document lists
the person as added, or removed, after that version. A listing without `addedIn` (from apps before it), met when
the approval is made again on a newer document, is a conflict to try again, as for someone already a member.

Keyring `v: 2` adds `kems: [{ seed, pub, sig, at }]`: ML-KEM-1024 key pairs, each kept as its 64-byte
seed `d ‖ z` (the key pair is ML-KEM.KeyGen_internal(d, z)), with the public key, its `kemSig` and the
time it was made. A `v: 1` keyring gains one key pair the first time it is unlocked, and is sealed again
as `v: 2` under the next header version; nothing else in it changes. Merging keeps every key pair (union
by `pub`), so boxes sealed to any of them still open; the oldest (`at`, then `pub`) is the one published,
so two devices that each added one settle on the same key. A keyring without `kems` whose account record
carries a `kemPub` lost its keys (an app version that dropped them while merging): the device merges the
keyring a node holds first, and makes a new key pair only if that has none either. ML-KEM keys cannot be
rotated or revoked yet: `kemSig` has no expiry, and the oldest key stays the published one.
The FIPS 203 encapsulation key check is: 1,568 bytes, and each 12-bit coefficient encoded in the first
1,536 bytes is below q = 3329 (ByteEncode12(ByteDecode12(ek)) = ek). Clients run it on every `kemPub` they
read (entries, invite replies, keys published on nodes) and nodes on every `kemPub` they store.
For each profile it also pins `owner` and the highest membership `version` and `epoch` a node has held,
and the `home` node of that version: raised only for a document its home node served or accepted, never
for a change no node has accepted, so a new device can always open what the nodes hold. A document from a node for another
profile, another owner, or an older version or epoch than the pin is refused and reported as a sync
problem; the copy stored on the device is compared by profile and owner only. Keyrings without
`version` and `epoch` get them the next time a node confirms the document.

## Profiles (spaces)

A profile has a random 128-bit id and one AES key per epoch.

**Operation** (plaintext, padded to a 256 B…64 KiB bucket with a 4-byte length prefix):
`{ rid, kind, data, del, hlc }` where `hlc` = `base36(ms).base36(counter).device`.

**Envelope**: `{ v: 1, space, id, epoch, author, c, sig }`
- `c = AES-GCM(key[epoch], padded op, aad = "EHop1|space|id|epoch|author")`
- `sig = Ed25519(author, "EHop1|space|id|epoch|author|" + c)`

State is, per `rid`, the operation with the greatest `hlc`. Clients check every operation on its own and skip
any that is malformed (`rid` and `kind` strings, `hlc` in the format above, `data` an object unless `del`).
Operations dated more than 10 minutes ahead of the reader's clock are held back until the profile is next loaded.

**Files**: per-file random key; chunk *i* of *n* (262,140 bytes before padding) sealed with
`aad = "EHblob1|i|n"`; stored at SHA-256(ciphertext). The record holds `{ k, h: [hashes], size, type, name }`.

**Membership** (signed JSON; signature over the canonical JSON without `sig`, prefixed `"EHmem1|"`):

```
{ v: 1, space, kind, owner, version, epoch, nodes,
  grantsV?: 2, keyCheck?: "<epoch>." + base64url(SHA-256("EHkey1|" + space + "|" + epoch + "|" + key[epoch])),
  home?: one of nodes, homeId?: that node's id (GET /v1/info), homeMoved?: version of the last home move,
  members: [{ acct, role: owner|manager|contributor|viewer, signPub, boxPub, kemPub?, kemSig?, since, addedIn?, writeUntil? }],
  former:  [{ acct, signPub, removed, removedIn?, writeUntil? }],
  grants:  { acct: box(member, { space, keys: { epoch: key }, otherKeys?: { epoch: [key] } }, "grant|space|acct") },
  certs:   { managerAcct: Ed25519(owner, "EHmgr1|space|acct|signPub") },
  meta:    AES-GCM(key[epoch], { names }, "meta|space"),
  signer, updatedAt, sig }
```

Accepted after a previous version when: same space and owner, higher version, epoch not lower, signer is
the owner or a certified manager of the previous version, managers did not change managers or
certificates, every member's id matches its key, a member's `kemPub`, when listed, passes the FIPS 203
check and comes with a `kemSig` that verifies under that member's `signPub`, and `grantsV` is absent or
2. With `grantsV: 2` every grant must be v2, and once a version has it every later one must too, so an
app from before hybrid wrapping (which keeps fields it does not know) gets its change refused with a
message to update the app. `keyCheck` names the profile key of one epoch: set when the profile is made and at
every key rotation, kept by every other change, and never for a later epoch than the document's. (An app from
before `keyCheck` keeps it through its own rotation, where it then names an earlier epoch and says nothing.)
`home` names the profile's home node and must be one of `nodes`; without it, the home node is the lowest node
address in `nodes`. A version whose home node, `homeId` (once set) or `homeMoved` differs from the previous
version's, or that drops `home`, must be signed by the owner, and must raise `homeMoved` when it has `home` itself
(dropping `home`, as removing the last node does, need not).
A first-seen document must be signed by the owner or by a manager holding an owner certificate (version 1
always by the owner). `version` and `epoch` are whole numbers from 1 up to 2^53 - 1.

A change of any kind is the next version of the device's current document, sent to the home node (that of the
version it follows) with `?base=<sig of that document>`, and takes effect on the device only once the home node
has accepted it; the device then copies it to the other nodes with `?copy=1`, and keeps any document a sync
loaded meanwhile other than the one it built on or the change itself. When that document is another side of a
split (an owner's home move another node took, perhaps with later changes), the change is not in it, and is made
once more on top of it as below: so it is when the document is of the change's version or older, or its
`homeMoved` differs from the change's and is not above the change's version. A profile without nodes changes at once, unless the device's document changed
meanwhile. The home node's 409 means it holds another document (another change won, or the device missed one): the
device loads the home node's document, and makes the change once more on top of it if it still fits there; so does a
device whose document changed meanwhile on a profile without nodes. A key replacement on its own and catch-up
grants are not made again (the next sync works out what is still due), and an approval is refused, on any try,
once the document lists the person as added or removed after the request came in (see the keyring above).
A 422 is a rule the document breaks. Devices write `home`, and `homeId`
from the home node's `/v1/info` (never an id another of the profile's nodes also gives), down in the first change
they make, and set `homeMoved` to the version that moves the home node. A node that answers 401 "Unknown account" (it lost its data, or went back to a backup) is given the
account again (`PUT /v1/accounts/:acct`), and the request is made once more. Only the owner sets or changes
`homeId`. When the home node's id differs from the document's (its 404 and `/v1/info`, or the `node` field of `GET
/v1/spaces/:space`), the owner is asked to confirm re-linking it: once registered there again, never to an id
another of the profile's nodes reports, and at most once a day per profile, the owner's device writes the new id
as an ordinary change. Other devices report it instead of copying there. A node takes no copy when its stored
document names it home (by `homeId`, else by its configured public address), unless the copy is the owner's
(however far ahead: a home node restored from a backup catches up) or moves the home node away; elsewhere a copy
more than 64 versions ahead must be the owner's and have a higher epoch. Devices take a newer document only from
the home node, and from any other node only one with a higher `homeMoved`; a newer document there that they cannot
follow is a sync problem, as is, for a device that is not the owner's, a home node holding an older document than
its own. A device without the profile takes it only from its home node: any node's document only points there, and
is followed when it names the keyring's `home` (with none, one of the nodes asked), or when it is the owner's and
newer than the keyring's pins in version and `homeMoved`. A node the device does not use is contacted only for the
owner's move since the pins (and the account registers there), each step must follow from the one before, and
while the home node does not answer the sync problem names it. An invite is accepted the same way. A document
without `home` (from before it) is taken from any node it lists. At the same version, a different document on the
home node (two sides of a split an older app made) replaces the device's, after checking it as a first-seen
document that does not lower its pins or drop `grantsV`. When the home node is gone for good, the owner adds
another node as home with a key rotation that the new node accepts (the old home stays listed).

No profile key is dropped. A grant that brings another key for an epoch the device holds adds it to the entry's
`otherKeys`, which only open records; for the document's epoch, the key the device writes with is the one
`keyCheck` names, else the one its grant brings (with neither, it cannot write, approve, change roles or replace
the key until it gets one), also after a keyring merge. An owner's or manager's device whose own grant lacks keys
it holds (keys from both sides of a split) grants every member all of them, `otherKeys` included. A removal in
the device's previous document (`former`, with the version `removedIn`) of someone a newer document lists as
added before that version (`addedIn`; a removal the other side of a split did not have) is kept in the keyring
entry's `undone`: grants to that person carry no `otherKeys` until they are removed again or added again, and the
owner's or a manager's device asks whether to remove them again.

Clients accept an operation from a helper or above at any time, and from a viewer or former member only
if its clock reading (milliseconds) is no later than their `writeUntil`: the changer's clock reading when
someone was demoted to viewer or removed, 0 for people added as viewers. Entries without it fall back to the
document's `updatedAt` for viewers and `removed` for former members; the next change made by a current
client writes the viewer fallback down so it does not move. Nodes cannot read clock readings and do not
apply this rule.

**Key wrapping.** Every box is now written as v2; v1 boxes are still read.

`box(recipient, m, ctx)`, v2, hybrid, to the recipient's X25519 key `pkX` (`boxPub`) and ML-KEM-1024 key
`pkM` (`kemPub`):

```
(esk, epk) = X25519 key pair, fresh
ssX        = X25519(esk, pkX)                       (32 bytes; all zero is refused)
(ctM, ssM) = ML-KEM-1024.Encaps(pkM)                (pkM passes the FIPS 203 encapsulation key check)
T          = SHA-256(lp(ctx) ‖ lp(ctM) ‖ lp(epk) ‖ lp(pkM) ‖ lp(pkX))
K          = HKDF-SHA-256(IKM = ssM ‖ ssX, salt = 32 zero bytes, info = "evolve-health/v2/hybrid-box" ‖ T, L = 32)
c          = AES-256-GCM(K, m, aad = "evolve-health/v2/box|" + ctx)
sent as      { v: 2, e: epk, k: ctM, c }
```

Opening computes `ssX = X25519(sk, epk)` and `ssM = ML-KEM-1024.Decaps(dk, ctM)` and the same `K`. Both
shared secrets, both ciphertexts (`epk` is the X25519 one), both recipient public keys and the context
go into `K`, as in X-Wing, so changing, removing or swapping either half, or reusing one half from
another box, gives another key and the tag fails. (ML-KEM's implicit rejection turns a changed `ctM` into
an unrelated `ssM`, not an error.) A box with `v: 2` must carry `k`; one with `k` must say `v: 2`; any
other `v` is refused, so a v2 box cannot be read as v1 and a v1 box cannot pass as v2 (the labels and the
key derivation differ).

v1 (read only, X25519 alone, written before hybrid wrapping): ephemeral X25519 → shared secret →
HKDF-SHA-256(salt = epk ‖ pub, info = "evolve-health/v1/box|" + ctx) → AES-GCM(m, aad = ctx); sent as
`{ e: epk, c }` with no `v` and no `k`.

**Who gets a grant.** Grants are written only in v2, so a member needs a usable `kemPub`: from their entry,
from their request, or from `GET /v1/accounts/:acct/public` on the profile's nodes, accepted only when it
passes the FIPS 203 check and its `kemSig` verifies under the `signPub` in their entry, and then recorded in
the entry. A member without one (an app from before ML-KEM, or one whose published key fails the check) is
added or kept without a grant and keeps the profile keys they already hold; the owner's or a manager's
device asks the nodes again (it keeps each answer 5 minutes) and, once it finds a usable signed key, puts it
in the entry with a v2 grant of every key it holds. The same happens when a member's published key differs
from a usable one in their entry (their app lost its key and made another), at most once a day per member.
An invite reply whose key fails the check or its signature is kept as a reply without a key.

**Key rotation** (removing someone, or the key upgrade below) adds an epoch with a new random key and
replaces `grants` with v2 grants of all keys for every member with a usable `kemPub`, the person rotating
included, and sets `grantsV: 2`, so no v1 grant is left in the document nodes store. The device uses the new
key only once a node has accepted the document (for a profile with nodes): if none does, nothing changes on
the device, and when two devices rotate at once the node takes one and the other loads it at its next sync
(its own grant in the document gives it the key even if the device lost track of its own change). Records
are not re-encrypted: earlier epochs' keys travel inside the new grants, and records written from then on
use the new key.

**Key upgrade.** A shared profile without `grantsV` (its key may have been in a v1 grant) is rotated by the
owner's or a manager's device during sync as soon as every member has a usable `kemPub` (tried at most every
5 minutes). A profile counts as shared when it has grants or more than one member. The Access page names who it
waits for and offers "Update anyway", after which those people get no grant until their app publishes a usable
key, and are then caught up as above. Profiles created since carry `grantsV: 2` from version 1. A document with
`grantsV: 2` and a v1 grant (an app from before hybrid wrapping, through a node from before 0.3.0) is refused
by clients; when everything else in it verifies, the owner's or a manager's device takes it and rotates at
once, without waiting for anyone.

## Invites

The invite link carries `{ n: nodes, o: inviter, os, ob: inviter keys, oq: SHA-256(inviter kemPub),
w: owner, s: space, mv: membership version, hm: its homeMoved, i: id, k: 16-byte secret, r: role, l: profile
name, f: inviter name, x: expiry }` in the URL fragment. `mv` and `hm` are the invited person's pins: an older
document is refused, and a home move is followed only with a higher `homeMoved` (a link without them follows a
move only to a node it lists). The ML-KEM key itself does not fit the link's QR code: the invited person fetches it with
`GET /v1/accounts/:o/public` from a node that lists `hybrid-box`, and uses it only if `signPub` and
`boxPub` match `os` and `ob`, `kemSig` verifies under `os`, and its SHA-256 is `oq` (links made before
`oq` existed rely on `kemSig` alone). They post `box({ ob, kemPub }, { type: "invite-accept", invite,
space, acct, signPub, boxPub, kemPub, kemSig, name, mac: HMAC-SHA-256(k, canonical{ invite, space, acct,
signPub, boxPub, kemPub, kemSig, name }) }, "inbox|" + inviter)` to the inviter's inbox. A reply from an
app before ML-KEM carries no `kemPub` (and was sealed in v1); a reply that carries one must have a valid
`kemSig`. Both sides show a safety code: the first 64 bits of SHA-256 over both parties'
`acct:signPub:boxPub` (sorted) as 12 decimal digits. The inviter approves by adding the member and a
grant to the membership; the invited person verifies the inviter's keys against the link before using it.

## Shares

```
secret  16 random bytes; salt = HKDF-SHA-256(secret, "evolve-health/v1/share-salt"), 16 bytes
pinKey  only with a PIN: Argon2id(PIN, salt, m = 19456, t = 2, p = 1)
key     HKDF-SHA-256(secret ‖ pinKey, salt, "evolve-health/v1/share")
proof   HKDF-SHA-256 of the same input and salt as key, info "evolve-health/v1/share-pin"; hosted shares with a PIN only
bytes   [1, hasPin, salt(16)] ‖ AES-GCM(key, pad(deflate-raw(JSON package)), aad = first 18 bytes)
links   viewer#1.<secret>.<bytes>             self-contained
        viewer#n.<secret>.<id>.<node>         hosted (node is URL-encoded; everything after the 3rd dot)
files   { format: "evolve-health-share", v: 1, data } + share code (secret in base32)
```

The package holds `{ id, createdAt, expiresAt, recipient, purpose, notice, from, subject, profile,
records, files }`. Viewers refuse expired packages; nodes delete hosted ones at expiry.

A hosted share with a PIN is uploaded with `EH-Pin-Hash: base64url(SHA-256(proof))`, and the node hands it
out only with `EH-Share-Pin: proof`: 401 without it, 403 with a wrong one, and after 5 wrong tries in a row
the share is deleted (410). The node never has the secret, so it cannot test PINs itself. Hosted PIN shares
stored before nodes checked PINs are refused (410). Self-contained links and files carry the package, so
their PIN can be guessed offline (1,000,000 Argon2id runs).

## Node API

Authenticated requests send
`Authorization: EH1 acct=<acct>,t=<ms>,sig=<Ed25519("EH1\nMETHOD\npath?query\nt\nbase64url(SHA-256(body)))>`;
the node accepts timestamps within 5 minutes, signatures only in canonical base64url, and a signature on
anything but a GET only once. Signatures are deterministic, so a client must not sign two identical
requests (same method, path, query and body) with the same `t`: give the later one a later `t`, as the
reference client does by adding a millisecond, never more than about a second ahead of its clock (it counts
per account: another account's requests are signed with another key). The
node remembers used signatures in memory only, so a restart forgets them. The string does not name the
node, so another node holding the same account would accept it within that time.

| Method and path | Who | |
|---|---|---|
| `GET /v1/info` | anyone | `{ software: "evolve-health-node", version, id, name, registration, features, limits }`; `id`: made at random when the node first answers, from 0.3.0; `features` lists `share-pin` from 0.2.0, and clients publish a share with a PIN only to nodes that list it; `hybrid-box` from 0.3.0, and clients send invite replies only through nodes that list it |
| `PUT /v1/accounts/:acct` | the account | register or update `{ signPub, boxPub, kemPub?, kemSig?, authHash, kdf, header }` (keys and authHash 43 characters; `kemPub` 2,091 characters passing the FIPS 203 check and `kemSig` 86, given together as text, the signature not checked by the node; kdf Argon2id parameters with p 1 to 4, t 1 to 10, m from 8p to 262,144 KiB and a 16-byte salt, the only ones apps open an account with); header version must increase; a request without `kemPub` keeps the stored one |
| `GET /v1/accounts/:acct/public` | anyone | public keys: `signPub`, `boxPub`, and `kemPub` with `kemSig` once the account has published them |
| `GET /v1/accounts/:acct/header` | `Bearer nodeAuth` or the account | sealed keyring with the account's public keys (`kemPub` and `kemSig` too), for signing in on a new device |
| `DELETE /v1/accounts/:acct` | the account | erase keyring, inbox and the account's shares; refused (409) while it owns profiles on the node |
| `POST /v1/accounts/:acct/inbox` | anyone | sealed message `{ v: 2, e, k, c }` (`e` 43 characters, `k` 2,091) or v1 `{ e, c }`, at most 16 KiB, 200 waiting |
| `GET /v1/accounts/:acct/inbox` · `DELETE …/inbox/:id` | the account | |
| `PUT /v1/spaces/:space` | owner or manager | create (owner) or update membership. `?base=<sig>`: a change, taken only as the next version of the stored document whose `sig` it names (409 otherwise); `?copy=1`: a copy, taken when newer (409 when not), never where the stored document names this node home unless it moves the home away, skipping versions only if the owner's, and more than 64 ahead only if the owner's with a higher epoch (422). Neither: from an app before 0.3.0, refused (422) once the stored document has `home` or `grantsV`, or once the node took a change with `base`, or a copy with `home` or `grantsV`, for the profile (it keeps that it did). 422 with the rule when the document breaks one; the stored document sent again is answered 200 |
| `GET /v1/spaces/:space` | members and former members | membership, sequence number and the node's id (former members, so their devices can verify a removal) |
| `DELETE /v1/spaces/:space` | owner | erase the profile from the node |
| `POST /v1/spaces/:space/ops` | helpers and above | up to 500 envelopes, each verified against membership; failures are skipped and counted (`{ added, rejected, seq }`) |
| `GET /v1/spaces/:space/ops?after=n` | members | `{ ops, next, more }` in node order |
| `POST /v1/spaces/:space/blobs` | members | `{ hashes }` → `{ missing }` |
| `PUT` · `GET /v1/spaces/:space/blobs/:hash` | helpers and above · members | chunk must hash to its name |
| `PUT /v1/shares/:id` | any registered account | raw bytes, header `EH-Expires: <ms>`, and `EH-Pin-Hash` for a share with a PIN |
| `GET /v1/shares/:id` | anyone with the link (and `EH-Share-Pin` for a PIN) | raw bytes; records the time (only) of each open |
| `GET /v1/shares/:id/log` · `DELETE /v1/shares/:id` | creator | opens, or withdraw |

Storage written to a profile counts against its owner's quota (each operation as stored, plus 128 bytes
for its index, in UTF-8 bytes; envelopes must have `v` 1, a positive integer epoch, a text author and a base64url `c`), including its membership document (at
least 16 KiB, which leaves room to remove people from a small profile; growth past what was charged is
refused with 507 when the owner is at quota); shares count against their creator, and the
account record (sealed keyring) against the account. The bundled server limits each route's body before
reading it (shares: the share limit; operations: 16 MiB; membership: 4 MiB; keyring: 3 MiB; file chunks:
300 KiB; inbox: 16 KiB; anything else: 64 KiB), and bodies over 1 MiB need a signature header naming an
account the node knows, except registration. Body bytes count against one limit as they arrive, until
their request is done (256 MiB by default, `--inflight-mb`), and one client address may hold a quarter of
it; the server refuses to start with a limit whose quarter would not fit a share of the `maxShareBytes` in
`/v1/info` (below 256 MiB). The account a request names does not count, since it is not verified until the
body is read. Nothing is set aside before bytes arrive: a request whose stated length cannot fit now is
answered 503 with `Retry-After` before its body is read, and one that would go over while it is read gets
503 and its connection is closed. A body that sends nothing for 30 seconds is dropped, and Node.js's
header and request timeouts are set to 20 seconds and 5 minutes. At worst, bodies take about twice the
limit in memory for a moment (each is copied once when complete), plus Node.js's read buffer per open
connection.
