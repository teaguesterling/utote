# Security for hosts

**Status: draft, 2026-11-08.** Sources: `CONTRACT.md` and `docs/security-model.md` on the datastore repo's `main`, the tote relay design (branch `relay-profile-oauth`), and the utote code. Where this page and the contract differ, the contract wins.

The main idea: **treat the host as untrusted.** A relay holds documents and versions, and passes them between devices. It must not need to be secure or powerful (design, "Why").

## Sealed and plain

| | Sealed | Plain |
|---|---|---|
| What the host stores | An envelope: `clear`, `meta` and `sealed`. `sealed.ct` is AES-GCM ciphertext. | The JSON document as the app wrote it |
| Who can read the content | Only a device that holds the key | The host, and anyone who reads its disk or its backups |
| The default | Yes. A collection is sealed unless the manifest says `"sealed": false`. | Only when the manifest says so |

Even in a sealed collection, the host can read these (§2):

- the keys, including each placeholder in a key, such as the `monday` in `weeks/{monday}`;
- the `clear` fields, which are not encrypted;
- sizes, timing, versions, `meta` and `updated_by`.

Keep private words out of keys and out of `clear`.

**Status of sealing:** `docs/app-authors.md` §3a says "Not ready for real data". No outside person has reviewed the key design. Recovery and member confirmation are not built. The iPhone test has not passed, and it is a release gate.

## The `allow_plain` choice

A relay starts with plain collections **off**. The owner must turn them on, after a warning that the host can read them (design, decision 3).

- With `allow_plain` off, a `PUT` or `PATCH` to a plain collection gets `422 plain_not_allowed`. The hint says that the host could read the data, and how to turn it on.
- A delete, a read and `init` are not refused. A delete removes plain data and adds none.
- Today, in the tote spike, the setting is on each namespace (`allow_plain` in `schema.sql`). The owner changes it on the host: `php relay.php allow-plain <ns> on|off`.
- **Coming** in §11: the setting moves to the account, and covers each namespace the account owns. A `PUT /ns/{ns}/settings` route with `admin` sets it from a device.
- A full server, such as `dsd`, has no such setting. It behaves as if plain collections are allowed (§11, coming).

the planner app writes `weeks`, `checks` and `household` as plain today. So on a relay, the owner must turn `allow_plain` on, or the app cannot write. The app plans to seal `household`. `weeks` and `checks` stay plain by the owner's choice (design, decisions 4 and 12).

## What a breached host can see

Assume an attacker has the database, the files and the configuration.

| The attacker gets | Because |
|---|---|
| Every plain document, with its history of versions | The host stores them as JSON |
| The keys, the `clear` fields and the sizes of sealed documents | §2 lists them as not protected |
| No sealed content | The host holds no key |
| No working token or invite code | The host stores a SHA-256 hash of each token and each code (`schema.sql`, §4 of the security model) |
| The power to mint new grants, and to refuse a revoke | The root hash and the database are on the host |

## The trust table

What a hostile host can do, and what the client catches. From the design, "The trust boundary":

| The host can | The client's defence today | Gap |
|---|---|---|
| Read plain collections | `allow_plain` is off by default, and the app warns when it is on | None, by the owner's choice for the planner app's weeks and checks |
| Read sealed bodies | None needed: it holds ciphertext | None |
| Use a stolen token | Key-bound tokens. Tokens are stored as hashes. | Two kinds of token stay bearer, and a copy of each works anywhere: the root token; a grant an admin makes with `POST /grants` and no `jkt`. Every grant redeemed from a code is key-bound (a redeem needs a proof). An invite minted before 2026-11-11 can still redeem at `/invites/{code}/redeem` with no `return`, as a bearer grant, until it expires (7 days at most) |
| Return an old version | The adapter refuses a version that goes back, for sealed collections | Plain collections are not checked |
| Drop or hold back a write | None | A device cannot tell a dropped write from a slow one |
| Mint a grant | None | The owner of a host can always mint grants for itself |
| Refuse a revoke | None | Revocation trusts the host |

The sealing guide adds one more gap. A host can serve an old copy to a device that has no record of newer versions, such as a new device (`docs/app-authors.md` §3a).

## Key-bound tokens

A grant with a `jkt` is bound to one key pair (§0, RFC 9449).

- In a browser, the adapter makes the key in IndexedDB (`ds-keys`), and the browser cannot export it.
- Each request carries a fresh proof, signed by that key.
- A copied token alone then gets `401 dpop_required` or `401 dpop_invalid`.
- On a script device, the key file is the secret. Keep it at mode `0600`, out of git and out of logs (`docs/app-authors.md` §8).
- The device clock must be within 300 seconds of the server's clock.

The tote spike measured this on the live reference host: a copied token was refused with `dpop_required` and `dpop_invalid` (design, 2026-11-08).

## Invites

| Property | Rule |
|---|---|
| Single use | A tote CLI code works once. A second redeem gets `410 code_used`. Two redeems in a race: one wins (`index.php`). |
| Bound to an origin | The code holds the app's origin. A redeem from another origin gets `403 origin_refused`. The new grant works only from that origin. |
| Lifetime | A tote CLI code lasts `invite_hours`, 24 hours by default. A code from the daemon's connect page lasts 5 minutes. A `POST /invites` invite on `main` lasts 7 days unless `expires` is set. **Coming** in §11: a relay's invite lasts at most 24 hours. |
| Strength | Codes are random, from `random_bytes`. They are 32 bytes for a CLI code and 16 bytes for a `POST /invites` invite (`lib.php`, `index.php`). |
| No server address from the link | The app asks the person to confirm the host before it redeems (§8, threat T14) |

An invite link is a secret until it is used. Send it by a private channel. A link preview does not spend a tote code, because the code is in the URL fragment, and a browser does not send the fragment (inferred from how URLs work).

## Origins and CORS

- A grant holds the origins that it works from. A request from another origin gets `403 origin_refused`, and the server does nothing.
- CORS headers reflect a known origin only. They never use `*`, and never allow credentials.
- CORS decides who can **read** a reply. It does not stop a request from being sent. So the server checks the origin before it acts (§0).
- An origin check stops a stolen token in another web page. It does nothing against `curl`, which can send any header (`docs/security-model.md` §3). Key binding covers that case.
- One origin, one app. Two apps on one origin share their tokens, because `localStorage` is per origin.

## What an operator must never do

These come from the owner's standing rule: no secret, unlock key or private key in any request, log or Web Storage.

- **Never put a secret in a configuration file.** On tote, `config.local.php` holds no secret. The database password is in `private/db-pass`. The root token is stored only as its SHA-256.
- **Never put a secret in a URL.** That includes tokens, passwords and connection strings. The contract keeps tokens out of URL queries and redirects (§7, security model §4). An invite code goes only in the URL fragment.
- **Never log a token, a proof, a code or a key.** The contract's refusals never repeat a token or a proof.
- **Never ask a person for an unlock key, a password or a Secret Key.** The server never needs them. They stay on the device.
- **Never turn on a test switch on a real host.** `RELAY_TEST_ALLOW_PLAIN_AT_INIT=1`, or `test_allow_plain_at_init` in `config.local.php`, makes every `init` turn `allow_plain` on (`lib.php`). The owner then never makes the choice. It exists only so the conformance suite, whose collections are all plain, can run. The design says it does not count toward a conformance claim.
- **Never serve the admin CLI or the configuration over the web.** Check that `relay.php`, `config.local.php` and `private/` each return `403`.
- **Never give the server's address to an app through a link.** The app's author chooses a default, and the person chooses where their data lives (`docs/app-authors.md` §2).
- **Do not keep a root token unless a tool needs it.** It is never key-bound.

## What these controls do not cover

- Someone with an unlocked device has that device's access until you revoke its grant.
- Revoking does not erase the copy on the device.
- A host owner can always read plain data, mint grants and ignore a revoke.
- Physical access to the server defeats every control on the server.
