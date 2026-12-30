# utote.php roadmap

The relay profile in PHP and MySQL, for shared hosting. Items recorded during the relay-profile and OAuth work, 2026-11-10:

- **Done (branch relay-invites-scoped, 2026-11-11): `POST /invites` returns the link form.** It mints an out-of-band code, as the CLI
  does: `return` required, single use, at most 24 hours (CONTRACT §11 :548-549). Four full-provider invite tests now fail against the
  relay for that reason; `profile: "relay"` (next item) lets the suite skip them. **Done (2026-11-28):** the `invite` right, CORS on
  `POST /invites`, and `relay.php allow-invite`. A connected phone can invite another. The relay still has no `/connect` page.
- **Done (branch relay-profile, 2026-11-13): `profile: "relay"`, `account`, `PUT /ns/{ns}/settings`, and optional needs.** `/whoami`
  says `profile: "relay"` and returns `account` (this relay has one account per instance, so the id is the instance path; root gets null).
  The settings route sets `allow_plain` (admin). `init` applies a manifest whose optional needs this relay lacks (kv, blobs, sql), drops
  them, and returns `skipped`. `test_plans.py` now carries the `plans` capability marker that §11 asks for. Local relay suite, run with
  `DS_EXPECT_PROFILE=relay`: 129 failed, 305 passed, 376 skipped (before: 403 failed, 228 passed, 169 skipped).
- **What the 129 are (2026-11-13), by file:** the `schema` right (test_schema_right 25), the `invite` right (test_invite_right 21),
  scopes (test_oauth_scope 17), OAuth (test_oauth 5, test_oauth_device 5), the moved state (test_moved 9), import and export
  (test_export 2 and some of test_sealed 14), and manifest checks the relay does not make (test_redteam 22: migration cycles and
  `json_schema` reach). Also test_relay_profile 3 (views), test_grants 2, test_docs 2, test_security 1, test_namespace 1. Each is a
  relay gap or a test that needs a §11 marker. Sort them before the relay is called conformant.
- **`e2e/two-devices.mjs` predates the adapter's sealed-by-default rule.** Against a local relay it fails 2 of 11 with `no_keys`
  (measured 2026-11-11, the same on main b8d9956 and after utote.js B4): the script must call `useKeys({}, { plain: ['notes'] })`
  before it writes a plain collection.
- **Done (same branch): collection-scoped grants and the `insert` right** (CONTRACT §6). A grant with `collections` reaches only those
  collections of one instance, and nothing outside documents. The live DB needs `php relay.php schema` once, which adds
  `grants.collections`. `test_scoped_grant_reaches_nothing_outside_docs` still fails: the relay has no `/audit` or `/export` route
  at all, so they answer `404 not_found`, not `capability_not_declared`.
- **Done (same branch): every relay redeem needs a DPoP proof** (CONTRACT §7 :355; the owner, 2026-11-11). A leaked link redeemed with no
  key gets `401 dpop_required`, and every grant a relay mints from a code is key-bound. Cost: a browser that cannot keep a key cannot join.
- **The tote build list** from the relay-profile-oauth final review: OAuth 2.1 routes, the invite right, key-bound tokens.
- Storage tiers; a demo bucket; the first-init race; the stale `409` hint; the example.org origin for invite grants.
- **A configurable deploy target.** `deploy.sh` names the operator's own SSH hop. It should read the host alias and the hop from the
  environment before a public release.
- **Idea, not designed: an owner sign-in on the relay,** so that a web page can make invites. The idea is from the family apps,
  2026-11-27. No design is approved.
