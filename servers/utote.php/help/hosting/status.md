# Status of these pages and their sources

**Checked: 2026-11-08.** Datastore repo `main` at `03fe3e7`, branch `relay-profile-oauth` at `e66d70f`. utote repo `main` at `cbaa47f`.

## What the labels mean

| Label | Meaning |
|---|---|
| Stable to publish | The text matches the datastore repo's `main` and the measured behaviour. It does **not** mean the design is settled. The contract itself is a v0.4 draft, and it can change. |
| Draft | The text depends on code that is spike-grade, or on a design that is still for review. Expect changes. |
| Coming | In a branch or a plan, and not in `main` yet |
| Proposed | Nobody has built it, or decided to build it |

## The pages in `help/hosting/` (utote repo)

| Page | Label | Why |
|---|---|---|
| `help/hosting/README.md` | Stable to publish | The decision table shows the cautions for each option. Change it when an option changes. |
| `help/hosting/what-a-server-must-speak.md` | Stable to publish | Every rule comes from `CONTRACT.md` on `main`. §11, §12 and the `invite` right are marked "coming" or "planned". |
| `help/hosting/dsd-on-a-home-box.md` | Stable to publish | It matches `dsd/` and `docs/developers.md` on `main`. It keeps their warnings: the daemon is not deployed, and the TLS steps have no test. |
| `help/hosting/tote-on-shared-php.md` | Draft | The relay is spike-grade and not reviewed. §11 will change its setup: accounts, a settings route, and the invite link form. |
| `help/hosting/security.md` | Draft | The trust table comes from a design that is for review. The `allow_plain` setting moves from the namespace to the account in §11. |
| `help/hosting/other-options.md` | Proposed | Nothing on it is built. D1 needs The owner's ruling. |
| `help/hosting/status.md` | Draft | Update it at each change to the pages above. |

## The sources

| Document | Repo and ref | Label | Note |
|---|---|---|---|
| `CONTRACT.md` §0–§10 | datastore, `main` | Stable to publish, as a draft contract | Its title says "v0.4 draft, corrections expected" |
| `CONTRACT.md` §11 Relay profile | datastore, `relay-profile-oauth` | Coming | Not in `main` |
| `CONTRACT.md` §12 OAuth 2.1 shapes | datastore, `relay-profile-oauth` | Coming | Not in `main` |
| `docs/superpowers/specs/2026-11-08-tote-relay-design.md` | datastore, `relay-profile-oauth` | Draft | "Design for review". Holds the trust table and the spike's measurements. |
| Task 10, the `invite` right | datastore, `relay-profile-oauth`, commit `e66d70f` | Planned | A plan only. No code or test yet. |
| `docs/security-model.md` | datastore, `main` | Stable to publish | Ruled by the owner, 2026-11-02. It says the contract wins where they differ. |
| `docs/app-authors.md` | datastore, `main` | Stable to publish, except §3a | §3a, sealing, says "Not ready for real data" |
| `docs/users.md` | datastore, `main` | Stable to publish | Its owner tasks describe the daemon, not the relay |
| `docs/developers.md` | datastore, `main` | Stable to publish | The operator's guide for `dsd` |
| `README.md` | datastore, `main` | Stable to publish | "Status: not deployed" |
| `HANDOFF.md` | datastore, `main` | History | `docs/developers.md` says it is history, and the contract wins |
| `README.md` | utote, `main` | Draft | "Spike-grade code. It is not yet reviewed." |
| `.htaccess`, `deploy.sh`, `schema.sql`, `relay.php` | utote, `main` | Draft | Spike code. The `.htaccess` quirks were measured on the reference host. |

## Open items found while writing

| Item | Where |
|---|---|
| The brief listed `sodium` as a requirement. No utote file calls it. | `tote-on-shared-php.md`, Requirements |
| A page cannot read a `POST /invites` reply, because `/invites` sends no CORS headers on `main` or on the branch. The planned share-invite button needs a rule for this (inferred). | `what-a-server-must-speak.md`, Invites from a device |
| No restore of a relay backup has been tested | `tote-on-shared-php.md`, Back up |
| The relay has no schema version or upgrade steps | `tote-on-shared-php.md`, Upgrade |
| The Cloudflare KV and D1 facts come from the brief for these pages, not from Cloudflare's own documentation | `other-options.md` |
