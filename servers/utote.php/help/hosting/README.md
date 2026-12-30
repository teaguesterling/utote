# Host your own sync server

**Status: draft, 2026-11-08.** Do not publish these pages until `status.md` says so.

These pages are for a person who wants to run the server that an app's devices sync through. The first app is the planner app, a static web app. You do not need to write code. You must be able to edit files on a web host, or run a program on a computer that stays on.

## Words used here

| Word | Meaning |
|---|---|
| µtote (ASCII `utote`) | The name of the system that a person sees |
| tote | The technical layer: the relay code and its host name, such as `tote.example.org` |
| contract | The rules that a server must follow. It is `CONTRACT.md` in the datastore repo. It is a draft, v0.4. |
| server | Any program that follows the contract. The contract calls it a "provider". |
| operator | The person who runs a server |
| relay | A server that the account does not trust. It holds documents and passes them between devices. |
| daemon | `dsd`, the reference server, written in Python |
| namespace | One set of data for one app, such as `home/week-planner/household` |
| grant | Permission for one device or person. It has a token, and it can be revoked. |
| invite link | A URL that lets one device join. It holds a code. |
| sealed | A collection that the server stores encrypted. Only the devices hold the key. |
| plain | A collection that the server stores as readable JSON |

## Which server should I run

| Option | You need | Good for | Cautions | Page |
|---|---|---|---|---|
| tote on shared PHP hosting | A PHP 8.3+ web host with MySQL or MariaDB, and its own https host name | A household that has web hosting already, and no computer that stays on | Spike-grade code, not reviewed. Documents only: no `kv`, `blobs` or `sql`. Fails conformance today. | [tote-on-shared-php.md](tote-on-shared-php.md) |
| `dsd` on a home computer | Python 3.12+, `uv`, a computer that stays on, and TLS in front (Caddy, or `tailscale serve`) | A household with a home server or a tailnet | Not deployed anywhere yet. Never tested behind real `tailscale serve`, on an iPhone, or over public https. | [dsd-on-a-home-box.md](dsd-on-a-home-box.md) |
| A container image of `dsd` | Docker or Podman | Easier setup for the daemon | Proposed, not built | [other-options.md](other-options.md) |
| A Node server | Node | Hosts that run Node and not Python | Proposed, not built | [other-options.md](other-options.md) |
| A Cloudflare Worker | A Cloudflare account | No server to look after | Proposed, not built. Its storage choice needs a ruling. | [other-options.md](other-options.md) |

Two rules apply to every option:

- The contract is a draft. Routes can change before v1.
- Do not keep the only copy of important data on any of these servers yet. Each source repo says this in its own words.

## The other pages

- [what-a-server-must-speak.md](what-a-server-must-speak.md): the routes that the planner app calls, with examples.
- [security.md](security.md): what a host can see, and what an operator must never do.
- [status.md](status.md): which pages and source documents are stable, and which are drafts or coming.

## Sources

Every fact here comes from one of these. "Inferred" marks a fact that no source states.

- Datastore repo, branch `main`: `CONTRACT.md`, `docs/security-model.md`, `docs/app-authors.md`, `docs/users.md`, `docs/developers.md`, `README.md`, `dsd/`.
- Datastore repo, branch `relay-profile-oauth`: `CONTRACT.md` §11 and §12, and `docs/superpowers/specs/2026-11-08-tote-relay-design.md`. These are not in `main`. These pages call them "coming".
- The utote repo: `README.md`, `.htaccess`, `deploy.sh`, `schema.sql`, `relay.php`, `lib.php`, `index.php`.
- The the planner app session, 2026-11-08, for the list of routes the app calls.
