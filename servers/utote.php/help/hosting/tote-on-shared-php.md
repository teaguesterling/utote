# tote on shared PHP hosting

**Status: draft, 2026-11-08.** The relay is spike-grade code, and nobody has reviewed it yet (utote `README.md`). Use it with test data, or with data you can lose.

tote is a small PHP and MySQL relay. It follows the relay profile of the contract. The host is untrusted. It holds sealed data, and an account may also allow plain collections.

## What the relay offers today

| Offers | Leaves out |
|---|---|
| `docs`: get, put, patch, delete, list and the change feed | `kv`, `blobs` and `sql`. Their routes return `404 capability_not_declared`. |
| `GET /whoami`, `GET /ns`, manifest, inspect, `init` | `migrate`, plans, `export`, `import`, audit, `moved` |
| Grants, invites, `POST /connect/redeem`, key-bound tokens | The `/connect` sign-in pages |

Source: the dispatch in `index.php`. The design plans to add most of the left-out parts later, except `sql` and the sign-in pages (design, A5 follow-up).

## Requirements

- **PHP 8.3 or later**, with `pdo_mysql` and `openssl`. `lib.php` calls `openssl_verify` for the DPoP proofs, and `PDO` for the database. The local stand-in is PHP 8.3 with `pdo_mysql` (`Containerfile`).
- **MySQL 8, or MariaDB 10.6 or later.** `schema.sql` says it runs on both.
- **Its own host name, with https.** The relay lives at the root of its host, such as `tote.example.org`. The adapter accepts only `host[:port]`, with no path (design, decision 5).
- **Apache with `mod_rewrite` and `.htaccess`.** The `.htaccess` file sends every path to `index.php`.
- **Shell access to the host**, to run the admin CLI. The CLI is how you create namespaces and invites today.

The brief for these pages also listed `sodium`. No file in the utote repo calls a `sodium_` function (measured with grep, 2026-11-08). So this page does not list it.

## Set it up

1. Make a host name for the relay, and turn on https for it.
2. Make a MySQL or MariaDB database and a user for it.
3. Put the relay files at the root of the host name: `index.php`, `lib.php`, `relay.php`, `status.php`, `schema.sql` and `.htaccess`. These are the files that `deploy.sh` sends.
4. Make a folder `private/` beside them. Write the database password into `private/db-pass`. Copy it from your password manager. Do not type it into a command line.
5. Write `config.local.php`. It holds no secret. See [config.local.php](#configlocalphp).
6. Make the tables:

       php relay.php schema

7. Apply the app's manifest to a new namespace:

       php relay.php init home/week-planner/household datastore.json

   The relay has no `sql`. So `init` drops `needs.sql` from the manifest, and it prints `relay: dropped needs.sql: this relay has no sql` (`relay.php`). **Coming** in §11: the manifest marks `sql` as optional, and `init` reports it as skipped.
8. Decide about plain collections. the planner app writes `weeks`, `checks` and `household` as plain today. With `allow_plain` off, each of those writes gets `422 plain_not_allowed` (`index.php`). Read [security.md](security.md) first. If you accept that the host can read those documents:

       php relay.php allow-plain home/week-planner/household on

9. Make one invite link for each device. See [Invite a device](#invite-a-device).
10. Open `https://<your host>/`. The status page shows whether the relay runs, is configured, and can reach the database. It shows no names, counts or settings (`status.php`).

The reference install runs the CLI as `/usr/bin/php8.5-cli relay.php`. On that host, `php8.5` is the CGI build, and the CLI needs `php8.5-cli` (utote `README.md`). Check which PHP binary is the CLI on your host.

## `config.local.php`

`lib.php` reads `config.local.php` if it exists. It must return a PHP array. Each key in the array replaces a default. With no file, the relay reads `RELAY_*` environment variables, which the local podman setup uses.

| Key | Environment variable | Default | Meaning |
|---|---|---|---|
| `db_dsn` | `RELAY_DB_DSN` | `mysql:host=127.0.0.1;port=3306;dbname=relay;charset=utf8mb4` | The PDO address of the database |
| `db_user` | `RELAY_DB_USER` | `relay` | The database user |
| `db_pass` | `RELAY_DB_PASS` | empty | The database password. Read it from `private/db-pass`. |
| `hosts` | `RELAY_HOSTS` | `localhost,127.0.0.1` | The host names the relay answers for, with no port. In the file, this is a list. Any other `Host` gets `403 bad_host`. |
| `public_host` | `RELAY_PUBLIC_HOST` | empty | `host[:port]` for connection strings and invite links. `relay.php invite` refuses to run without it. |
| `root_token_sha256` | `RELAY_ROOT_TOKEN_SHA256` | empty | The SHA-256 of a root token. Empty means no root token. |
| `tenant_max_mb` | `RELAY_TENANT_MAX_MB` | `0` | The most one namespace may hold, in MiB. `0` is no limit. |
| `invite_hours` | `RELAY_INVITE_HOURS` | `24` | How long a CLI invite code lasts |
| `test_allow_plain_at_init` | `RELAY_TEST_ALLOW_PLAIN_AT_INIT` | `0` | **For test runs only. Never set it on a real host.** See [security.md](security.md). |

An example. The live file is not in the repo, so this shape is inferred from `lib.php` and the README:

```php
<?php
// Holds no secret. The password stays in private/db-pass, which .htaccess refuses to serve.
return [
    'db_dsn'      => 'mysql:host=db.example.internal;dbname=relay;charset=utf8mb4',
    'db_user'     => 'relay',
    'db_pass'     => trim((string)file_get_contents(__DIR__ . '/private/db-pass')),
    'hosts'       => ['tote.example.org'],
    'public_host' => 'tote.example.org',
];
```

**A root token is optional.** The CLI does every task in this page without one, and nothing in the CLI goes over HTTP (`relay.php`). The root token is also a bearer token: it is never key-bound (§0). So leave `root_token_sha256` empty unless a tool needs a root token, such as a conformance run on a test host. To make the hash, `relay.php root-hash <token>` prints it. That command takes the token as an argument, so the token can stay in your shell history. Clear the history entry after you use it.

## The `.htaccess` quirks

Each of these was measured on the reference host, 2026-11-08 (comments in `.htaccess`, utote `README.md`):

- **`RewriteBase /`** is needed, or the rewrites fail.
- **`CGIPassAuth On` alone does not pass the `Authorization` header** to PHP under CGI or FPM. The relay then says that no token was sent. The fix is a rewrite that copies the header into the environment:

      RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]

- **A deny rule** keeps `relay.php`, `lib.php`, `schema.sql`, `config.local.php`, `private/`, `run-local.sh`, `Containerfile` and `e2e/` from being served. Each answers `403`.
- **Stop on `index.php`.** `RewriteRule ^index\.php$ - [L]` comes before the catch-all rule. A condition on `REQUEST_URI` loops until Apache returns `500`, because `REQUEST_URI` keeps the original path after a rewrite.

After setup, check that `https://<your host>/config.local.php` and `https://<your host>/private/db-pass` both return `403`.

## The admin CLI

Run each command on the host, in the relay's folder. Each one uses the same configuration as `index.php`. No admin secret goes into a request.

| Command | Does |
|---|---|
| `php relay.php schema` | Makes the tables. It uses `CREATE TABLE IF NOT EXISTS`, so a second run changes no table that exists. |
| `php relay.php root-hash <token>` | Prints the SHA-256 for `root_token_sha256` |
| `php relay.php init <ns> <manifest.json or ->` | Applies a manifest. `-` reads it from standard input. It drops `needs.sql`. |
| `php relay.php invite <ns> <read\|write> <app-url> [name]` | Prints an invite link for one device |
| `php relay.php allow-plain <ns> on\|off` | Lets this namespace hold plain collections, or stops it. Off by default. |
| `php relay.php grants [ns]` | Lists live grants: id, kind, name, namespace, rights, expiry, and `key-bound` or `bearer` |
| `php relay.php revoke <grant-id>` | Revokes one grant. The next request with its token gets `401`. |

### Invite a device

    php relay.php invite home/week-planner/household write https://kitchen.example/ "kitchen tablet"

It prints a link of this form, and a note on standard error:

    https://kitchen.example/#code=EXAMPLE_CODE&invite=1&host=tote.example.org
    single use, for https://kitchen.example, expires in 24 h

- The code works once, from that one origin, for `invite_hours`.
- `app-url` must be `https://`, or `http://localhost`.
- The redeem needs a DPoP proof, so the new grant is always bound to the device's key. A browser that cannot keep a key (some private windows) gets `401 dpop_required`, and the code is not spent (`index.php`, CONTRACT §7).
- The link is a secret until it is used. Send it by a private channel. Anyone who opens it first gets the access.

An admin grant can also call `POST /invites` with `{ns, rights, return}`. It mints the same kind of code as the CLI: single use, for the origin of `return` only, at most 24 hours. The reply's `url` is the same link form, on the `return` page. `return` is required, and `max_uses` may only be 1 (`index.php`, CONTRACT §11).

### Remove a lost device

1. List the grants: `php relay.php grants home/week-planner/household`.
2. Find the device by its name.
3. Revoke it: `php relay.php revoke <grant-id>`.

Revoking does not erase what the device already holds. An app can keep a cached copy.

## Back up

The relay has no `export` route. The backup is the database, plus the files on the host.

- **The database.** Use `mysqldump` of the relay's database. It holds the documents, the grants, and the invite codes, each code and token as a SHA-256 hash only (`schema.sql`).
  - Plain documents are readable in the dump. Sealed documents stay ciphertext.
  - Do not put the database password on the `mysqldump` command line. Use an option file with mode `0600`, or let the tool ask. This is general MySQL advice, not a source in these repos.
- **The host files.** Keep a copy of `config.local.php`. Keep the database password in your password manager, not in a backup file.
- **Restore** is: make an empty database, load the dump, put the files back. No test or note of a relay restore exists in the utote or datastore repos. Test it once on a spare host before you rely on it.

## Upgrade

`deploy.sh` copies the relay files to the host with `rsync`.

1. Run `./deploy.sh` with no argument. It is a dry run. Read the list of files.
2. Run `./deploy.sh --go` to apply it.

- It sends only `index.php`, `lib.php`, `relay.php`, `status.php`, `schema.sql` and `.htaccess`.
- It never uses `--delete`.
- It never sends `config.local.php` or `private/`.
- Its destination and its SSH route are those of the reference install. Change `DEST` and the `-e` option for your host.

After an upgrade, run `php relay.php schema` if `schema.sql` changed. It adds new tables. It does not change a table that exists (inferred from `CREATE TABLE IF NOT EXISTS`). The relay has no schema version and no upgrade steps, so a release that changes a column needs its own instructions. Take a backup first.

## The reference install

| | |
|---|---|
| Host | `https://tote.example.org`, on shared PHP hosting |
| PHP | 8.5.12 |
| Database | MariaDB 11.8.8 |
| Measured | 2026-11-08 (design, "What the spike measured") |

The `.htaccess` comments say PHP 8.4 for the first measurement on the same day. The design's later figure is 8.5.12, and this page uses it.

On that host, two devices joined by invite link with key-bound tokens. One wrote a week document, and the other saw it through the change feed. A stale write got `409`. A copied token got `dpop_required` and `dpop_invalid`. A spent invite got `410` (design, 2026-11-08).

## Run it locally

`./run-local.sh up` starts a podman pod with MariaDB 11 and PHP 8.3's built-in server, on port 18900 by default. It prints a test root token. `./run-local.sh down` removes the pod. This is for tests only: it uses fixed test passwords, and it can turn on the test switch.
