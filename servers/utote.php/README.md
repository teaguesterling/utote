# utote

utote (shown as "µtote") is a small PHP and MySQL sync relay.
It follows the "relay profile" of the datastore contract.
The host is untrusted and holds sealed data.
An account may allow plain collections.

Status: this is spike-grade code. It is not yet reviewed.

## Where it runs

https://tote.example.org, on shared PHP hosting.
It uses PHP 8.5 and MariaDB 11.8.

## Run it locally

`./run-local.sh up` starts a podman pod with MariaDB and the PHP built-in server.
It prints the root token. The default port is 18900.
`./run-local.sh down` removes the pod.

The end-to-end check is `e2e/two-devices.mjs`. It needs Node and a running relay.
Set `RELAY_CLI` to the admin CLI command.
Set `ADAPTER` to the utote.js adapter. The default is
`clients/utote.js/adapter.js` in this repo.

## Deploy

`./deploy.sh` does a dry run. Read the file list first.
`./deploy.sh --go` applies it.
The script sends only the relay files to `relay-host:sites/tote.example.org/`.
It never uses `--delete`. It never sends `config.local.php` or `private/`.

After each deploy, run `/usr/bin/php8.5-cli relay.php schema` on the host at once.
A new table or column is missing until then.
`/connect` and `/connect/redeem` then answer `500`, and so do invites and new grants.

## Host setup

`config.local.php` holds no secret.
The database password is in `private/db-pass`. Write it from 1Password.
On the shared host the admin CLI is `/usr/bin/php8.5-cli relay.php`.
The owner runs it from their own terminal with `tools/tote`, which makes a backup before each change.
The guide is `docs/guides/owners.md`. Its test is `e2e/owner-cli.sh`.

## Invite from a phone

A grant with the `invite` right can call `POST /invites` from its own page (CONTRACT §6).
To let a connected phone invite, run `relay.php allow-invite <grant-id>` once on the host.
`relay.php grants <ns>` lists the ids.
For a new phone, `relay.php invite <ns> write,invite <app-url>` does the same.
After a deploy that changes `schema.sql`, run `relay.php schema` at once. Until then, invites fail with `500`.
Older code does not end an invited grant with its parent. Before a rollback, revoke the invited grants.

## The admin origin

To let an admin page on another origin manage this relay, set `'admin_origin'` in `config.local.php`,
such as `https://admin.example` (no path, no final slash). CONTRACT §11 says what it opens.
Whoever controls that page can use the admin keys that it holds.
The relay answers `403` to each `/grants` request from that origin that is not `GET`, `DELETE` or `OPTIONS`.
This stops a browser on that page. It reads the `Origin` header, so it does not stop a client that sends a stolen
token, or a proof that the page signed, with no `Origin`.

## Sign-in (the connect page)

An app can connect by address when the relay serves `/connect` (CONTRACT §11).
The relay checks the password itself, so that each try meets the rate limit (CONTRACT §11).
This is not yet measured on the shared host.

Limits: 5 wrong tries for each client address and 10 for each name, then a 15 minute lock (`429`).
Anyone who knows a name can lock it. The relay counts `REMOTE_ADDR` and reads no forwarding header,
so behind a proxy all clients would share one address limit.

Conditions for turning sign-in on:

- The password comes from a password manager, with 20 or more random characters.
- Add no `AuthType` to `.htaccess`. A password that Apache checks does not meet the limit.
- After the deploy, run the checks below. If one fails, turn sign-in off.

The owner does these steps, in their own terminal. No password goes to a script or an agent.

1. Run `./deploy.sh`, read the list, then run `./deploy.sh --go`.
2. On the host, run `/usr/bin/php8.5-cli relay.php schema` at once. It makes the table that counts tries.
3. On the host, make the password file outside the docroot: `htpasswd -B -c ~/utote-signin.users <name>`.
   The command asks for the password. Keep `-B` and add no `-C`: the relay takes only a cost-5 bcrypt hash (`$2y$05$`), and any
   other entry fails like an unknown name. Then run `chmod 600 ~/utote-signin.users`, and give PHP read access only if it has none.
4. In `config.local.php`, set `'signin_users'` to the full path of that file.
5. Map the name to an account: `relay.php signin <name> <provider> on`. This turns the page on.

Check from any machine, with a made-up wrong password.

- `curl -sI https://<host>/connect` shows `401` with `WWW-Authenticate: Basic`.
- `curl -sI -u <name>:wrong https://<host>/connect` shows the same. After 5 wrong tries it shows `429`.
- `curl -sI https://<host>/connect/redeem` shows `405`.
- `curl -sI https://<host>/` still shows `200`.

To turn the page off, run `relay.php signin <name> <provider> off` for each line of `relay.php signins`.

## Shared-host quirks

- `.htaccess` needs `RewriteBase /`.
- It also needs the `E=HTTP_AUTHORIZATION` rewrite. `CGIPassAuth` alone does not pass the header.

## Contract and design

The contract is in the datastore repo: `CONTRACT.md`.
