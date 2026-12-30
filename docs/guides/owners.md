# Owners: start and run a utote app

This guide is for the owner of a utote relay, such as tote.example.org. You use one command, `tools/tote`, from your own terminal. It needs no admin token and no help from anyone else.

`tools/tote` runs the relay's admin CLI (`servers/utote.php/relay.php`) on the host over ssh. That CLI talks to the database on the host, so no secret goes over the web.

## Before you start

- You can ssh to the host. Check it: `tools/tote grants` lists the live grants.
- The relay files on the host include `relay.php` with the `grant` and `dump` commands. Check with `tools/tote grants`, then try `tools/tote backup`.
- Set where backups go, for example in your shell profile: `export TOTE_BACKUP_DIR=/path/to/backups`. The default is `~/.local/share/tote/backups`.

The other settings are at the top of `tools/tote`. The defaults suit tote.example.org.

## Rules that `tools/tote` keeps for you

- **A backup first.** Each command that changes the store saves the whole database first, mode 600. If the backup fails, the command stops and changes nothing.
- **Secrets go only to a file.** `invite` and `grant` need `--out FILE`. The file must be new, and it is mode 600. The terminal never shows the secret. Move the file's contents to your password manager, then delete the file.
- **Backups and `--out` files hold secrets.** A backup holds every row of the store, and an `--out` file holds a live token or link. Do not let an AI agent or a script read them. To check one, look only at its size and mode: `stat -c '%a %s %n' FILE`.
- **A name is not private.** The name you give a grant is shown to every reader of the data, beside each change it makes. Name the device ("Phone", "laptop"), not a person.

## Start a new app

1. **Choose a namespace.** It has three parts: `provider/app/instance`, for example `example/recipes/home`. Each part is lowercase letters, digits, `.`, `_` or `-`, at most 64 characters.
2. **Write the app's manifest** to a file. The app's author gives it to you, or it is in the app's repo. A small example:

       {"app": "recipes", "schema": 1,
        "needs": {"docs": {"recipes": {"key": "recipes/{id}", "sealed": false}}}}

3. **Start the instance:**

       tools/tote init example/recipes/home recipes.manifest.json

4. **Only if a collection has `"sealed": false`:** let the host hold data it can read.

       tools/tote allow-plain example/recipes/home on

   Sealed collections need no step here. The app seals them with keys the host never sees.
5. **Give access**, as below.

## Give access to a person's device

    tools/tote invite example/recipes/home write https://example.org/recipes/ "Phone" --out phone-invite.txt

- The file holds a link. The link works once, within 24 hours, and only on the app's own site (here `https://example.org`).
- Open the link on that device. The app asks the person to accept, and the device then holds its own grant. That grant lasts 90 days.
- To get the link to a phone, keep it in your password manager and open it there. Or show it as a QR code on your own screen: `qrencode -t ansiutf8 < phone-invite.txt`.
- Use `read` in place of `write` for a person who only looks.
- Make one invite for each device, so you can remove one device alone.

## Give access to a machine or an agent

    tools/tote grant example/recipes/home agent read "homelab agents" --out agents.txt
    tools/tote grant example/recipes/home device write "laptop" --out laptop.txt

- The file holds a connection string, `ds://<token>@<host>/<namespace>`. A program uses it as its store address. Whoever has the string has the access, so keep it in a secret store, mode 600.
- `device` is a machine or a script. `agent` is an AI agent. Give an agent `read`, and `write` only for a job that writes. The relay never gives `admin` or `maintain` here.
- The grant lasts 90 days.
- A grant from `grant` refuses every browser by default. If a web page on that machine uses it, add the page's site: `... device read "Laptop" https://app.example/ --out laptop.txt`.

## See who has access, and remove it

    tools/tote grants example/recipes/home

Each line shows the grant's id, kind, name, namespace, rights, expiry, and whether it is bound to a device key. It never shows a token.

    tools/tote revoke 3f9a0c1d2b4e5f60

The next request with that grant gets `401`. Other grants keep working. You cannot undo a revoke. Make a new invite or grant instead. Revoking does not erase what the device already holds.

A revoke also voids the unused invites of a `manage` or `admin` key. The devices that it invited keep working.

If a thief had that key, revoke it and all that it made, through the whole chain:

    tools/tote revoke 3f9a0c1d2b4e5f60 --made-too

This needs a relay that has this option. An older relay ignores the word and revokes only the one grant. The command then prints only `revoked`.

## An admin page

An admin page on its own origin can invite and revoke for you. First set `admin_origin` on each store
(`servers/utote.php/README.md`). Then, in your own terminal:

    tools/tote admin-link "My phone" --out ~/admin-link.txt

Open the link on the phone within 10 minutes, then delete the file. Each code works once.

- Whoever opens the link first gets the key. If a code shows as used, revoke the admin grant that you did not make.
- `--bind <thumbprint>` makes a link that only the page that showed that thumbprint can use.
- `--right manage` is the default. `--right admin` makes a key that reads and rewrites everything. It needs `--bind`.
- Both keys last 90 days.
- For several stores, give one `--store FILE` each. The file sets `TOTE_REMOTE`, `TOTE_DIR` and, if needed, `TOTE_PHP`.
  Revoke on each store: a lost phone holds one grant on each.
- `tools/tote admin-invite` is the same command for one store.

## Backups

    tools/tote backup

This saves the whole database as JSON lines, mode 600. Each change saves one too, named after the command. Restore is not a `tools/tote` command yet. A restore from a backup is a manual database job.

- **Keep the last 20.** Backups are not removed for you. To remove all but the newest 20:

      ls -1t "$TOTE_BACKUP_DIR"/tote-db-*.jsonl | tail -n +21 | xargs -r rm --

- **Put `TOTE_BACKUP_DIR` on a disk you trust.** Do not use a disk that shows errors. A backup is only as good as the disk it is on.
