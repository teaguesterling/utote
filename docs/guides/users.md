# Using the store

This guide is for people. You use an app, or you own the data that apps keep.

**Words used here**

| Word | Meaning |
|---|---|
| store | The server that keeps your data |
| instance | One set of data for one app, such as `home/supper-club/household` |
| grant | Permission for one person, device or agent. It can be revoked. |
| owner | The person who administers an instance |
| plan | An exact list of changes that an agent proposes, and that a person approves |

**Rights**

| Right | Allows |
|---|---|
| `read` | See the data |
| `write` | See and change the data |
| `maintain` | See the data and propose plans. It changes nothing without your approval. |
| `admin` | Everything, including who has access |

## If someone shared an app with you

1. Open the invite link.
2. Read the page. It says what access you get, on which instance, and which site gets that access.
3. Type a name for this device, such as Phone. The store's host and everyone who can read this data see it beside your changes.
4. Tap **Accept invite**.

An invite link works only a set number of times, normally once. It lasts 7 days unless the owner chose otherwise. If the page says "Invite used", the link is used, expired or wrong. Ask the owner, who is the person who sent you the link, for a new link.

The page does one of two things:
- It opens the app, and you are connected.
- It shows a connection string that starts with `ds://`. Paste that string into the app. **Treat this string like a password.** Anyone who has it has your access. Do not paste it into any other site: the first site that uses it is the only site it will ever work from.

## If you connect an app yourself

You must be signed in the way your store asks, which is your tailnet at home or a login page on a hosted store. The operator must have made you an owner.

1. In the app, tap its connect button.
2. Read the store's page. It names the site that gets access. **Check that it is the site you expect.**
3. Check the **Namespace** field. It starts with a guess, such as `home/supper-club/main`. Type a new last part for new data. Use an existing name to reuse that data.
4. Clear **Allow writes** if the app only needs to read.
5. Tap the button, which names the site: **Connect to …**.

A connect page cannot grant `admin` to an app.

## What you see while you use an app

| You see | Meaning | What to do |
|---|---|---|
| The app is read only | Your grant has `read` and not `write` | Ask the owner for a new invite with `write` |
| A message about a conflict, or someone else's change | Another person changed the same thing first. The store refused your save, so their change is safe. | Look at the new version and make your change again |
| "Access ended", or a `401` error | Your grant was revoked or has expired | Ask the owner for a new invite |
| A message that the page is older than your data | The data was upgraded | Reload the page |
| A `429` error or "busy" | The store has too many requests | Wait and try again |
| A `503` error or "engine unavailable" | The SQL engine did not answer | Try again shortly. Your other data is not affected. |

A grant for a person lasts 90 days unless the owner chose another expiry. After that, ask for a new invite. A grant with `admin` does not expire.

## For owners: the tasks below use a terminal

**On a utote relay, such as tote.example.org, use `tools/tote` instead: see [owners.md](owners.md).** The commands below are for a datastore server. It has no owner page for invites, grants or backups yet. Only plans have a page. Use these commands in a terminal, or ask the person who runs your store (the operator) to do them. The operator gives you the store's address and an admin token. The address below is an example. Use the one you were given.

    export STORE=https://store.your-tailnet.ts.net
    export TOKEN=ds_your_admin_token
    export NS=home/supper-club/household

### Invite someone

    curl -s $STORE/invites -H "Authorization: Bearer $TOKEN" \
      -d '{"ns":"'$NS'","rights":["read","write"],"max_uses":1,"return":"https://your-app.example/"}'

Send them the `url` from the reply, which looks like `…/connect?invite=…`. The link opens the store's invite page first, then the app. `max_uses` is how many people can use it. An invite lasts 7 days unless you add `expires`. Use `["read"]` for read-only access. Leave out `return` if there is no app address yet: the link then shows a connection string.

`return` must start with `https://`, or with `http://localhost`. Any other address returns `422`. It may hold a query string.

### See who has access

    curl -s "$STORE/grants?ns=$NS" -H "Authorization: Bearer $TOKEN"

`ns` is required. Each item shows the grant's `id`, `principal.name`, rights, `created`, `expires` and `last_used`. It never shows a token, and revoked grants are not listed. Two grants can have the same name, because one person can connect from two devices. Use `last_used` to tell them apart.

### Remove access (a lost phone, a person who left)

1. List the grants, as above.
2. Find the grant by its name and `last_used`.
3. Revoke it:

       curl -s -X DELETE $STORE/grants/g_the_id -H "Authorization: Bearer $TOKEN"

The next request with that grant returns `401`. Other grants keep working. If you revoked the wrong grant, you cannot undo it. The only way back is a new invite, which makes a new grant. Their data is not affected.

Revoking does not erase anything already on that device. An app can keep a cached copy of what it has read.

### Give an agent access

Read [mcp.md](mcp.md). Use `write` for ordinary work and `maintain` for changes to the data's shape. An agent cannot hold `admin`, because text in a document can steer an agent, and `admin` could then give away access or destroy data. For the same reason, give an agent only the access its job needs.

### Back up and restore

Save a backup:

    curl -s $STORE/ns/$NS/export -H "Authorization: Bearer $TOKEN" -o backup.tar

Check it before you rely on it. `tar tf backup.tar` must list `.manifest.json`, and `docs/…` files, `kv.json`, `blobs/…` or `sql.duckdb` for what your app stores. It also lists small internal files, such as `.cursor`.

This check is quick, and it does not prove that a restore works. The only proof is a test restore, which is optional. A test restore creates an instance that nothing can delete yet, so give it a name you can recognize.

Restore into a **new** instance name. A restore into an instance that already has data returns `409 not_empty` and changes nothing.

    curl -s -X POST $STORE/ns/home/supper-club/restored/import \
      -H "Authorization: Bearer $TOKEN" --data-binary @backup.tar

A successful restore replies `{"ns": …}`. To reach an old copy without losing newer changes, restore it to a new name, and read what you need from there. A backup holds data and keeps document versions. It holds no grants, so invite people to the restored instance again. There is no route to delete an instance.

## For owners: approving a plan

An agent with `maintain` can propose a plan. A plan does nothing until a person approves it and someone runs it.

1. Open `https://<your store>/connect/plans`. You must be signed in as an owner.
2. Find the plan. **Read the exact steps and the manifest changes.** The sentence from the proposer is only its own description, and nothing has checked it.
3. If a step removes or changes data, look at that data first. There is no page for this yet. You need the admin token for this. In a terminal, read a document with `curl -s $STORE/ns/$NS/docs/weeks/weeks/2026-11-02 -H "Authorization: Bearer $TOKEN"` (the collection `weeks` appears twice, because the key `weeks/2026-11-02` includes it), or a table with `curl -s $STORE/ns/$NS/sql -H "Authorization: Bearer $TOKEN" -d '{"statement":"SELECT * FROM week_history","params":[]}'`. Run the same command afterwards to confirm the result.
4. Tap **Check**. This is a dry run on a copy. It changes nothing. "Check passed." means the plan can apply now. It does not mean that the plan does what you want.
5. Tap **Approve**. The plan's status becomes `approved`.
6. Tap **Run**, or tell the agent to run it. The status becomes `done`.

The plan changes all stores together, or changes nothing.

| Status or message | Meaning | What to do |
|---|---|---|
| A plan fails with `conflict` | Someone changed a document after the plan was written. Their edit is safe, and the plan changed nothing. | Ask the agent for a new plan. Approve the new plan. |
| A plan is `failed` | One step failed, and nothing changed | Ask the agent for a corrected plan. A failed plan cannot run again. |
| `schema_mismatch` | The data changed version after the plan was written | Ask the agent for a new plan |
| The plan is gone from your list of actions after 7 days | It expired | Ask the agent to propose it again |

### If a plan ran and the result is wrong

Tap **Rollback** on that plan. The button appears only on the latest plan that ran.

- Rollback puts every store back as it was before that plan, and the status becomes `rolled_back`. Open apps see the change, and nobody needs to reconnect.
- **Encrypted documents do not go back.** The store cannot restore them, because they are tied to their version. The page warns you before you approve, and after a rollback it names each one. A device that holds the key must restore them, and no app does this yet.
- **Anything written after the plan ran is removed from the live data.** The store keeps it in a second snapshot on the provider. Ask the operator for it if you need it.
- A plan can roll back once.

To undo an older plan, roll back the newer plans first, newest to oldest. Then the older plan gets the button.

## The browser extension

The extension is optional, and it works only in desktop Chromium. Phones have no extensions. A phone still connects to the store, and you can use every app that declares a store without the extension.

- An app that declares a store gets a badge and a connect button.
- Any other site can keep its `localStorage` in your store, if you ask. Open the extension's popup on that site and connect. Then use the site on a second computer with the same instance, and the data follows you.
- If the same value changes on two devices, one change is lost, and you cannot choose which. At first connection, the store's value wins.

The operator installs it from the `clients/extension/` folder. See [developers.md](developers.md).

## What the store does not protect you from

- Someone with your connection string, or your unlocked phone, has your access until you revoke it.
- An agent with `write` can change `kv` values and SQL rows with no version check. Give it `read` or a separate instance if that matters.
- A plan you approve is what runs. Read the steps.
- Old plan snapshots stay on the store, and they use disk space. Nothing deletes them yet.
