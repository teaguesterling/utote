# Replace keys, pair phones and share

This page is for the author of an app that uses `unlock.js` (utote.js 0.15.0). It says how a person gets a new phone in, lets another person in, and replaces all keys after a theft.
Read section 3a of [the guide for app authors](app-authors.md) first. It has `setUp`, `unlock`, the kit and the `ui` functions.

**Not ready for real data.** Use test data only. No outside person has reviewed the design, and the iPhone test has not passed. Section 7 says what is not protected.

**Words on this page:**

- **The kit** is the account id with the Secret Key. The person keeps it, with the password.
- **A new account** is one that `setUp` of 0.15.0 made, or one that has run `rekey`. **An account of the older form** is any other.
- **A household** is two or more accounts that share collections. Each account in it is a **member**. A **shared collection** is one that more than one member can open.
- **To pair** is to let a phone in with a link. The phone can be a new device of the same account, or the phone of another person.

## 1. What changes when an app takes 0.15.0

Do these steps before you publish the new version:

1. Copy `ring.js`, `pairing.js` and `household.js` beside `unlock.js`. It imports all three.
2. Put 0.15.0 on **every app that the household uses**, before anybody runs `rekey`. A page with an older version cannot open a new account. It can also remove the note that tells the other members to pair again.
3. Add the pairing pages (sections 3 and 4) and the rekey page (section 2).
4. **Keep your present "Add a device" page** (`requestDevice`, `approveDevice`). Accounts of the older form still need it.

**What a present user sees.** An account of the older form stays as it is. It unlocks, reads, writes and shares with its present members as before. Only `rekey` changes it to a new account. Nothing else does.

**Which form does an account have?** Unlock it, then call `rekeyStatus(store)`. On an account of the older form it is `422 bad_input`. On a new account it gives a result.

- **New account:** use `startPairing` for a device and for a person.
- **Older form:** use your present device page for a new device. `startPairing` refuses both kinds with `bad_input`. For a new person, offer `rekey` first.

**An owner with an account of the older form must run `rekey` before a new person can join.** The new person gets a new account from `setUp`, and the older join calls do not work with it. Show the owner this step when they choose "Add a person". The members who are in already go on reading and writing. Each of them then runs `rekey` on her own phone, keeps a new kit, and pairs again (section 5).

| Call | On a new account |
|---|---|
| `setUp` | Also takes `ui` and `accept`, as `unlock` does. It lists this device at once, with the name from `ui.deviceLabel()`. The next unlock there asks for the password only (`reason: 'approved'`). With `accept: []` it lists nothing, and each unlock asks for both secrets. |
| `joinCode`, `grant`, `acceptGrants`, `requestDevice`, `pendingDevices`, `approveDevice` | `422 use_pairing`. Use section 3 or 4. On a locked Store most of them say `locked`. |
| `devices(store)` | Each entry is `{ id, label, at, approved, current }`, with no `code` and no `version`. `joined: false` marks a device from before a `rekey` that has not come in since. |
| `removeDevice(store, id)` | Returns `{ grants: [] }`. Revoke the device's grant from the store's own list. |
| `members(store)` | Each entry also has `paired`. It is false until that member has paired again after a `rekey`. |
| `rotate(store, name)` | The new `kid` is a random text, and not `k2`. |

**Two accounts on one device:** pass `account` to `unlock`. Without it, `unlock` can ask for the password of the other account. If the device needs only one account, call `forgetDevice(store, { all: true })` first.

## 2. Replace all keys: `rekey`

`rekey` gives the account a new Secret Key, a new password and new keys. It then seals this app's documents again. Use it after a theft, or when somebody may have seen the kit. `changePassword`, `rotate` and `recover` do not replace the main key, so they do not stop a thief who has it.

**After a theft, the order matters:**

1. **Revoke the grant of the lost phone** on the store, and each grant that you do not know ([how to](users.md)). Until then, the thief can go on writing to the store with the old keys. On a relay, see [the guide for owners](owners.md).
   - **This can also stop a phone that you trust.** If the lost phone's grant had the `invite` right, each phone that it invited stops too (`401`). Get a new invite from the owner for such a phone, connect it, and go on with step 2.
   - If the lost phone's grant had `admin` or `manage`, the phones that it invited go on. Revoke each grant that it made and that you do not know.
2. Unlock on a phone that you trust. Call `removeDevice` for the lost phone.
3. Run `rekey` with a password that was never used. Removal alone is not enough: the lost phone still has the main key.
   - `rekey` accepts the present password as `newPassword`. After a theft, do not use it: the thief can know it.
4. Keep the new kit. Keep the old one too, until the result is `'new'`. If the page closes before a result, keep both until the next unlock.
5. Close the tabs of the app that were open on other devices.
6. Bring in each of your other devices: pair it, or type the new password and the new Secret Key there.
7. In a household, pair each member again (section 5).
8. Make a new recovery pack. Add each passkey again, and call `keepOnDevice` again.

**What `rekey` does not undo.** A thief keeps what he has already read or copied.

<!-- rekey example -->
```js
const done = await rekey(store, {
  password, newPassword,                       // choosePassword asks for the new one twice
  confirmKit: async kit => ui.keepBothKits(kit),       // true only when the person has kept the new kit
  confirmShared: async list => ui.chooseShared(list),  // only for an account of the older form in a household
});
if (done.inForce !== 'new') await ui.keepBothKitsAndUnlockAgain(done);
```

- **`confirmKit(kit)`** shows the new kit. Tell the person to keep the old kit too. Return `true` when the new one is kept. With any other value nothing changes.
- **`confirmShared(list)`** is called only for an account of the older form in a household, and only when there is something to ask. Each entry is `{ name, app, collection, accounts }`. Return an array of the `name` values that stay shared.
  - **Show the accounts, and let the person choose.** Do not answer for the person, and do not tick boxes in advance. A thief can have written these records.
  - Say what a wrong answer costs. A wrong "not shared" closes the collection to the other member, also her own documents in it. A wrong "shared" can open the whole collection to the listed account: what is there now, and what is written later.
  - **The way back from a wrong "not shared":** the person who gave the answer starts the household again (section 6). He then pairs the other member, and names the collection in the approval. She can then read all of it again. She must have a new account for this, so she runs `rekey` first if hers is of the older form.
  - There is no way back from a wrong "shared" for what that account has read.
  - Without this function, a list to confirm is `422 bad_input`, and nothing changes.

**The result is `{ account, kit, inForce, reason? }`.** `kit` is always the new one. `inForce` says which kit opens the account:

| `inForce` | What happened | What to do |
|---|---|---|
| `'new'` | The new kit and the new password count. | Only now may the person destroy the old kit. |
| `'old'` | The old kit counts. If `reason.code` is `conflict`, the account or its household changed meanwhile. | Keep both kits until the next unlock. Unlock, then run `rekey` again. |
| `'other'` | Another device changed the password or the keys at the same time. The kit from that device counts. | Keep all kits until the next unlock. |

**`503 kit_unknown`** is an error, not a result. The store did not say which kit counts. `e.kit` holds the new kit: show it, and keep both kits until the next unlock. A late reply can still put the new kit in force. Do not log this error with its `kit`.

**Other refusals change nothing.** `wrong_secret`: the present password is wrong. `no_secret_key`: unlock once with `accept: []`, which asks for both secrets, then try again. `keys_replaced`: another device has run `rekey`, so unlock with its kit.

**After `'new'`:**

- The device that ran it unlocks with the new password alone, if `devices` listed it before. If not, its next unlock asks for both new secrets. Every other device needs step 6. Passkeys and kept copies of the old keys do not open.
- The old recovery pack is dead. `recover` with its code gives `no_recovery`.
- **An app tab that is still open on another device** has the old keys. It learns of the `rekey` from the store:
  - Its next call of the unlock layer is `409 keys_replaced`. So is its next read of a document under a new key. The Store is then locked, and each later call and read says the same. Call `unlock` again with the new kit.
  - A listener on one document gets `keys_replaced` once. After you unlock the same Store, it gives the document again.
  - It still reads documents that are under an old key, until the Store is locked.
  - While the Store is locked, `get`, `list`, `cached` and listeners show no body, also not a plain one. Only collections that you named in `plain` go on. Name each plain collection there.
  - Before a sealed write it checks at most every 5 minutes. Until that check it can write under an old key. The new account seals such a document again later.
  - If the store gives no answer to the check, the Store stays open. The read is then `seal_failed`, as for a document that somebody changed.
- **After a `rotate` on another phone,** also of another member, an open tab gets the new key at its next read of a new document. An account of the older form does not: that read is `seal_failed` until the next unlock.
- **An app page from before 0.15.0** does not know the new form of an account. With the new kit it says `seal_failed` and "Do not trust this reply". Nobody attacked it. Put the new version of the app there.
- The sealing goes on in the background, and at each later unlock. In a group, each app seals its own documents when it is next opened.
- **A `set` of your page can meet it and get `conflict`,** with one tab on one device too. Read the document, and set again.

**How far it is: `rekeyStatus(store)`.** On an account of the older form it is `422 bad_input`.

| Field | Meaning |
|---|---|
| `left` | How many documents of this app are still under an old key. The next unlock goes on. It also counts documents that do not open. |
| `kept` | How many stay under an old key, because another member can read them only there. Whoever had the old keys can read these too. |
| `cleaning` | Old key documents are still on the store. It can stay `true` for good. No key is lost, and the account works. |
| `moving` | The household has not moved to its new keys yet. The next unlock tries again. |
| `pack` | The date of the last recovery pack that still works, or `null`: offer a new one. |
| `waitingFor` | The accounts that must still pair again (section 5). It is empty for a member who must pair again herself: `notice` of `unlock` tells her. |
| `oldKeys` | The shared collections of this app that still use a key from before the `rekey`. Another member's `rekey` shows here only after the next unlock. |

**Writes that wait on a device.** `store.outbox.flush()` can reject with `keys_replaced`, `rollback` or `seal_failed`. The last one means that the household's records on the store do not open. Every entry stays pending. After `keys_replaced`, unlock with the new kit and flush again.

**`rollback` after a `rekey`** means that the store gave back the old keys. A thief whose grant still works can cause this. So can a backup that the owner restored. There is no way yet to accept an older backup. Do not write. Tell the person to do this:

1. Revoke the thief's grant, and each grant that you do not know. Do this before anything else.
2. Try the newest kit on another of your devices. A device that did not hear of the `rekey` cannot tell old keys from new ones, so only the newest kit counts as a test.
3. **The newest kit opens nowhere** (`wrong_secret`): the old keys are on the store. No call of the app puts the newer keys back, and `rekey` is `rollback` too.
   - The owner of the store restores a backup from after the last `rekey`. Then the newest kit opens the account again.
   - Leave a tab with the newer keys open until then. It still reads your documents.
4. **The newest kit opens on the other devices, and only one device says `rollback`:** that device has a false mark. Somebody with your old secrets can cause this.
   - Look at the grants first, as in step 1. Without that look, do not go on: the device can be right.
   - Clear the site data of the app on that device. This also deletes its connection to the store and the writes that wait there.
   - Connect the device again, and unlock with the newest kit.

**A move into a group.** After `moveKeys` (section 3c of the guide), unlock with the `keys` option. The other devices join again, and the person makes a new recovery pack. An account in a household cannot move.

## 3. Pair a new phone of the same person

The phone that is in shows a QR code. The new phone opens the link in it. Both screens show a code, and the person compares them. The Secret Key is never typed.

1. **The phone that is in** makes the link. Show it as a QR code, with a "Copy link" button.
2. **The new phone** opens the link, connects to the store, and calls `joinPairing`. It shows the code: `DSD-` and 12 characters.
3. **The phone that is in** lists the request. The person compares the two codes, and approves only if they are the same.
4. **The new phone** calls `finishPairing`. The person types only the password.

<!-- device pairing example -->
```js
// 1. The phone that is in, unlocked.
const { link, id, until } = await startPairing(store, { appUrl, invite, kind: 'device' });

// 2. The new phone, connected to the store and locked.
const { code } = await joinPairing(newStore, link, { label: 'Pixel 8' });

// 3. The phone that is in. Call this every few seconds while the link is on the screen.
const request = (await pendingPairings(store)).find(r => r.id === id);
if (request) {
  if (await ui.sameCode(request.label, request.code)) await approvePairing(store, id, { code: request.code, version: request.version });
  else await ui.codesDiffer();   // do not approve: somebody else has the link. See "If the codes differ"
}

// 4. The new phone. Until the approval this is no_grant: show "waiting for the other phone", and try again.
await finishPairing(newStore, { password, collections });
```

- **The link lasts 15 minutes and works for one phone.** Late, or on a second phone, you get `410 pair_expired`: make a new link. If the phone was in time, and you used the link on no other phone, a stranger can have used it. Do the three steps below first. Only the phone that made the link can approve. Both phones can reload the page after `joinPairing`.
- **One pairing at a time on the new phone.** After a second link, the first one stays `no_grant` for good. `finishPairing` with nothing to finish is `404 no_request`.
- **Whoever has the link can ask to come in.** Show it on your screen to a phone in the same room. A link sent by message works too, but the message service then sees its secret, and its invite.
- **The comparison keeps your keys from a stranger. It does not keep him out of the store.** See `invite` below.
- **If the codes differ, do not approve.** Somebody else has opened the link. **If the new phone cannot use the invite** (`invalid_grant`, or `invite_used` on the store's own page), act in the same way. Do these three steps:
  1. Look at the list of grants on the store ([how to](users.md), or [on a relay](owners.md)). Revoke each new grant that you do not know. Do this before anybody opens a new link.
  2. Check the documents that are not sealed. The stranger could read them, and change them if the invite had `write`.
  3. Make a new link, with a new invite. Open it in a new tab: a tab that is still open keeps a connection that you revoked.
- **One case is harmless: this phone used the invite itself.** You need this sign. Earlier, the same link in the same browser asked "Connect to the store at ...?". The person said yes, and the page went on to the code or to her account.
  - A try that ended in an error does not count. If you are not sure, or if it was another browser or app on the phone, do the three steps.
  - **The page had shown the code:** open the app without the link, and go on with `finishPairing`.
  - **It had not:** make a new link with an empty `invite`, and open that. If the phone then says `not connected`, it was never in the store. Do the three steps.
- **`appUrl`** is the address of your page, with no fragment. **`kind`** is `'device'` or `'member'`, and has no default.
- **`invite`** is the invite code that lets the new phone into the store. On a relay it is the `code` of `await store.invite({ rights: ['write'], returnTo: appUrl, expires })`, with `expires = new Date(Date.now() + 15 * 60_000).toISOString()`. **Always give `expires`.** Without it the invite lives for 24 hours or 7 days, and the link for 15 minutes, so a link that is too old to pair still lets a stranger into the store. This phone's own grant needs the `invite` right for that call, or `admin`. On a relay a `manage` grant can make invites too, but it holds no other right, so it is not the grant of an app.
  - **The first phone that opens the link uses the invite, before anybody compares a code.** It then has a grant with those rights, also if you never approve it. The grant opens nothing that is sealed. It can read what is not sealed, and with `write` it can change or delete documents, sealed ones too.
  - **The safer way is an empty `invite`.** Then let the new phone into the store in another way first, such as an invite link from the owner.
- **`409 conflict` at the approval:** read `hint`. If the request changed, list again and compare again. If another member shares a collection of the same name, a new try does not help. "The way back" in section 2 can help there.
- **`401 wrong_secret` at the finish:** ask for the password again. The call can run again.
- **With no IndexedDB** (some private windows) neither phone can pair: `422 no_device_store`. Type the password and the Secret Key instead.
- **Two tabs in a browser with no Web Locks:** pair in one tab only. There, the turns between two tabs do not hold.
- **A pairing that nobody finishes** leaves small sealed documents on the store. Nothing removes them. They do not open without the secret of the link.

### The page that opens a pairing link

The secret of the pairing is in the fragment of the link, after `#ds-pair.`. The fragment does not go to a server, but any script on the page can read it. `e2e/apps/unlock.html` is a complete page for a new **device**, and follows these rules. It does not unlock a member's account, so a page for a member needs the example in section 4 too.

1. **Take the fragment off first.** Do it in the first script of the page, before any other script loads. Keep the link in a variable only.
2. **Take off only `#ds-pair.`** Every other fragment belongs to `Store.fromLocation`.
3. **Listen to `hashchange` too.** A link that is opened in a tab that already shows the app changes only the fragment. The page does not load again, so without this the secret stays in the address. An ordinary invite link (`#code=`) that is opened in such a tab does nothing until the person reloads the page.
4. **Offer a field "Paste a pairing link".** An app on the home screen of a phone may not get the link from the camera. `readLink` and `joinPairing` accept a link with other text around it.
5. **Ask before you connect** to the store that the link names. Anybody can make a link. The question names the host, and the connection that a yes replaces.

```html
<script>
  window.opened = null;
  const takeLink = () => {
    if (!location.hash.startsWith('#ds-pair.')) return;
    window.opened = location.hash;
    history.replaceState(null, '', location.pathname + location.search);
    window.follow?.();   // your module sets this when it is ready, and then looks at window.opened once
  };
  addEventListener('hashchange', takeLink);
  takeLink();
</script>
```

**Let the new phone into the store.** The link carries the invite, and your page redeems it. Give it to `Store.fromLocation` as an invite link:

```js
const { host, invite } = readLink(text);
if (!store) {
  // The query goes too, so that no state in it answers the question for the person.
  if (invite) history.replaceState(null, '', `${location.pathname}#${new URLSearchParams({ code: invite, invite: 1, host })}`);
  let refused = false;
  const got = await Store.fromLocation(host, { confirmInvite: (to, { replaces }) => {
    const yes = confirm(`Connect to the store at ${to}?${replaces ? ` This replaces your connection to ${replaces}.` : ''}`);
    refused = !yes;
    return yes;
  } });
  if (refused || !got) throw new Error('not connected');   // stop here: `got` can be the saved connection
  store = got;
}
```

- **Do not call `Store.redeem(host, invite)` with no key.** A relay refuses it with `dpop_required`. `fromLocation` signs with a key of this device, and keeps that key for the next visit.
- **After a "no",** the invite is not used, and the saved connection is still good. `fromLocation` returns it, or `null` if there is none. Stop the pairing, and let the app go on with the saved connection.
- **On a full store** (one with its own sign-in page), a page cannot redeem the invite. The person accepts it on the store's own page first. Or leave `invite` empty, and let the new phone sign in before it opens the link.
- **`joinPairing` refuses a Store on another host** than the link names, with `bad_input`. `502 pub_mismatch` means that the store gave another account key than the link names. Do not go on. Check the store.

## 4. Let another person in

The other person has her own account, with her own password and kit. She keeps them when she joins. The steps are those of section 3, with these differences:

1. **She needs access to the store first.** Send her an invite link, or pass `invite` to `startPairing`. Read what `invite` costs in section 3.
2. **She needs an unlocked account before `joinPairing`.** A page that opens a link has just loaded, so it is locked. Keep the link in the variable, and never in Web Storage. Let her unlock her account, or make one with no collections and keep its kit. Then call `joinPairing`.
3. **You name what she gets.** The approval needs `collections`.
4. **She types no password at the end.**

**The page that opens the link** goes on with this, after the connect code of section 3. It works for both kinds:

<!-- opened link example -->
```js
// `text` is the link. `store` is connected. `unlocked` is your page's own note: false after each load.
if (readLink(text).kind === 'member' && !unlocked) {
  if (await ui.hasAccount()) {
    await unlock(store, { collections: {}, ui });           // the account that she has on this store
  } else {
    const { kit } = await setUp(store, { collections: {}, password: await ui.choosePassword(), ui });
    await ui.showKit(kit);                                  // resolves when she has kept it
  }
}
const { code } = await joinPairing(store, text, { label: 'Her phone' });
ui.showCode(code);
```

The 15 minutes go on while she chooses a password. If she reloads the page before `joinPairing`, she opens the link again. That works only for a link with an empty `invite`. With an invite she gets `invalid_grant`: section 3 says when that is harmless, and what to do if it is not. After `joinPairing` a reload is harmless: she unlocks, and the page goes on with `finishPairing`.

**All steps, on both phones:**

<!-- member pairing example -->
```js
// Her phone, once: an account of her own, and empty.
const { kit } = await setUp(herStore, { collections: {}, password: herPassword });

// Your phone.
const { link, id } = await startPairing(store, { appUrl, kind: 'member' });

// Her phone shows this code.
const { code } = await joinPairing(herStore, link, { label: 'Her phone' });

// Your phone. Show the account, the label and the code.
const request = (await pendingPairings(store)).find(r => r.id === id);
if (await ui.letIn(request)) {
  await approvePairing(store, id, { code: request.code, version: request.version, collections: ['weeks'] });
}

// Her phone.
const { missing } = await finishPairing(herStore, { collections: { weeks: { clear: ['monday'] } } });
```

**What refuses her at the scan.** In an app with no group (section 3c of the guide), an account that already has a collection of its own gets `409 conflict`. So does an account that is in another household. An account of the older form gets `bad_input`, and runs `rekey` first. No refusal writes anything.

**Show all of the request to the person.** For a member, a `pendingPairings` entry has more fields:

| Field | Meaning |
|---|---|
| `account` | The account that asks. |
| `listed` | `null` for an account that is not in your household. Else a list of what the household says it shares with her: `{ name, app, collection }`. |
| `newKey` | `true` if the household knows this account with another key. That is normal after her own `rekey`. |
| `everywhere` | `true` if you have promised her every app of the group. |

**These fields are not proof.** Any member can have written the list. Soon after a `rekey`, a thief with the old keys can have made `newKey` false. So the person must know whose phone it is.

**A member who is listed already** needs one more argument. It says what the person has confirmed, word for word:

<!-- member again example -->
```js
await approvePairing(store, request.id, {
  code: request.code, version: request.version,
  again: { account: request.account, collections: keep, newKey: request.newKey },   // keep: the `name` values that she keeps
});
```

- Without `again`, or when the household has changed since, the approval is `409 member_listed`. List again, and ask the person again.
- Each name that is not in `keep` comes off her list. To give her more, add `collections` too, with the plain names of your app.

**`everywhere: true`** (only in a group) also shares each other app, when you next unlock that app. Every approval decides this again. If you leave it out, an earlier promise of yours to her ends.

**If a promised app never comes,** because you never open it, `addCollections` gives her `404 no_grant`. Then `addCollections(store, { collections, start: true })` starts that app without you. Offer it only as a choice of the person: if you start the app too, the two of you have two separate copies.

**Later changes need no link.** `share(store, account, { collections })` gives a member more collections. She gets them at her next unlock.

**When something did not come:**

- **`missing`** of `finishPairing` names collections that she is not getting now. Ask a member to share them with her.
- **`ownKeys`** of `unlock` and `addCollections` names collections that exist in the household, while this account uses a key of its own. The others cannot read what she writes there now. Tell the person. `share` helps in most cases. Section 6 has the other case.
  - A store that hides a grant during a `rekey` can also make a shared collection private to you. Only `ownKeys` tells you.
  - A thief can take a collection of two other members off the old household list. Each of them then gets a key of her own, and `missing` does not name the collection.
- **A collection that an app page from before 0.15.0 shared after the other member's `rekey`** does not arrive. The old page reports success, and the other member gets `no_wrap` for that name. Share it again after both have paired.
- **`no_keys` from `share`** can mean that a key on the store did not open. Only that one collection cannot be shared until the bad document is replaced or deleted. `unlock` does not report a skipped older key.

## 5. A household after a `rekey`

When one member runs `rekey`, the others do not stop. They read and write as before, with the old shared keys. **So whoever has the old keys, and gets the sealed data from the store, can read new shared documents until everybody has paired again.** Pair all members on the same day.

1. The member who ran `rekey` calls `rekeyStatus`. `waitingFor` lists who must pair again.
2. The other members get `notice: 'pair_needed'` from `unlock`. Show "Pair this phone again". `share`, and `rotate` of a shared collection, are `409 pair_needed` until they do.
3. Each one pairs as in section 4, with `kind: 'member'` and `again`. She keeps her account and her password.
4. When the last one has called `finishPairing`, the shared keys change. The documents are then sealed again.
5. It is done when `waitingFor` and `oldKeys` are both empty on the phone that ran `rekey`.

**In the approval that pairs her again,** take care of these:

- **Give all shared collections in that approval, not later.** A collection that is left out gets a key of its own on her side. A later `share` does not always repair that.
- **Say `everywhere: true` again,** if you still want to share every app.
- **A member who never comes back** stays in `waitingFor`, and the old shared keys stay in use. Every listed account counts, also one that a thief added, or one that never finished joining. Section 6 is the way out. If you know this before you begin, restart first and pair the others after it. Else they pair twice.

**An account of the older form in the household** gets the same notice. It runs `rekey` itself, with a new password and a new kit, and then pairs.

**`moveError`** in the result of `unlock` is `rollback` or `seal_failed`. The store does not give the household's old records as they were, so the household cannot move to its new keys. No later unlock repairs this alone. Tell the person, and offer section 6.

**One case has no sign.** A thief who has the old keys and a grant that still works can take a member off the old household list. She then goes on writing under the old key, and gets no notice. So revoke the grant first, and tell each member yourself.

## 6. Start the household again: `restartHousehold`

Use it when `waitingFor` never gets empty: a member lost her phone and kit, or a thief added an account. It also helps after `moveError`, or when the member who ran `rekey` never pairs anybody. It also repairs a collection for which two members have two different keys ("After a split" below).

<!-- restart example -->
```js
if (await ui.askRestart()) {                    // say what it costs, every time
  const { collections, before } = await restartHousehold(store);
  await ui.pairAgain(before);                   // the accounts that the old household listed
}
```

**What it does.** It makes a new household with this account alone, and new shared keys at once. It needs no password and gives no new kit.

**What it costs:**

- Every other member must pair again, also one who has just done so after an earlier restart. So ask the person before each call.
- Until they pair, they cannot read what you write from now on. They still read what was there.
- Every promise for every app ends.
- The old shared documents stay under their old keys until somebody writes them, or until the shared keys change again. Whoever had those keys can still read them.

**The order:**

1. If somebody may have your own keys, run `rekey` first. Else he reads the new shared keys too. If you have done so since the theft, do not do it again.
2. Call `restartHousehold`.
3. Pair each member, with `collections` in the approval. The new household knows nobody yet, so `listed` is `null`.

**Take care of these:**

- **`before` is for the person to read. It is not proof:** a thief can have written it. Tell each real member yourself, because the notice can fail to reach her.
- **Do not run `rekey` between the restart and the first pairing.** It closes the old shared documents to the others until they have paired.
- **Finish an open pairing before you let somebody in.** After an approval that this phone has not finished, its own approvals are `no_keys`. Finish it, or start again.
- **Two members who both started again** need one pairing, and are then in one household.
- **What somebody wrote while alone** stays closed to the others until the shared keys have changed. `rekeyStatus` counts it in `left`. If one stays there, write the document again, or share the collection again.

**After a split.** `ownKeys` names a collection, and `share` does not help. Then two keys are in use for one collection, and an edit by one member is lost to the other until it is shared again.
The member whose `ownKeys` names the collection must start the household again, because she holds both keys. Her approval must name that collection. A restart by the other member does not repair it. If `ownKeys` names it for both, the other member first shares it with her. `share` and `approvePairing` on her phone are `409 conflict` for that name, and the hint says the same.

**Refusals.** `bad_input`: the account is of the older form, or is in no household. `keys_replaced`: this phone has old keys, so unlock first.

### Take a person out of the household

1. **Revoke every grant of that person on the store.** In a group, do it in the keys space and in each app. Without this she can still read the old shared documents and write over them. Phones that she invited can stop too (section 2, step 1).
2. If your account is of the older form, run `rekey`. `restartHousehold` refuses it. In `confirmShared`, keep each collection that somebody who stays has too.
3. Call `restartHousehold`.
4. Pair each of the others again, with `collections` in the approval. A member with an account of the older form runs `rekey` first. Do not pair the person who goes.

She cannot open what you write from then on. She keeps what she has read. The old documents stay under keys that she has, until somebody writes them again. So the revoke in step 1 is what closes those to her.

## 7. What is not protected

- **The page itself.** Whoever serves your page can serve other code, and that code can read everything after an unlock. This is true for each app in a group.
- **What was read before.** No call takes back a document or a key that somebody has copied.
- **New shared data after a `rekey`,** until every member has paired (section 5).
- **A member who tampers.** A member can list herself for a shared collection that you did not give her. She then gets its next key. Let in only people whom you trust with every shared collection.
- **A thief whose grant still works.** He can destroy the household's records. Every unlock of a member then fails. There are two ways out. The owner restores a backup from after the last change of the keys. Or a member starts the household again from a tab that is still open. He can also add an account that never pairs.
- **A store that lies to a new device.** A device that types the password and the Secret Key has seen nothing before, so the store can give it older keys. The pairing link carries the present versions, so a scan does not have this gap.
- **A device that is not on your list.** No unlock checks the list of devices. A removal deletes what lets a device in with the password alone, but a store could put that back. A device with the password and the Secret Key needs no entry at all. After a removal, change the keys with `rekey`.
- **A stranger with your pairing link.** If the link has an invite, he gets into the store before anybody compares a code (section 3).
