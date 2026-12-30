"""The demo: an app on the contract with no server. It must hold no plain text, keep its list across a reload, and restore on another browser."""
import json
from conftest import APP


def demo(ctx):
    page = ctx.new_page()
    page.goto(f"{APP}/demo.html")
    page.wait_for_function("window.ready === true")
    return page


def add(page, name):
    page.fill("#name", name)
    page.get_by_role("button", name="Add", exact=True).click()
    page.get_by_text(name, exact=True).wait_for()


def stored_text(page):
    """Every value in this browser's storage, as the store holds it. A CryptoKey does not serialize, so it adds nothing."""
    return page.evaluate("""async () => {
      const db = await new Promise((done, fail) => { const r = indexedDB.open('datastore-demo'); r.onsuccess = () => done(r.result); r.onerror = () => fail(r.error); });
      const all = await new Promise(done => { const r = db.transaction('kv').objectStore('kv').getAll(); r.onsuccess = () => done(r.result); });
      db.close();
      return JSON.stringify(all) + JSON.stringify(Object.entries(localStorage));
    }""")


def test_the_store_holds_no_plain_text_and_the_list_survives_a_reload(context):
    ctx = context()
    page = demo(ctx)
    add(page, "oat milk")
    add(page, "lentils")
    page.get_by_label("oat milk", exact=True).check()
    page.wait_for_selector("#items li.done")
    assert page.locator("#held li").count() == 2
    held = page.inner_text("#held")
    assert "oat milk" not in held and "version 2" in held, "a tick is a new version of ciphertext"
    assert "oat milk" not in stored_text(page) and "lentils" not in stored_text(page)
    page.reload()
    page.wait_for_function("window.ready === true")
    assert page.get_by_label("oat milk", exact=True).is_checked()
    assert page.get_by_label("lentils", exact=True).is_checked() is False


def test_it_needs_no_server(context):
    ctx = context()
    page = ctx.new_page()
    sent = []
    page.on("request", lambda r: sent.append(r.url))
    page.goto(f"{APP}/demo.html")
    page.wait_for_function("window.ready === true")
    add(page, "oat milk")
    page.reload()
    page.wait_for_function("window.ready === true")
    allowed = (APP, "https://fonts.googleapis.com/", "https://fonts.gstatic.com/")
    assert all(u.startswith(allowed) for u in sent), sent
    assert not [u for u in sent if "/ns/" in u or "local.invalid" in u], "nothing goes to a store over the network"


def test_two_tabs_share_the_list(context):
    ctx = context()
    a, b = demo(ctx), demo(ctx)
    add(a, "oat milk")
    b.get_by_text("oat milk", exact=True).wait_for()
    b.get_by_label("oat milk", exact=True).check()
    a.wait_for_selector("#items li.done")


def test_a_backup_restores_on_another_browser_and_a_wrong_password_changes_nothing(context):
    first = demo(context())
    add(first, "oat milk")
    first.fill("#password", "correct horse")
    first.get_by_role("button", name="Make a backup").click()
    first.wait_for_selector("#message:has-text('Backup made')")
    text = first.input_value("#text")
    backup = json.loads(text)
    assert "oat milk" not in text and backup["format"] == "datastore-demo-backup"

    second = demo(context())
    add(second, "already here")
    second.fill("#text", text)
    second.fill("#password", "wrong password")
    second.get_by_role("button", name="Restore").click()
    second.wait_for_selector("#message:has-text('does not open')", timeout=60000)
    assert second.get_by_text("already here", exact=True).is_visible(), "a failed restore touches nothing"

    second.fill("#password", "correct horse")
    second.get_by_role("button", name="Restore").click()
    second.wait_for_selector("#message:has-text('Restored')", timeout=60000)
    assert second.get_by_text("oat milk", exact=True).is_visible()
    assert second.get_by_text("already here").count() == 0

    second.get_by_label("oat milk", exact=True).check()   # the key came across, so it can write as well as read
    second.wait_for_selector("#items li.done")
    second.reload()
    second.wait_for_function("window.ready === true")
    assert second.get_by_label("oat milk", exact=True).is_checked()


def test_a_page_that_is_not_a_backup_is_refused(context):
    page = demo(context())
    add(page, "oat milk")
    page.fill("#text", '{"format": "something else"}')
    page.fill("#password", "correct horse")
    page.get_by_role("button", name="Restore").click()
    page.wait_for_selector("#message:has-text('not a backup')")
    assert page.get_by_text("oat milk", exact=True).is_visible()


def test_restoring_an_older_backup_here_is_not_called_a_rollback(context):
    """The device has seen newer versions, but a person chose this state."""
    page = demo(context())
    add(page, "oat milk")
    page.fill("#password", "correct horse")
    page.get_by_role("button", name="Make a backup").click()
    page.wait_for_selector("#message:has-text('Backup made')")
    page.get_by_label("oat milk", exact=True).check()
    page.wait_for_selector("#items li.done")
    page.fill("#password", "correct horse")
    page.get_by_role("button", name="Restore").click()
    page.wait_for_selector("#message:has-text('Restored')", timeout=60000)
    assert page.get_by_label("oat milk", exact=True).is_checked() is False
    page.get_by_label("oat milk", exact=True).check()
    page.wait_for_selector("#items li.done")
    assert page.inner_text("#message") == ""
