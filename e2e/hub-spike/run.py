import json, os, subprocess, sys, time
from playwright.sync_api import sync_playwright
HERE = os.path.dirname(os.path.abspath(__file__))
CONFIGS = {
  "ip": dict(port=18795, A="http://localhost:18795", B="http://127.0.0.1:18795", HUB="http://127.0.0.2:18795"),
  "lh": dict(port=18796, A="http://a.localhost:18796", B="http://b.localhost:18796", HUB="http://hub.localhost:18796"),
}
def hubframe(page, hub):
    for _ in range(50):
        for f in page.frames:
            if f.url.startswith(hub + "/embed.html"): return f
        page.wait_for_timeout(100)
    raise RuntimeError("no hub frame")
def open_app(ctx, C, which):
    p = ctx.new_page(); p.goto(C[which] + "/app.html"); hubframe(p, C["HUB"]).wait_for_load_state(); p.wait_for_timeout(300); return p
def safe(fn):
    try: return fn()
    except Exception as e: return {"HARNESS_ERR": str(e)[:400]}
VARIANTS = {
  "chromium_part": ("chromium", ["--disable-features=Translate"]),   # Playwright default list minus ThirdPartyStoragePartitioning
  "chromium_part_3pcb": ("chromium", ["--disable-features=Translate", "--test-third-party-cookie-phaseout"]),
}
FFPREFS = {"firefox_tcp": {"browser.contentblocking.features.standard": "-tp,tpPrivate,cookieBehavior5,-cm,-fp", "network.cookie.cookieBehavior": 5}}
def run(variant, cfg):
    engine, largs = VARIANTS.get(variant, (variant, []))
    if variant == "firefox_tcp": engine = "firefox"
    C = CONFIGS[cfg]
    env = dict(os.environ, SPIKE_A=C["A"], SPIKE_B=C["B"], SPIKE_HUB=C["HUB"], SPIKE_PORT=str(C["port"]))
    srv = subprocess.Popen([sys.executable, os.path.join(HERE, "server.py")], env=env); time.sleep(1)
    R = {"engine": variant, "launch_args": largs, "config": cfg, "sites": {k: C[k] for k in ("A","B","HUB")}}
    try:
        with sync_playwright() as pw:
            br = getattr(pw, engine).launch(args=largs, **({"firefox_user_prefs": FFPREFS[variant]} if variant in FFPREFS else {})); R["version"] = br.version
            # secure context + H1..H5
            ctx = br.new_context(); R["ua"] = None
            for which in ("A", "B"):
                p = open_app(ctx, C, which)
                R["ua"] = p.evaluate("navigator.userAgent")
                R.setdefault("secure", {})[which + " top"] = p.evaluate("isSecureContext")
                R["secure"]["embed under " + which] = hubframe(p, C["HUB"]).evaluate("isSecureContext")
                R[f"{which}_H1"] = safe(lambda: p.evaluate("H1()"))
                R[f"{which}_H2"] = safe(lambda: p.evaluate("H2()"))
                R[f"{which}_H3"] = safe(lambda: p.evaluate("H3()"))
                R[f"{which}_H4"] = safe(lambda: p.evaluate("H4()"))
                R[f"{which}_H5"] = safe(lambda: p.evaluate("H5()"))
                p.close()
            p = ctx.new_page(); p.goto(C["HUB"] + "/top.html"); R["secure"]["HUB top"] = p.evaluate("isSecureContext"); ctx.close()
            # H6: embed under A writes, embed under B reads
            ctx = br.new_context(); h6 = {}
            for step, which, tag in (("1 A first", "A", "under-A"), ("2 B next", "B", "under-B"), ("3 A again", "A", "under-A-again")):
                p = open_app(ctx, C, which); h6[step] = safe(lambda: hubframe(p, C["HUB"]).evaluate(f"probe('{tag}')")); p.close()
            R["H6"] = h6; ctx.close()
            # H8 + H7: first-party hub visit, then embeds
            for label, visit in (("with_first_party_visit", True), ("control_no_visit", False)):
                ctx = br.new_context(); o = {}
                if visit:
                    t = ctx.new_page(); t.goto(C["HUB"] + "/top.html"); t.click("#b")
                    o["top_visit"] = safe(lambda: t.evaluate("visit('top-level')"))
                for which in ("A", "B"):
                    p = open_app(ctx, C, which); fr = hubframe(p, C["HUB"])
                    o[f"H8 embed under {which}"] = safe(lambda: fr.evaluate("readOnly()"))
                    safe(lambda: fr.click("#b"))
                    o[f"H7 embed under {which}"] = safe(lambda: fr.evaluate("access()"))
                    o[f"H7 embed under {which} then read"] = safe(lambda: fr.evaluate("readOnly()"))
                    p.close()
                R["H78_" + label] = o; ctx.close()
            br.close()
    finally:
        srv.terminate()
    return R
if __name__ == "__main__":
    engine, cfg = sys.argv[1], sys.argv[2]
    r = safe(lambda: run(engine, cfg))
    out = os.path.join(HERE, "out", f"{engine}-{cfg}.json"); json.dump(r, open(out, "w"), indent=1)
    print(json.dumps(r, indent=1))
