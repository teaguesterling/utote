"""Measures what the suite cannot: a kill -9 keeps acknowledged writes, and what a write costs."""
import os, pathlib, signal, statistics, subprocess, tempfile, time
import httpx

ROOT = pathlib.Path(__file__).resolve().parents[2]
work, port = tempfile.mkdtemp(), 18789
env = {**os.environ, "DS_DATA_DIR": work, "DS_ROOT_TOKEN": "t", "DS_PORT": str(port)}


def start():
    daemon = subprocess.Popen([ROOT / ".venv/bin/python", "-m", "utotepy"], cwd=ROOT, env=env)
    for _ in range(100):
        try:
            httpx.get(f"http://127.0.0.1:{port}/whoami")
            return daemon
        except httpx.TransportError:
            time.sleep(0.1)
    raise SystemExit("daemon did not start")


daemon = start()
c = httpx.Client(base_url=f"http://127.0.0.1:{port}", headers={"Authorization": "Bearer t"})
ns = "home/notes/one"
assert c.post(f"/ns/{ns}/init", json={"app": "notes", "schema": 1, "needs": {"docs": {"n": {"key": "{id}"}}}}).status_code == 200
body = {"text": "x" * 2000}
puts, gets = [], []
for i in range(500):
    t = time.perf_counter(); assert c.put(f"/ns/{ns}/docs/n/k{i}", json=body).status_code == 200; puts.append(time.perf_counter() - t)
for i in range(500):
    t = time.perf_counter(); assert c.get(f"/ns/{ns}/docs/n/k{i}").status_code == 200; gets.append(time.perf_counter() - t)
t = time.perf_counter(); listed = c.get(f"/ns/{ns}/docs/n", params={"bodies": 1}); full = time.perf_counter() - t
ms = lambda xs, q: statistics.quantiles(xs, n=100)[q - 1] * 1000
print(f"500 PUT 2 KB: p50 {ms(puts, 50):.1f} ms, p99 {ms(puts, 99):.1f} ms")
print(f"500 GET: p50 {ms(gets, 50):.1f} ms, p99 {ms(gets, 99):.1f} ms")
print(f"list bodies=1, {len(listed.json()['items'])} items: {full * 1000:.0f} ms")
ns_sql = "home/sensors/one"
assert c.post(f"/ns/{ns_sql}/init", json={"app": "sensors", "schema": 1, "needs": {"sql": {}}}).status_code == 200
for _ in range(3):
    assert c.post(f"/ns/{ns_sql}/sql", json={"statement": "SELECT * FROM range(1000)", "format": "parquet"}).status_code == 200
left = [p for p in pathlib.Path(work, "scratch").rglob("*")]
print(f"parquet scratch files left after 3 requests: {len(left)}")
assert not left, left
daemon.send_signal(signal.SIGKILL); daemon.wait()
daemon = start()
missing = [i for i in range(500) if c.get(f"/ns/{ns}/docs/n/k{i}").status_code != 200]
print(f"after kill -9: {500 - len(missing)} of 500 acknowledged writes survive")
assert c.get("/whoami").status_code == 200, "root grant did not survive restart"
daemon.terminate()
daemon.wait()

# A crash between the two databases. The commit holds the new schema, and the new SQL file has not yet moved into place.
import sys
sys.path.insert(0, str(ROOT))
from utotepy.engine import Engine

crash_dir = tempfile.mkdtemp()
store = Engine(crash_dir)
sql_ns = "home/crash/one"
store.init(sql_ns, {"app": "crash", "schema": 1, "needs": {"sql": {"init": ["a.sql"]}}, "files": {"a.sql": "CREATE TABLE t (a INT)"}}, ["sql"])
step = store.sql.build(sql_ns, [("step", "ALTER TABLE t ADD COLUMN b INT")])
with store.tx():
    store.run("UPDATE namespaces SET schema = 2 WHERE ns = ?", [sql_ns])
    store.journal_swap(sql_ns, step)
store.con.close()           # the process dies here, before the move
stray = store.sql.path(sql_ns).with_name("sql.stray.building")
stray.write_bytes(b"left by an earlier crash")
store = Engine(crash_dir)   # restart
columns = [c["name"] for c in store.sql.tables(sql_ns)[0]["columns"]]
print(f"after a crash between commit and move: schema {store.namespace(sql_ns)['schema']}, columns {columns}, stray kept: {stray.exists()}")
assert columns == ["a", "b"] and store.namespace(sql_ns)["schema"] == 2 and not stray.exists()
import shutil
shutil.rmtree(work, ignore_errors=True)
# A crash after a plan commits and before its blobs move. The journal must finish the move at the next start.
blob_ns = "home/crash/blobs"
store.init(blob_ns, {"app": "crash", "schema": 1, "needs": {"blobs": {"p": {"prefix": "p/"}}}, "migrations": []}, ["kv", "docs", "blobs", "sql"])
store.blob_put(blob_ns, store.require(blob_ns), "p/a", b"bytes", "text/plain", {"name": "t"})
store.run("INSERT INTO blob_journal VALUES (?, ?)", [blob_ns, '[["move", "p/a", "p/b"]]'])
store.con.close()
store = Engine(crash_dir)
moved = store.blob_get(blob_ns, "p/b")[0].read_bytes()
assert moved == b"bytes" and not store.blob_path(blob_ns, "p/a").exists() and not store.all("SELECT * FROM blob_journal")
print("after a crash between commit and blob move: the journal finished the move")
store.con.close()
shutil.rmtree(crash_dir, ignore_errors=True)
raise SystemExit(1 if missing else 0)
