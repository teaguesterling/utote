"""No mutant is STALE: every entry finds its target file and its text, and every target test file exists. A move that forgets a path
makes a runner report STALE, or test the wrong file, only after hours; this check says so in a second. Each runner's own STALE rule is
used: mutants.py and mutants_clients.py need the text to occur; the others need it exactly once."""
import ast, importlib, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
RUNNERS = ROOT / "tools/mutants"    # where the runner files live
SERVER = ROOT / "servers/utotepy/utotepy"               # the Python server's package
CLIENT = ROOT / "clients/utote.js"          # adapter.js, unlock.js, local-provider.js
EXTENSION = ROOT / "clients/extension"
sys.path.insert(0, str(RUNNERS))


def literal_list(runner, name):
    """A list assigned at the top of a runner that runs on import, read without running it."""
    tree = ast.parse((RUNNERS / runner).read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{runner} has no {name}")


def occurs(path, old, once):
    text = path.read_text() if path.is_file() else None
    if text is None:
        return f"{path.relative_to(ROOT)} is missing"
    n = text.count(old)
    return None if (n == 1 if once else n >= 1) else f"{path.relative_to(ROOT)}: the text occurs {n} times"


def check(entries):
    assert entries, "the list is empty, so the check proves nothing"
    stale = [(name, why) for name, path, old, once in entries for o in (old if isinstance(old, tuple) else (old,)) if (why := occurs(path, o, once))]
    assert stale == [], stale


def test_no_stale_in_mutants():
    check([(n, SERVER / f, old, False) for n, f, old, _ in literal_list("mutants.py", "MUTANTS")])


def test_no_stale_in_daemon_mutants():
    runner = importlib.import_module("daemon_mutants")
    check([(n, SERVER / "engine.py", old, n != "baseline_unchanged") for n, old, _ in runner.MUTANTS] +
          [(n, ROOT / target, old, True) for n, target, old, _ in runner.ELSEWHERE])


def test_no_stale_in_adapter_mutants():
    runner = importlib.import_module("adapter_mutants")
    check([(n, CLIENT / "adapter.js", old, n != "baseline_unchanged") for n, old, _ in runner.MUTANTS])


def test_no_stale_in_clients_mutants():
    runner = importlib.import_module("mutants_clients")
    check([(n, CLIENT / "adapter.js", old, False) for n, old, _ in runner.ADAPTER] +
          [(n, CLIENT / "unlock.js", old, False) for n, old, _ in runner.UNLOCK] +
          [(n, CLIENT / f, old, False) for n, f, old, _ in runner.V2] +
          [(n, CLIENT / "firestore-shim.js", old, False) for n, old, _ in runner.SHIM] +
          [(n, CLIENT / "addons/sql-server.js", old, False) for n, old, _ in runner.SQL] +
          [(n, EXTENSION / f, old, False) for n, f, old, _ in runner.EXTENSION])


def test_no_stale_in_provider_mutants():
    check([(n, CLIENT / "local-provider.js", old, True) for n, old, _ in literal_list("provider_mutants.py", "MUTANTS")])


def test_every_target_test_file_exists():
    targets = importlib.import_module("mutant_targets")
    tables = {k: v for k, v in vars(targets).items() if k.isupper() and isinstance(v, dict)}
    assert tables, "mutant_targets has no tables"
    missing = sorted({f for table in tables.values() for files in table.values() for f in files if not f.startswith("--test-name-pattern=") and not (ROOT / f).is_file()})
    assert missing == [], missing
