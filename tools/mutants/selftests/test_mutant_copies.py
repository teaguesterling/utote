"""A mutant runs on a copy. The copy must hold the mutated file where the code under test imports it, and every file the tests read,
or the run crashes (an app.py mutant written outside the copied package) or fails for a reason that is not the mutant (a guide the
node tests read, missing from the copy, which reads as a catch)."""
import pathlib, sys, tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import daemon_mutants, mutants_clients


def test_an_app_mutant_is_written_into_the_copied_package():
    name, target, old, new = next(m for m in daemon_mutants.ELSEWHERE if m[1] == daemon_mutants.APP and not isinstance(m[2], tuple))
    source = (daemon_mutants.ROOT / target).read_text()
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        written = daemon_mutants.prepare(work, target, old, new, source)
        assert written == work / "utotepy/app.py", written
        assert new in written.read_text() and (work / "utotepy/engine.py").is_file(), "the whole package is copied, with the mutant in it"


def test_an_engine_mutant_is_written_into_the_copied_package():
    name, old, new = next(m for m in daemon_mutants.MUTANTS if m[0] != "baseline_unchanged")
    source = (daemon_mutants.ROOT / "servers/utotepy/utotepy/engine.py").read_text()
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        written = daemon_mutants.prepare(work, None, old, new, source)
        assert written == work / "utotepy/engine.py" and new in written.read_text()


def test_the_node_copy_holds_what_the_node_tests_read():
    for parts in (("clients", "servers"), ("clients", "servers", "docs")):
        work = mutants_clients.node_tree(parts)
        try:
            for needed in ("docs/guides/app-authors.md", "spec/CONTRACT.md", "clients/utote.js/adapter.js", "clients/utote.js/test/run_adapter.sh"):
                assert (work / needed).is_file(), (parts, needed)
        finally:
            import shutil
            shutil.rmtree(work, ignore_errors=True)
