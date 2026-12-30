"""Fix round 1 of Task 9 (review I-1 to I-4, M-5). A catch needs positive evidence: a test that failed on a daemon that ran, on a port that
no other process held, from a target that passes on unmutated code. LAYERED hides a survivor only."""
import os, pathlib, socket, subprocess, sys, time
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/mutants"))
import mutant_support as ms


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# I-1: ports are disjoint per worker, and from the fixed browser-test ports 18790 to 18793.

def test_a_port_range_that_touches_the_browser_ports_is_refused():
    with pytest.raises(ValueError):
        ms.ports(18788, 4)   # 18788 to 18791 is the old default: it held 18790 and 18791
    assert ms.ports(18700, 4) == [18700, 18701, 18702, 18703]
    assert ms.ports(18710, 4, stride=3) == [18710, 18713, 18716, 18719]


def test_the_default_port_ranges_do_not_overlap_each_other_or_the_browser_ports():
    ranges = {"adapter": ms.ports(ms.DEFAULT_ADAPTER_BASE, 4), "proxy": [p + k for p in ms.ports(ms.DEFAULT_PROXY_BASE, 4, stride=3) for k in range(3)],
              "conformance": ms.ports(ms.DEFAULT_CONFORMANCE_BASE, 15)}
    every = [p for ports in ranges.values() for p in ports]
    assert len(every) == len(set(every)), ranges
    assert not set(every) & set(ms.E2E_PORTS)
    assert not set(every) & {18787, 18788, 18789, 18795, 18796, 18797}, "the scripts' own defaults"


@pytest.mark.parametrize("script, port_var, extra", [
    ("clients/utote.js/test/run_adapter.sh", "DS_ADAPTER_PORT", {"ADAPTER_TESTS": "clients/utote.js/test/pin.test.mjs"}),
    ("spec/conformance/run_conformance.sh", "DS_CONFORMANCE_PORT", {"TARGET": "spec/conformance/test_kv.py"}),
])
def test_a_script_refuses_a_port_that_already_answers(script, port_var, extra, tmp_path):
    """A foreign daemon on the port must never be tested in place of the one the script starts."""
    port = free_port()
    foreign = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1"], cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        done = subprocess.run(["bash", str(ROOT / script)], cwd=ROOT, env={**os.environ, port_var: str(port), **extra}, capture_output=True, text=True, timeout=120)
    finally:
        foreign.kill()
    assert done.returncode == 2, (done.returncode, done.stdout[-300:])
    assert "already answers" in done.stdout + done.stderr
    assert "# tests" not in done.stdout and " passed" not in done.stdout, "tests ran against the foreign daemon"


# I-2, I-3: what counts as a catch.

def test_a_pytest_catch_is_a_failed_test_and_not_a_setup_error_or_an_empty_run():
    failed = "FAILED tests/test_kv.py::test_x - assert 1 == 2\n1 failed, 3 passed in 0.5s\n"
    assert ms.pytest_state(failed, 1)[0] == "caught" and "test_x" in ms.pytest_state(failed, 1)[1]
    error_only = "ERROR servers/utotepy/daemontests/test_proxy.py::test_a - OSError: address already in use\n1 error in 0.3s\n"
    assert ms.pytest_state(error_only, 1)[0] == "INCONCLUSIVE"
    assert ms.pytest_state("no tests ran in 0.01s\n", 5)[0] == "NO RUN"
    assert ms.pytest_state("", 4)[0] == "NO RUN", "a usage error is not a catch"
    assert ms.pytest_state("3 passed in 0.5s\n", 0)[0] == "SURVIVED"


def test_a_daemon_that_died_or_never_answered_is_not_ready(tmp_path):
    dead = subprocess.Popen([sys.executable, "-c", "raise SystemExit(1)"])
    dead.wait()
    assert ms.daemon_ready(dead, f"http://127.0.0.1:{free_port()}/whoami", seconds=3) is False
    port = free_port()
    live = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1"], cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert ms.daemon_ready(live, f"http://127.0.0.1:{port}/whoami", seconds=10) is True
    finally:
        live.kill()
    silent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert ms.daemon_ready(silent, f"http://127.0.0.1:{free_port()}/whoami", seconds=2) is False, "alive, but nothing answers"
    finally:
        silent.kill()


def test_a_target_that_fails_on_unmutated_code_cannot_produce_a_catch():
    calls = []
    result, via = ms.narrow_then_full(lambda: calls.append("narrow") or ("caught", "x"), lambda: calls.append("full") or ("SURVIVED", ""), narrow_ok=False)
    assert calls == ["full"] and result[0] == "SURVIVED" and "baseline" in via


def test_a_baseline_is_run_once_per_target_and_remembered():
    calls = []
    base = ms.Baselines(lambda files: calls.append(files) or files != ("bad.py",))
    assert base.ok(("a.py",)) and base.ok(("a.py",)) and not base.ok(("bad.py",)) and not base.ok(("bad.py",))
    assert calls == [("a.py",), ("bad.py",)]


# I-4: LAYERED hides a survivor, never an INCONCLUSIVE or a STALE mutant.

def test_layered_exempts_only_a_survivor():
    results = [("a", "caught", ""), ("layer_survived", "SURVIVED", ""), ("layer_stale", "STALE", ""), ("layer_slow", "INCONCLUSIVE", ""), ("b", "SURVIVED", "")]
    summary = ms.tally(results, {"layer_survived", "layer_stale", "layer_slow"})
    assert summary["layered"] == 1 and summary["caught"] == 1
    assert sorted(summary["failing"]) == ["b", "layer_slow", "layer_stale"]
    assert summary["STALE"] == 1 and summary["INCONCLUSIVE"] == 1 and summary["SURVIVED"] == 1


# M-5: a child that left the process group and holds the pipe must not hang the runner after the limit.

def test_run_limited_returns_when_a_grandchild_holds_the_pipe():
    started = time.time()
    with pytest.raises(ms.TimedOut):
        ms.run_limited(["bash", "-c", "setsid sleep 60 & sleep 60"], 1)
    assert time.time() - started < 15
