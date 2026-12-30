"""Shared by the mutant runners. A test run that hits its time limit proves nothing about a mutant: it is INCONCLUSIVE, and it fails
the run. Environment, all optional:
  MUTANT_TIMEOUT       seconds a test run may take, in place of the runner's own limit
  MUTANT_TEST_COMMAND  a JSON list that replaces the test command (the self-test uses a command that hangs)
  MUTANT_JOBS          how many mutants run at once, in the runners that run in parallel
  MUTANT_PORT_BASE     first port of mutants.py (one port per parallel mutant), so two jobs on one machine do not share ports
  DS_ADAPTER_PORT      the daemon port of clients/utote.js/test/run_adapter.sh
  DS_CONFORMANCE_PORT  the daemon port of spec/conformance/run_conformance.sh
  DS_PROXY_PORT_BASE   first of the three ports of servers/utotepy/daemontests/test_proxy.py (its Caddy test)
The browser tests in e2e/ still use fixed ports 18790 to 18793, so two jobs must not run them at once."""
import json, os, re, signal, subprocess, threading, time, urllib.error, urllib.request


class TimedOut(Exception):
    pass


def limit(default):
    return float(os.environ.get("MUTANT_TIMEOUT") or default)


def test_command(default):
    return json.loads(os.environ["MUTANT_TEST_COMMAND"]) if os.environ.get("MUTANT_TEST_COMMAND") else default


def run_limited(command, timeout, **kwargs):
    """subprocess.run with the output captured. At the limit it kills the whole process group, so a daemon that the command started
    does not outlive it and hold its port, and raises TimedOut."""
    if os.environ.get("MUTANT_TEST_COMMAND"):
        kwargs["shell"] = False
    kwargs["env"] = {**(kwargs.get("env") or os.environ), "COLUMNS": "100000"}   # pytest cuts its summary to the width, and a cut reason hides a timeout
    child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True, **kwargs)
    try:
        out, err = child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        try:
            child.communicate(timeout=5)   # a grandchild that left the group may still hold the pipe: do not wait for it
        except subprocess.TimeoutExpired:
            child.kill()
        raise TimedOut(f"no result in {timeout:.0f} s")
    return subprocess.CompletedProcess(command, child.returncode, out, err)


def narrow_then_full(narrow, full, narrow_ok=True):
    """narrow and full return (state, detail, ...); a state of "caught" is a hit. Run the target's tests first. If they miss, run the
    whole suite, and its answer stands, so a narrow target can never invent a survivor. A target that fails on unmutated code
    (narrow_ok False) is not run: its failure would read as a catch. A TimedOut from either goes to the caller.
    narrow is None for a mutant with no target. Returns (result, how)."""
    if narrow is None:
        return full(), "full"
    if not narrow_ok:
        return full(), "full: the target fails its baseline on unmutated code"
    result = narrow()
    if result[0] == "caught":
        return result, "targeted"
    return full(), "full after a miss"


class Baselines:
    """Each target set is run once on unmutated code. run(files) returns True when it passes. Thread-safe, so parallel workers share the answers."""
    def __init__(self, run):
        self.run, self.known, self.lock = run, {}, threading.Lock()

    def ok(self, files):
        key = tuple(files)
        with self.lock:
            if key not in self.known:
                self.known[key] = bool(self.run(key))
            return self.known[key]


# The browser tests (e2e/) hold these four ports, so no worker may.
E2E_PORTS = range(18790, 18794)
DEFAULT_ADAPTER_BASE = 18700       # four workers: 18700-18703
DEFAULT_PROXY_BASE = 18710         # four workers, three ports each: 18710-18721
DEFAULT_CONFORMANCE_BASE = 19000   # mutants.py, fourteen workers: 19000-19013


def ports(base, workers, stride=1):
    """One port (or `stride` ports) per worker: parallel workers never share one, and none is a browser-test port."""
    chosen = [base + i * stride for i in range(workers)]
    taken = [p + k for p in chosen for k in range(stride) if p + k in E2E_PORTS]
    if taken:
        raise ValueError(f"ports {taken} belong to the browser tests (e2e/conftest.py); start the range elsewhere")
    return chosen


def daemon_ready(proc, url, seconds=30):
    """True when the daemon process is alive and its URL answers (any HTTP status). False if it died, or nothing answered in time. An
    answer from a process that is not `proc` does not count: proc must be alive when the answer comes."""
    end = time.time() + seconds
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            urllib.request.urlopen(url, timeout=1)
            return proc.poll() is None
        except urllib.error.HTTPError:
            return proc.poll() is None
        except OSError:
            time.sleep(0.1)
    return False


TIMEOUT_REASON = re.compile(r"Timeout|TimeoutError|timed out", re.I)


def pytest_state(stdout, returncode):
    """What a pytest run proves. caught: a test failed. INCONCLUSIVE: only setup errors (a daemon or port that did not work). SURVIVED: the
    tests ran and passed. NO RUN: nothing ran, or the run was a usage error. Returns (state, detail)."""
    lines = stdout.splitlines()
    failed_lines = [l for l in lines if l.startswith("FAILED") and len(l.split(" ")) > 1]
    unproven = lambda reason: not reason.strip() or reason.endswith("...") or TIMEOUT_REASON.search(reason)
    timed_out = [l for l in failed_lines if unproven(l.partition(" - ")[2])]   # a timeout, or a reason cut or missing, is absence of signal, never a catch
    failed = [l.split(" ")[1].split("::")[-1] for l in failed_lines if l not in timed_out]
    if failed:
        return "caught", ", ".join(failed[:3]) + (f" (+{len(failed) - 3})" if len(failed) > 3 else "")
    if timed_out:
        return "INCONCLUSIVE", "a test failed by timeout, or with its reason cut, not by a visible assertion: " + timed_out[0][:100]
    errors = [l for l in lines if l.startswith("ERROR")]
    if errors:
        return "INCONCLUSIVE", "a setup error, not a failed test: " + errors[0][:100]
    if returncode == 0 and re.search(r"\d+ passed", stdout):
        return "SURVIVED", ""
    return "NO RUN", ""


def tally(results, layered=()):
    """results: (name, state, detail). A LAYERED mutant is one whose survival is expected: it is exempt only when its state is SURVIVED. A
    stale or inconclusive one fails the run like any other. Returns counts and the names that fail the run."""
    count = dict(caught=0, layered=0, SURVIVED=0, STALE=0, INCONCLUSIVE=0, failing=[])
    for name, state, _ in results:
        if state == "SURVIVED" and name in layered:
            count["layered"] += 1
        elif state == "caught":
            count["caught"] += 1
        else:
            count[state if state in count else "SURVIVED"] += 1
            count["failing"].append(name)
    return count


def workers(default):
    return int(os.environ.get("MUTANT_JOBS") or default)
