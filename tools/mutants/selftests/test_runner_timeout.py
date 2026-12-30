"""A mutant whose test run times out proves nothing: the run must say INCONCLUSIVE and fail, never count it as caught.
Each runner is told to use a test command that hangs (MUTANT_TEST_COMMAND) and a short limit (MUTANT_TIMEOUT)."""
import json, os, pathlib, re, subprocess, sys, time
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
HANG = json.dumps(["sleep", "120"])
RUNNERS = [
    pytest.param("tools/mutants/mutants.py", ["host_check_removed"], id="mutants"),
    pytest.param("tools/mutants/daemon_mutants.py", ["old_temp_kept"], id="daemon_mutants"),
    pytest.param("tools/mutants/adapter_mutants.py", ["version_drifts"], id="adapter_mutants"),
    pytest.param("tools/mutants/mutants_clients.py", ["adapter_dot_segments"], id="mutants_clients"),
]


@pytest.mark.parametrize("runner, names", RUNNERS)
def test_a_hanging_test_command_fails_the_run(runner, names):
    env = {**os.environ, "MUTANT_TEST_COMMAND": HANG, "MUTANT_TIMEOUT": "3", "MUTANT_PORT_BASE": "19400", "DS_ADAPTER_PORT": "18798"}
    started = time.time()
    done = subprocess.run([sys.executable, str(ROOT / runner), *names], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    took = time.time() - started
    assert "INCONCLUSIVE" in done.stdout, f"the run did not say the mutant was inconclusive:\n{done.stdout[-600:]}"
    assert done.returncode != 0, "a run whose only mutant timed out must exit non-zero"
    assert not re.search(r"^caught\s+" + re.escape(names[0]), done.stdout, re.M), "a timeout was counted as caught"
    assert took < 100, f"the runner waited for the hanging command ({took:.0f}s) instead of stopping it at the limit"


# Review I-5: with a command that always hangs, the adapter and daemon runners stop at their unchanged-copy baseline, which is a different
# branch from a mutant that times out. This command passes once (the baseline) and hangs after, so the per-mutant branch runs.
PASS_ONCE = 'if [ -e "$MUTANT_MARKER" ]; then exec sleep 120; fi; touch "$MUTANT_MARKER"; printf "# tests 1\\n# pass 1\\n1 passed in 0.01s\\n"; exit 0'


@pytest.mark.parametrize("runner, names", RUNNERS)
def test_a_mutant_that_times_out_after_a_passing_baseline_is_inconclusive_by_name(runner, names, tmp_path):
    env = {**os.environ, "MUTANT_TEST_COMMAND": json.dumps(["bash", "-c", PASS_ONCE]), "MUTANT_MARKER": str(tmp_path / "ran"), "MUTANT_TIMEOUT": "3",
           "MUTANT_PORT_BASE": "19450", "DS_ADAPTER_PORT": "18740", "DS_PROXY_PORT_BASE": "18750", "MUTANT_JOBS": "1"}
    done = subprocess.run([sys.executable, str(ROOT / runner), *names], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert re.search(r"INCONCLUSIVE\s+" + re.escape(names[0]), done.stdout), done.stdout[-600:]
    assert done.returncode == 1, f"exit {done.returncode}: 2 means the run stopped at its baseline, which is not the branch under test"
