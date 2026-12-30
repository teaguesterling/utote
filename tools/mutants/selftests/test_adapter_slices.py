"""The adapter mutants are too many for one 25-minute job, so tools/mutants/adapter_mutants.py runs them in named slices (--slice NAME).
Every mutant must be in exactly one slice, or a full run through the slices would skip it, or run it twice."""
import pathlib, re, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import adapter_mutants as runner


def test_every_mutant_is_in_exactly_one_slice():
    names = [name for name, _, _ in runner.MUTANTS if name != "baseline_unchanged"]
    for name in names:
        home = [s for s, pattern in runner.SLICES.items() if re.match(pattern, name)]
        assert len(home) == 1, f"{name} is in {home}"


def test_a_slice_fits_its_job():
    names = [name for name, _, _ in runner.MUTANTS if name != "baseline_unchanged"]
    for slice_, pattern in runner.SLICES.items():
        count = sum(1 for name in names if re.match(pattern, name))
        assert 0 < count <= 50, f"{slice_} holds {count}: measured about 110 s a mutant, so 50 is under the 120 minute batch limit"


def test_a_mutant_caught_only_by_a_timing_test_is_not_caught(monkeypatch):
    """Measured on the loaded machine: the first failure of 31 'caught' mutants was one of two tests that count polls, and the unchanged copy
    fails them too. A failure that the load can make is no evidence about the mutant."""
    monkeypatch.setattr(runner, "TIMING", ("own writes cause no callback", "hidden pauses polling"))   # the mechanism, whatever list ships
    ran = "TAP version 13\n# tests 9\n"
    only_timing = ran + "not ok 12 - own writes cause no callback, and remote writes do\nnot ok 19 - hidden pauses polling, and visibility changes never multiply the loop\n"
    assert runner.judge(only_timing, 1)[0] == "FLAKY"
    solid = only_timing + "not ok 40 - a seal binds its key\n"
    state, detail = runner.judge(solid, 1)
    assert state == "caught" and "a seal binds its key" in detail, (state, detail)
    assert runner.judge(ran + "ok 1 - x\n", 0)[0] == "SURVIVED"
    assert runner.judge("it crashed\n", 1)[0] == "NO RUN"


def test_no_test_is_exempted_as_flaky_now_that_the_three_known_ones_are_fixed():
    """Measured causes (Task 9 fix round 1): a race in adapter.js (fixed), a test that counted polls against the clock, and a test that
    compared expires to the millisecond. An exemption list hides a real survivor as soon as a fourth test joins it, so it ships empty."""
    assert runner.TIMING == ()
