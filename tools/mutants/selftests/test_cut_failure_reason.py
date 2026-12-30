"""Final re-review, C1 left open. Pytest cuts the short summary to the terminal width, and a piped run is 80 columns wide. A long test
id then cuts the reason ("httpx.R...") or drops it, and the timeout match cannot see it. Two guards: the runners give pytest a wide
terminal, and a FAILED line whose reason is cut or missing is not evidence of a catch."""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import mutant_support as ms

LONG = "test_a_key_bound_token_is_refused_without_a_proof"


def test_a_cut_reason_is_not_a_catch():
    out = f"FAILED tests/test_u.py::{LONG} - httpx.R...\n1 failed in 31s\n"
    assert ms.pytest_state(out, 1)[0] == "INCONCLUSIVE", "the cut reason may be a timeout"


def test_a_missing_reason_is_not_a_catch():
    out = f"FAILED tests/test_unlock_and_key_bound_tokens.py::{LONG}_and_one_more_long_clause\n1 failed in 31s\n"
    assert ms.pytest_state(out, 1)[0] == "INCONCLUSIVE", "no reason, so no proof of an assertion"


def test_a_whole_reason_still_catches():
    assert ms.pytest_state(f"FAILED tests/test_u.py::{LONG} - assert 403 == 401\n1 failed in 1s\n", 1)[0] == "caught"


def test_the_runner_gives_its_child_a_wide_terminal():
    r = ms.run_limited([sys.executable, "-I", "-c", "import shutil; print(shutil.get_terminal_size().columns)"], 30)
    assert int(r.stdout.strip()) >= 10000, r.stdout
