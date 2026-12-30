"""Final review C1. A test that FAILED with a timeout in its reason is absence of signal, like a timer that ran out: it is not a catch.
Only a test that failed for another reason catches a mutant. The reason stays in the detail, so a catch can be audited."""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import mutant_support as ms

TIMEOUT = "FAILED tests/test_x.py::test_slow - httpx.ReadTimeout: timed out\n1 failed, 9 passed in 31s\n"


def test_a_failure_whose_reason_is_a_timeout_is_not_a_catch():
    state, detail = ms.pytest_state(TIMEOUT, 1)
    assert state == "INCONCLUSIVE", (state, detail)
    assert "ReadTimeout" in detail, "the reason stays in the detail"


def test_every_timeout_kind_is_inconclusive():
    for reason in ("httpx.ConnectTimeout: x", "httpx.TimeoutException: x", "TimeoutError: x", "httpx.ReadTimeout: x"):
        assert ms.pytest_state(f"FAILED t.py::test_a - {reason}\n", 1)[0] == "INCONCLUSIVE", reason


def test_a_failure_for_another_reason_still_catches_beside_a_timeout():
    out = TIMEOUT + "FAILED tests/test_x.py::test_real - assert 403 == 200\n"
    state, detail = ms.pytest_state(out, 1)
    assert state == "caught" and "test_real" in detail, (state, detail)
    assert "test_slow" not in detail.split("(")[0], "the timed-out test is not the evidence"
