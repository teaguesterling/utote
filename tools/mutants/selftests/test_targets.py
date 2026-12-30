"""Each mutant runs the test file that should catch it, and only if that run misses does the whole suite run, so a narrow target can
never invent a survivor. Each parallel worker gets its own port."""
import os, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/mutants"))
import mutant_support, mutant_targets   # both are new: these tests fail until they exist


def test_a_hit_by_the_target_does_not_run_the_whole_suite():
    calls = []
    result, via = mutant_support.narrow_then_full(lambda: calls.append("narrow") or ("caught", "t"), lambda: calls.append("full") or ("caught", "f"))
    assert calls == ["narrow"] and result == ("caught", "t") and via == "targeted"


def test_a_miss_by_the_target_runs_the_whole_suite_and_its_answer_stands():
    calls = []
    result, via = mutant_support.narrow_then_full(lambda: calls.append("narrow") or ("SURVIVED", ""), lambda: calls.append("full") or ("caught", "elsewhere"))
    assert calls == ["narrow", "full"] and result == ("caught", "elsewhere") and via == "full after a miss"
    result, via = mutant_support.narrow_then_full(lambda: ("SURVIVED", ""), lambda: ("SURVIVED", ""))
    assert result[0] == "SURVIVED", "a mutant that nothing catches is still reported"


def test_an_entry_with_no_target_runs_the_whole_suite():
    calls = []
    result, via = mutant_support.narrow_then_full(None, lambda: calls.append("full") or ("caught", "f"))
    assert calls == ["full"] and via == "full"


def test_a_timeout_in_the_narrow_run_is_not_swallowed():
    def hang():
        raise mutant_support.TimedOut("no result")
    try:
        mutant_support.narrow_then_full(hang, lambda: ("caught", "f"))
    except mutant_support.TimedOut:
        return
    raise AssertionError("the whole suite answered for a run that timed out")


def test_workers_get_distinct_ports():
    ports = mutant_support.ports(18900, 4)
    assert len(set(ports)) == 4 and ports[0] == 18900


def names_before(path, marker):
    """The mutant names of a runner, read from its source: importing a runner would run it."""
    source = (ROOT / path).read_text()
    return source[:source.index(marker)]


def test_every_target_names_a_real_mutant_and_a_real_file():
    expect = {"ADAPTER": ("tools/mutants/adapter_mutants.py", "def judge("), "CLIENTS": ("tools/mutants/mutants_clients.py", "def e2e_run("),
              "CONFORMANCE": ("tools/mutants/mutants.py", "def run("), "DAEMON": ("tools/mutants/daemon_mutants.py", "def main(")}
    for table, (path, marker) in expect.items():
        scope = {"__file__": str(ROOT / path)}
        exec(names_before(path, marker), scope)
        known = {m[0] for key in ("MUTANTS", "ADAPTER", "UNLOCK", "V2", "SHIM", "SQL", "EXTENSION", "ELSEWHERE") for m in scope.get(key, [])}
        targets = getattr(mutant_targets, table)
        assert targets, f"{table} has no targets"
        assert set(targets) <= known, f"{table}: not a mutant: {sorted(set(targets) - known)[:5]}"
        for name, files in targets.items():
            for f in files:
                assert f.startswith("--test-name-pattern=") or (ROOT / f).is_file(), f"{table}: {name} targets {f}, which is not a file"


def titles(path):
    """The titles of a node test file, read from its source. What a template puts in (`${format}: ...`) stays as it is written."""
    return [re.sub(r"\\(.)", r"\1", m[2]) for m in re.finditer(r"""\btest\((['"`])((?:\\.|(?!\1).)*)\1""", path.read_text())]


def alternatives(pattern):
    """The parts of a pattern between the | that are in no bracket."""
    parts, depth = [""], 0
    for c in pattern:
        depth += (c == "(") - (c == ")")
        if c == "|" and depth == 0:
            parts.append("")
        else:
            parts[-1] += c
    return parts


def dead_patterns(targets, root=ROOT):
    """Each part of a --test-name-pattern that matches no title of its files."""
    dead = []
    for name, files in targets.items():
        known = [t for f in files if not f.startswith("--") for t in titles(root / f)]
        for f in files:
            if f.startswith("--test-name-pattern="):
                dead += [f"{name}: {part}" for part in alternatives(f.split("=", 1)[1]) if not any(re.search(part, t) for t in known)]
    return dead


def test_every_name_pattern_matches_a_test():
    """A pattern that matches nothing runs nothing, so the whole suite judges the mutant, and a suite that is red for another reason "catches" it."""
    patterns = [f for files in mutant_targets.CLIENTS.values() for f in files if f.startswith("--")]
    assert len(patterns) > 20, "no patterns were read"
    for table in ("ADAPTER", "CLIENTS"):
        assert dead_patterns(getattr(mutant_targets, table)) == []


def test_a_renamed_test_leaves_a_dead_pattern(tmp_path):
    (tmp_path / "a.test.mjs").write_text("test('a new name', async () => {});\nfor (const f of F) test(`${f}: it\\'s the old ring|x`, () => {});\n// the old name\n")
    find = lambda pattern: dead_patterns({"m": [f"--test-name-pattern={pattern}", "a.test.mjs"]}, tmp_path)
    assert find("a.new.name|the.(old|new)|it.s.the") == []
    assert find("a.new.name|the.old.name") == ["m: the.old.name"], "one dead part is a dead pattern, and a comment is no title"


def test_run_adapter_runs_only_the_files_it_is_given(tmp_path):
    env = {**os.environ, "DS_ADAPTER_PORT": "18930", "ADAPTER_TESTS": "clients/utote.js/test/pin.test.mjs"}
    done = subprocess.run(["bash", str(ROOT / "clients/utote.js/test/run_adapter.sh")], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    count = int(re.search(r"^# tests (\d+)", done.stdout, re.M).group(1))
    assert done.returncode == 0 and 0 < count < 100, f"{count} tests ran: the whole suite has 332"
