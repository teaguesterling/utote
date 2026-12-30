#!/bin/bash
# S1 gate. The suite must fail against a server with no behaviour, by assertion, in every test.
# It reports the counts and fails if any test passed, errored in setup, or skipped.
cd "$(dirname "$0")/../.." || exit 2
overall=0
for mode in 404 200; do
  port=$((18000 + mode))
  python3 spec/conformance/stub_server.py "$port" "$mode" &
  pid=$!
  sleep 1
  xml=$(mktemp)
  DS_BASE_URL="http://127.0.0.1:$port" DS_ROOT_TOKEN=stub DS_PROVIDER=conf \
    python3 -m pytest spec/conformance -q --no-header -p no:cacheprovider --tb=line --junitxml="$xml" >"$xml.out" 2>&1
  kill "$pid"
  python3 - "$xml" "$mode" <<'PY' || overall=1
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
s = root.find("testsuite") if root.tag != "testsuite" else root
total, failures, errors, skipped = (int(s.get(k)) for k in ("tests", "failures", "errors", "skipped"))
passed = total - failures - errors - skipped
print(f"stub={sys.argv[2]}: total={total} failed={failures} errors={errors} skipped={skipped} passed={passed}")
for case in s.iter("testcase"):
    if case.find("failure") is None:
        state = "ERROR" if case.find("error") is not None else "SKIP" if case.find("skipped") is not None else "PASS"
        print(f"  {state} {case.get('classname')}.{case.get('name')}")
ok = total > 0 and failures == total
print("  GATE", "ok" if ok else "NOT MET")
sys.exit(0 if ok else 1)
PY
done
exit $overall
