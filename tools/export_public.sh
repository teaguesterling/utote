#!/usr/bin/env bash
# export_public.sh <ref> <out-dir> [deny-file]: build the public tree. git archive <ref> into <out-dir>, delete the paths of
# tools/public_exclude.txt, then run tools/clean_check.py on <out-dir>. Exit non-zero on any finding. Publishes nothing.
# The deny file (personal-detail patterns) is read from the third argument or $UTOTE_PUBLIC_DENY; it is never in git.
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: export_public.sh <ref> <out-dir> [deny-file]" >&2; exit 2; }
ref=$1; out=$2; deny=${3:-${UTOTE_PUBLIC_DENY:-}}
[ -n "$deny" ] && [ -f "$deny" ] || { echo "export_public: a deny file is required (arg 3 or UTOTE_PUBLIC_DENY)" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/.." && pwd)
[ ! -e "$out" ] || [ -z "$(ls -A "$out")" ] || { echo "export_public: $out is not empty" >&2; exit 2; }
mkdir -p "$out"
git -C "$repo" archive "$ref" | tar -x -C "$out"
python3 -I - "$out" "$repo/tools/public_exclude.txt" <<'PY'
import fnmatch, os, sys
out, lst = sys.argv[1:3]
pats = [l.strip() for l in open(lst) if l.strip() and not l.startswith("#")]
for d, _, fs in os.walk(out):
    for f in fs:
        p = os.path.relpath(os.path.join(d, f), out)
        if any(fnmatch.fnmatch(p, q) for q in pats):
            os.remove(os.path.join(d, f))
for d, _, _ in sorted(os.walk(out), key=lambda t: -len(t[0])):
    if not os.listdir(d): os.rmdir(d)
PY
python3 -I "$repo/tools/clean_check.py" --root "$out" --deny "$deny"
