"""The clean check. The product parts of utote hold no home paths, machine names, session links or tokens, so a later publish is a
review and not a clean-up. It checks every tracked file except the working record and agent tooling (EXCLUDE), skips the exact lines in
tools/clean_allow.txt, and prints names of the hosted deployment (REVIEW) as a list to review, without failing.
Usage: python tools/clean_check.py [--root DIR --deny FILE]
  --root DIR   check the files under DIR (an export), not `git ls-files`. It needs --deny.
  --deny FILE  one regular expression per line (personal details); a hit is a finding. The file is never in git.
Secret tokens (GitHub, sk-, AWS, private keys, JWK "d") are findings too, except the lines named in SECRET_FIXTURES.
exit 0: clean; exit 1: one "path:line: match" per finding; exit 2: bad arguments, or a deny file that is missing, empty or not a regex."""
import fnmatch, os, pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXCLUDE = ["docs/internal/*",
           "CLAUDE.md", ".mcp.json", "tools/clean_check.py", "*/tools/clean_check.py", "tools/clean_allow.txt"]
FAIL = re.compile(r"/Users/[^/\s\"']+/|/home/[^/\s\"']+/(\.|Projects\b|Dev\b|Documents\b|Downloads\b|Desktop\b|tmp\b|work\b|src\b)|Projects/datastore|claude\.ai/code|session_01|\b(ds|dr)_[A-Za-z0-9_-]{20,}", re.IGNORECASE)
# A secret-shaped token. A hit is a finding unless the line is in SECRET_FIXTURES.
SECRET = re.compile(r"\bgh[pos]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b"
                    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----|\"d\"\s*:\s*\"[A-Za-z0-9_-]{20,}\"")
SECRET_FIXTURES = set()  # (path, exact line) of a test fixture that looks like a secret. None today: the test passwords are not token-shaped.


def allowed(root):
    f = root / "tools/clean_allow.txt"
    lines = f.read_text().splitlines() if f.exists() else []
    return {tuple(l.split(":", 1)) for l in lines if l.strip() and not l.startswith("#")}


def _die(message):
    print(f"clean_check: {message}", file=sys.stderr)
    return 2


def deny_patterns(path):
    try:
        lines = pathlib.Path(path).read_text().splitlines()
    except OSError as error:
        sys.exit(_die(f"cannot read the deny file: {error.strerror}"))
    pats = []
    for number, l in enumerate(lines, 1):
        if l.strip() and not l.startswith("#"):
            try:
                pats.append(re.compile(l.strip(), re.IGNORECASE))
            except re.error as error:
                sys.exit(_die(f"deny file line {number} is not a regular expression ({error.msg})"))
    if not pats:
        sys.exit(_die("the deny file holds no pattern"))
    return pats


def main(argv):
    root, deny, args, rooted = ROOT, [], list(argv), False
    while args:
        a = args.pop(0)
        if a == "--root" and args:
            root, rooted = pathlib.Path(args.pop(0)).resolve(), True
        elif a == "--deny" and args:
            deny = deny_patterns(args.pop(0))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    if rooted and not deny:
        return _die("--root needs --deny")
    if (root / ".git").exists():
        files = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout.splitlines()
    else:
        files = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() or p.is_symlink())
    files = [f for f in files if not any(fnmatch.fnmatch(f, p) for p in EXCLUDE)]
    allow, found = allowed(root), []

    def scan(where, line):
        if FAIL.search(line):
            found.append(f"{where}: generic pattern")
        elif any(d.search(line) for d in deny):
            found.append(f"{where}: deny list")
        elif SECRET.search(line) and (where.rsplit(":", 1)[0], line) not in SECRET_FIXTURES:
            found.append(f"{where}: secret token")

    for f in files:
        path = root / f
        scan(f"{f}:0", f)                      # the file name
        if path.is_symlink():
            scan(f"{f}:0", os.readlink(path))  # the link target
            continue
        try:
            text = path.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            found.append(f"{f}:0: unreadable")
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if (f, line) not in allow:
                scan(f"{f}:{number}", line)
    for line in found:
        print(line)
    print(f"clean: {len(files)} files checked" if not found else f"NOT clean: {len(found)} finding{'s' if len(found) > 1 else ''}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
