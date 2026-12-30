"""Tests of tools/clean_check.py. Run: python -m pytest tools/test_clean_check.py. Fake tokens are built at run time, so no token-shaped string is committed."""
import pathlib, subprocess, sys

CHECK = pathlib.Path(__file__).resolve().parent / "clean_check.py"


def run(*args):
    return subprocess.run([sys.executable, "-I", str(CHECK), *args], capture_output=True, text=True)


def tree(tmp_path, name="README.md", text="hello\n"):
    root = tmp_path / "export"
    root.mkdir()
    (root / name).write_text(text)
    deny = tmp_path / "deny.txt"
    deny.write_text("zzz-never-matches\n")
    return root, deny


def test_clean_tree_passes(tmp_path):
    root, deny = tree(tmp_path)
    assert run("--root", str(root), "--deny", str(deny)).returncode == 0


def test_secret_tokens_fail_and_name_path_line(tmp_path):
    fakes = {"github": "ghp_" + "a" * 36, "sk": "sk-" + "b" * 30, "aws": "AKIA" + "C" * 16,
             "pem": "-----BEGIN " + "RSA PRIVATE KEY-----", "jwk": '{"kty":"EC","d":"' + "e" * 43 + '"}'}
    for kind, fake in fakes.items():
        (tmp_path / kind).mkdir()
        root, deny = tree(tmp_path / kind, text=f"line one\n{fake}\n")
        out = run("--root", str(root), "--deny", str(deny))
        assert out.returncode == 1, kind
        assert "README.md:2: secret token" in out.stdout, kind
        assert fake not in out.stdout, kind  # the check names the place, never the value


def test_uv_lock_and_license_are_scanned(tmp_path):
    for name in ("uv.lock", "LICENSE"):
        d = tmp_path / name
        d.mkdir()
        root, deny = tree(d, name=name, text="x\n" + "ghp_" + "a" * 36 + "\n")
        assert run("--root", str(root), "--deny", str(deny)).returncode == 1, name


def test_root_without_deny_fails(tmp_path):
    root, _ = tree(tmp_path)
    out = run("--root", str(root))
    assert out.returncode == 2 and "--root needs --deny" in out.stderr


def test_missing_and_bad_deny_exit_2_without_traceback(tmp_path):
    root, deny = tree(tmp_path)
    bad = tmp_path / "bad.txt"
    bad.write_text("(unclosed\n")
    for path in (tmp_path / "absent.txt", bad):
        out = run("--root", str(root), "--deny", str(path))
        assert out.returncode == 2 and "Traceback" not in out.stderr and len(out.stderr.strip().splitlines()) == 1, out.stderr
