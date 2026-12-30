"""The reference server is the utotepy package. `python -m dsd` and `python -m dsd.mcp_server` keep working for one spec minor version,
because scripts, Slurm commands and notes outside this repo call them. They run the same code: a shim, never a copy."""
import os, pathlib, socket, subprocess, sys, tempfile, time, urllib.request


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_python_m_dsd_starts_the_server():
    port, data = free_port(), tempfile.mkdtemp()
    env = {**os.environ, "DS_PORT": str(port), "DS_DATA_DIR": data, "DS_ROOT_TOKEN": "root-for-shim"}
    daemon = subprocess.Popen([sys.executable, "-m", "dsd"], env=env, cwd=tempfile.gettempdir())   # not the repo root: the install must carry it
    try:
        status, deadline = None, time.monotonic() + 120   # a start takes 12 s or more on a loaded machine (measured at load 58)
        while time.monotonic() < deadline:
            assert daemon.poll() is None, "python -m dsd exited"
            try:
                request = urllib.request.Request(f"http://127.0.0.1:{port}/whoami", headers={"Authorization": "Bearer root-for-shim"})
                status = urllib.request.urlopen(request, timeout=2).status
                break
            except OSError:
                time.sleep(0.1)
        assert status == 200
    finally:
        daemon.terminate()
        daemon.wait(10)


def test_python_m_dsd_mcp_server_is_the_utotepy_one():
    import dsd.mcp_server, utotepy.mcp_server
    assert dsd.mcp_server.main is utotepy.mcp_server.main
