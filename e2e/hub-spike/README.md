# Hub spike (throwaway measurement)

This is the code for the hub spike of 2026-11-04. It is a measurement, not a test suite, and no gate runs it.

It is kept because the iPhone release gate needs the same cells again. Do not build on it.

- `server.py` serves the three sites by Host header. Set `SPIKE_PORT` to change the port (default 18795).
- `app.html` is the app page. It attacks the hub. `embed.html` is the hub frame. `fake.html` and `top.html` are the lookalike and the top-level page.
- `run.py` drives Playwright over each engine and configuration, and writes `out/<variant>-<config>.json`.
- `summ.py` prints a summary of `out/`.
- `out/` holds the raw JSON from the 2026-11-04 run. The logs were not kept.

Run from this directory, with the repo's virtual environment:

```
../../.venv/bin/python run.py <variant> <config>
../../.venv/bin/python summ.py <config>
```

`<variant>` is one of `firefox_tcp`, `chromium`, `chromium_part`, `chromium_part_3pcb`, `firefox` and `webkit`. `<config>` is `lh` or `ip`, as in the names of the files in `out/`. `summ.py` reads all six variants for one config, so run `run.py` for each variant first.

All data in it is fake.
