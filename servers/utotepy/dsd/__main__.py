"""`python -m dsd` runs `python -m utotepy`, unchanged."""
import runpy

runpy.run_module("utotepy", run_name="__main__", alter_sys=True)
