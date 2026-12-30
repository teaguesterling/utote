"""`python -m dsd.mcp_server` runs `python -m utotepy.mcp_server`, unchanged."""
from utotepy.mcp_server import *   # noqa: F401,F403
from utotepy.mcp_server import main

if __name__ == "__main__":
    main()
