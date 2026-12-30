"""Run the daemon. It listens on localhost only, because a proxy adds TLS and identity headers."""
import os
import uvicorn
from .app import create_app

uvicorn.run(create_app(), host="127.0.0.1", port=int(os.environ.get("DS_PORT", "8787")), log_level="warning")
