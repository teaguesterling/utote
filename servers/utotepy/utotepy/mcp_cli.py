"""Entry point of `utotepy-mcp`. It checks the `mcp` extra before it imports the server, so a plain install gets one line, not a traceback."""
import sys

HELP = """usage: utotepy-mcp

The utote MCP server for one agent grant. It speaks MCP on stdio and is a client of the store over HTTP.
Configuration: DS_CONNECTION='ds://<token>@<host>/<provider>/<app>/<instance>' (an environment variable, so the token stays out of `ps`).
Needs the extra: pip install 'utotepy[mcp]'
exit 2: the extra is missing, or the grant or the connection string is refused."""


def main():
    if any(a in ("-h", "--help") for a in sys.argv[1:]):
        print(HELP)
        return
    try:
        from utotepy import mcp_server
    except ImportError as error:
        print(f"utote MCP server: needs the mcp extra ({error.name or error} is missing): pip install 'utotepy[mcp]'", file=sys.stderr)
        sys.exit(2)
    mcp_server.main()
