"""A stand-in for a remote SQL server: one DuckDB file behind Quack, locked down. It holds the role MotherDuck would hold.

Run by utotepy.sql_remote, one process per instance, because a Quack session can reach every database its server has.
Usage: python -I servers/utotepy/utotepy/quack_standin.py <database file> <port> <extension directory>, with the token on stdin.
"""
import os, sys, time

import duckdb

path, port, extensions = sys.argv[1:4]
token = sys.stdin.readline().strip()
parent = os.getppid()
con = duckdb.connect(path)
con.execute(f"SET extension_directory='{extensions}'")
con.execute("LOAD quack")
# Client SQL reaches this server, so nothing it can name may stop the server or reach out from it.
# The hook runs on a new connection, so a temporary macro is invisible to it, and the database file is the client's to change.
con.execute("ATTACH ':memory:' AS ds_security")
con.execute("CREATE MACRO ds_security.main.ds_authorize(connection_id, query) AS NOT regexp_matches(lower(query), 'quack_|ds_security|ds_authorize|duckdb_settings')")
con.execute("SET quack_authorization_function='ds_security.main.ds_authorize'")
con.execute("SET memory_limit='4GB'")
con.execute("SET threads=2")
con.execute(f"CALL quack_serve('quack:localhost:{port}', token='{token}')")
con.execute("SET enable_external_access=false")
con.execute("SET autoinstall_known_extensions=false")
con.execute("SET autoload_known_extensions=false")
con.execute("SET lock_configuration=true")
print("ready", flush=True)
while os.getppid() == parent:   # no orphan if the daemon dies by kill -9
    time.sleep(1)
