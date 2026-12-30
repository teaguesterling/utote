# The utote DuckDB extension (planned)

No code yet. A DuckDB extension that attaches a utote store and queries it with SQL, outside any app, with an approach like
`duckdb_mcp`. It connects as a client of any server that follows the spec; sealed data is opened on the machine where DuckDB runs, and
the server never decrypts.

```sql
INSTALL tote; LOAD tote;
ATTACH 'https://store.example/home/kitchen/main' AS kitchen (TYPE tote, KEY_FILE '~/.config/utote/laptop.jwk');
SELECT key, body->>'$.title' AS title FROM kitchen.docs.recipes;
```

The design brief is Part B of the relay design (kept in the private repo).
