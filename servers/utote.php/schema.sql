-- Spike relay schema. Plain SQL that MariaDB 10.6+ and MySQL 8 both run. `php relay.php schema` applies it.
-- Text the server compares (namespaces, collections, keys, hashes) is ASCII or binary, so comparisons are exact and case-sensitive.

CREATE TABLE IF NOT EXISTS namespaces (
  ns VARCHAR(200) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  app VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  schema_v BIGINT NOT NULL,
  manifest MEDIUMTEXT NOT NULL,
  initialized_at VARCHAR(20) NOT NULL,
  seq BIGINT NOT NULL DEFAULT 0,         -- the change-feed counter; its row is the per-namespace write lock
  allow_plain TINYINT(1) NOT NULL DEFAULT 0   -- the account's choice: may the host hold collections it can read? Off by default.
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS docs (
  ns VARCHAR(200) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  collection VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  key_hash BINARY(32) NOT NULL,          -- sha256 of the key: a 1024-byte key is too long for an index
  k VARBINARY(1024) NOT NULL,
  version BIGINT NOT NULL,
  body MEDIUMBLOB NULL,                   -- JSON text as stored; NULL for a tombstone
  deleted TINYINT(1) NOT NULL DEFAULT 0,
  updated_at VARCHAR(20) NOT NULL,
  updated_by VARCHAR(128) NOT NULL,
  seq BIGINT NOT NULL,
  PRIMARY KEY (ns, collection, key_hash),
  KEY feed (ns, collection, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS grants (
  id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
  kind VARCHAR(16) NOT NULL,
  name VARCHAR(128) NOT NULL,
  ns VARCHAR(200) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  rights VARCHAR(200) NOT NULL,           -- JSON list
  origins TEXT NOT NULL,                  -- JSON: a list, or "first-use"
  created VARCHAR(20) NOT NULL,
  expires VARCHAR(20) NULL,
  revoked TINYINT(1) NOT NULL DEFAULT 0,
  jkt CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,
  collections TEXT NULL,                  -- JSON {collection: [rights]}, or NULL for the whole ns (CONTRACT §6). relay.php schema adds it to an older table
  parent VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL   -- the grant whose invite right made this one (CONTRACT §6). Added the same way
  , made_by VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL   -- the admin or manage grant that made this one. Added the same way
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS invites (
  code_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  ns VARCHAR(200) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  rights VARCHAR(200) NOT NULL,
  expires VARCHAR(20) NOT NULL,
  uses_left INT NOT NULL,
  target TEXT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS codes (
  code_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  ns VARCHAR(200) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  rights VARCHAR(200) NOT NULL,
  origin VARCHAR(300) NOT NULL,
  human VARCHAR(128) NOT NULL,
  expires VARCHAR(20) NOT NULL,
  used TINYINT(1) NOT NULL DEFAULT 0,
  jkt CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,
  parent VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,   -- as in grants
  challenge CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL,   -- the PKCE S256 challenge of a connect-page code
  target TEXT NULL                        -- the return URL of a connect-page code, for redirect_uri
  , made_by VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL   -- as in grants
  , grant_days INT NULL                    -- the life of the grant this code makes, or NULL for the default
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Who may use the connect page (CONTRACT §11). The web server checks the password. A row says which namespaces that name administers.
CREATE TABLE IF NOT EXISTS signins (
  login VARBINARY(128) NOT NULL,          -- binary, so a name matches byte for byte
  ns VARCHAR(200) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  PRIMARY KEY (login, ns)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Password tries on the connect page: one row per client address and per sign-in name (CONTRACT §11).
CREATE TABLE IF NOT EXISTS signin_tries (
  subject VARCHAR(70) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  fails INT NOT NULL,
  until_at BIGINT NOT NULL                -- when the count, and a lock, end
) ENGINE=InnoDB;

-- DPoP replay cache (CONTRACT §0: a jti seen in the last 600 s is refused). The primary key makes the check and the insert one step.
CREATE TABLE IF NOT EXISTS dpop_jti (
  jti_hash BINARY(32) PRIMARY KEY,
  seen_at BIGINT NOT NULL,
  KEY seen (seen_at)
) ENGINE=InnoDB;
