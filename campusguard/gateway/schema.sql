CREATE TABLE IF NOT EXISTS clock (
    id INTEGER PRIMARY KEY CHECK(id=1),
    tick INTEGER NOT NULL
) STRICT;
INSERT OR IGNORE INTO clock VALUES (1, 0);

CREATE TABLE IF NOT EXISTS appliance (
    id INTEGER PRIMARY KEY CHECK(id=1),
    code TEXT NOT NULL,
    key_id TEXT NOT NULL,
    stream_head INTEGER NOT NULL DEFAULT 0,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    generation INTEGER NOT NULL DEFAULT 0,
    hold INTEGER NOT NULL DEFAULT 0 CHECK(hold IN (0,1))
) STRICT;

CREATE TABLE IF NOT EXISTS installed (
    generation INTEGER PRIMARY KEY,
    expected_parent INTEGER NOT NULL,
    body TEXT NOT NULL,
    digest TEXT NOT NULL,
    applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS refusal (
    generation INTEGER PRIMARY KEY,
    digest TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS armed (
    generation INTEGER PRIMARY KEY,
    expected_parent INTEGER NOT NULL,
    activate_at INTEGER NOT NULL,
    body TEXT NOT NULL,
    digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('armed','active','refused','cancelled')),
    created_at INTEGER NOT NULL,
    settled_at INTEGER,
    reason TEXT
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS armed_open ON armed(generation) WHERE state='armed';

CREATE TABLE IF NOT EXISTS directive (
    directive_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('cancel','reschedule')),
    generation INTEGER NOT NULL,
    activate_at INTEGER,
    fingerprint TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK(state IN ('open','settled','refused')),
    created_at INTEGER NOT NULL,
    settled_at INTEGER
) STRICT;

CREATE TABLE IF NOT EXISTS outbox (
    sequence INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    tick INTEGER NOT NULL,
    envelope TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE
) STRICT;
