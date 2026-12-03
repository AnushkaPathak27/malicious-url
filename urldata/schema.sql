-- Core table: one row per unique (normalized) URL.
-- SQLite for development; the same DDL ports to PostgreSQL with minor type changes
-- (TEXT timestamps -> TIMESTAMPTZ, features TEXT -> JSONB).
CREATE TABLE IF NOT EXISTS urls (
    url_hash         TEXT PRIMARY KEY,      -- sha256 of normalized URL (dedup key)
    url              TEXT NOT NULL,         -- normalized (+ query values stripped for live data)
    domain           TEXT,
    tld              TEXT,
    source           TEXT NOT NULL,         -- kaggle | live | feed:<name>
    first_seen       TEXT NOT NULL,         -- UTC ISO-8601
    last_seen        TEXT NOT NULL,
    times_seen       INTEGER NOT NULL DEFAULT 1,
    label            INTEGER,               -- 0 benign, 1 malicious, NULL unknown
    label_class      TEXT,                  -- benign|phishing|malware|defacement|... (may be NULL)
    label_source     TEXT,                  -- kaggle | feed:<name> | tranco_domain | no_feed_hit | manual
    label_confidence REAL,                  -- 0..1, lets you filter weak labels at export time
    status           TEXT NOT NULL,         -- unverified | verified | weak | rejected
    needs_review     INTEGER NOT NULL DEFAULT 0,
    review_reason    TEXT,
    verified_at      TEXT,
    model_pred       INTEGER,               -- what our model said when the URL was first seen
    model_conf       REAL,
    model_version    TEXT,
    split            TEXT NOT NULL,         -- train | test_frozen | live
    features         TEXT                   -- JSON of lexical features
);
CREATE INDEX IF NOT EXISTS idx_urls_status ON urls(status, source);
CREATE INDEX IF NOT EXISTS idx_urls_split  ON urls(split);

-- Audit trail: every label change is recorded (needed to defend data quality in the report).
CREATE TABLE IF NOT EXISTS label_log (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    url_hash     TEXT NOT NULL,
    ts           TEXT NOT NULL,
    old_label    INTEGER,
    new_label    INTEGER,
    label_source TEXT,
    note         TEXT
);

-- Threat-intel feed contents, kept locally so verification never needs the network.
CREATE TABLE IF NOT EXISTS feed_entries (
    url_hash    TEXT NOT NULL,
    feed        TEXT NOT NULL,
    label_class TEXT,
    fetched_at  TEXT NOT NULL,
    PRIMARY KEY (url_hash, feed)
);

-- Trusted benign domains (Tranco top-N).
CREATE TABLE IF NOT EXISTS benign_domains (
    domain TEXT PRIMARY KEY,
    rank   INTEGER
);
