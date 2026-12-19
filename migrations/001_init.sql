-- SSI schema, migration 001.
--
-- Design rules:
--   * No column may hold a secret value. Fingerprints are keyed HMACs.
--   * `occurrences` is append-only: every scan stores its own observations,
--     which is what makes snapshots and drift comparison exact.

CREATE TABLE fingerprint_keys (
    key_id      TEXT PRIMARY KEY,
    created_at  TEXT NOT NULL,
    is_active   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE sources (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE,
    provider     TEXT NOT NULL,
    options_json TEXT NOT NULL DEFAULT '{}',
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE scans (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at         TEXT NOT NULL,
    finished_at        TEXT,
    status             TEXT NOT NULL,
    fingerprint_key_id TEXT NOT NULL REFERENCES fingerprint_keys(key_id),
    requested_json     TEXT NOT NULL,
    occurrence_count   INTEGER NOT NULL DEFAULT 0,
    credential_count   INTEGER NOT NULL DEFAULT 0,
    error              TEXT
);

CREATE TABLE source_runs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_name  TEXT NOT NULL,
    provider     TEXT NOT NULL,
    status       TEXT NOT NULL,
    occurrences  INTEGER NOT NULL DEFAULT 0,
    dependencies INTEGER NOT NULL DEFAULT 0,
    duration_ms  INTEGER NOT NULL DEFAULT 0,
    identity     TEXT,
    error        TEXT,
    notes_json   TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX ix_source_runs_scan ON source_runs(scan_id);

CREATE TABLE credentials (
    id                  TEXT PRIMARY KEY,
    fingerprint         TEXT NOT NULL,
    fingerprint_key_id  TEXT NOT NULL REFERENCES fingerprint_keys(key_id),
    identity_basis      TEXT NOT NULL,
    credential_type     TEXT NOT NULL,
    identity_hint       TEXT,
    first_discovered_at TEXT NOT NULL,
    last_discovered_at  TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_credentials_identity ON credentials(fingerprint_key_id, fingerprint);

CREATE TABLE occurrences (
    scan_id                INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    occ_key                TEXT NOT NULL,
    credential_id          TEXT NOT NULL REFERENCES credentials(id),
    kind                   TEXT NOT NULL,
    identity_basis         TEXT NOT NULL,
    provider               TEXT NOT NULL,
    source                 TEXT NOT NULL,
    storage_kind           TEXT NOT NULL,
    resource_type          TEXT NOT NULL,
    resource_id            TEXT NOT NULL,
    location               TEXT NOT NULL,
    field                  TEXT,
    credential_type        TEXT NOT NULL,
    identity_hint          TEXT,
    is_placeholder         INTEGER NOT NULL DEFAULT 0,
    environment            TEXT NOT NULL,
    environment_source     TEXT NOT NULL,
    owner                  TEXT,
    owner_status           TEXT NOT NULL,
    owner_source           TEXT,
    tags_json              TEXT NOT NULL DEFAULT '{}',
    account                TEXT,
    region                 TEXT,
    cluster                TEXT,
    namespace              TEXT,
    created_at             TEXT,
    modified_at            TEXT,
    last_rotated_at        TEXT,
    expires_at             TEXT,
    rotation_interval_days INTEGER,
    rotation_due_at        TEXT,
    rotation_status        TEXT NOT NULL,
    validity               TEXT NOT NULL,
    validity_basis         TEXT NOT NULL,
    checked_at             TEXT,
    permissions_json       TEXT,
    metadata_json          TEXT NOT NULL DEFAULT '{}',
    evidence_json          TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (scan_id, occ_key)
) WITHOUT ROWID;
CREATE INDEX ix_occurrences_credential ON occurrences(credential_id, scan_id);
CREATE INDEX ix_occurrences_scan_env ON occurrences(scan_id, environment);

CREATE TABLE dependencies (
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL REFERENCES credentials(id),
    occ_key       TEXT NOT NULL,
    kind          TEXT NOT NULL,
    name          TEXT NOT NULL,
    namespace     TEXT,
    detail        TEXT,
    confidence    TEXT NOT NULL,
    evidence      TEXT NOT NULL,
    PRIMARY KEY (scan_id, credential_id, occ_key, kind, name)
) WITHOUT ROWID;

CREATE TABLE audits (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id               INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    policy_path           TEXT NOT NULL,
    policy_sha256         TEXT NOT NULL,
    created_at            TEXT NOT NULL,
    occurrences_evaluated INTEGER NOT NULL,
    credentials_evaluated INTEGER NOT NULL,
    critical              INTEGER NOT NULL,
    high                  INTEGER NOT NULL,
    medium                INTEGER NOT NULL,
    low                   INTEGER NOT NULL,
    info                  INTEGER NOT NULL
);
CREATE INDEX ix_audits_scan ON audits(scan_id);

CREATE TABLE findings (
    id             TEXT NOT NULL,
    audit_id       INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    rule_id        TEXT NOT NULL,
    rule_name      TEXT NOT NULL,
    fingerprint    TEXT NOT NULL,
    severity       TEXT NOT NULL,
    credential_id  TEXT NOT NULL REFERENCES credentials(id),
    occ_key        TEXT,
    environment    TEXT NOT NULL,
    confidence     TEXT NOT NULL,
    explanation    TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    evidence_json  TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (audit_id, fingerprint)
) WITHOUT ROWID;
CREATE INDEX ix_findings_credential ON findings(audit_id, credential_id);

CREATE TABLE audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    scan_id  INTEGER,
    category TEXT NOT NULL,
    action   TEXT NOT NULL,
    outcome  TEXT NOT NULL,
    detail   TEXT
);
