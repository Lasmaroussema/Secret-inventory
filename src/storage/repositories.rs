//! Typed access to the inventory database. All SQL lives here.
//!
//! Every function takes an open [`Connection`] so callers control transaction
//! boundaries, and every row is mapped back into a model type.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use rusqlite::types::Type;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::error::{Error, Result};
use crate::models::common::{parse_ts, ts};
use crate::models::*;

fn to_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

fn json<T: DeserializeOwned>(row: &Row, column: &str) -> rusqlite::Result<T> {
    let text: String = row.get(column)?;
    serde_json::from_str(&text)
        .map_err(|error| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(error)))
}

fn opt_json<T: DeserializeOwned>(row: &Row, column: &str) -> rusqlite::Result<Option<T>> {
    let text: Option<String> = row.get(column)?;
    match text {
        None => Ok(None),
        Some(text) => serde_json::from_str(&text).map(Some).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(error))
        }),
    }
}

fn stamp(value: &Option<DateTime<Utc>>) -> Option<String> {
    value.as_ref().map(ts)
}

fn opt_ts(row: &Row, column: &str) -> rusqlite::Result<Option<DateTime<Utc>>> {
    let text: Option<String> = row.get(column)?;
    Ok(text.as_deref().and_then(parse_ts))
}

fn ts_value(row: &Row, column: &str) -> rusqlite::Result<DateTime<Utc>> {
    let text: String = row.get(column)?;
    parse_ts(&text).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(0, Type::Text, "invalid timestamp".into())
    })
}

fn enum_value<T>(
    row: &Row,
    column: &str,
    default: T,
    parse: fn(&str) -> Option<T>,
) -> rusqlite::Result<T> {
    let text: String = row.get(column)?;
    Ok(parse(&text).unwrap_or(default))
}

// ---------------------------------------------------------------- fingerprint keys

/// Record a fingerprint key and make it the active one. Returns whether it was new.
pub fn register_key(conn: &Connection, key_id: &str, now: &DateTime<Utc>) -> Result<bool> {
    let created = conn.execute(
        "INSERT OR IGNORE INTO fingerprint_keys (key_id, created_at, is_active) VALUES (?1, ?2, 0)",
        params![key_id, ts(now)],
    )? > 0;
    conn.execute(
        "UPDATE fingerprint_keys SET is_active = CASE WHEN key_id = ?1 THEN 1 ELSE 0 END",
        params![key_id],
    )?;
    Ok(created)
}

pub fn active_key_id(conn: &Connection) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT key_id FROM fingerprint_keys WHERE is_active = 1",
            [],
            |row| row.get(0),
        )
        .optional()?)
}

/// All keys: `(key_id, active, created_at)`, newest first.
pub fn list_keys(conn: &Connection) -> Result<Vec<(String, bool, DateTime<Utc>)>> {
    let mut statement =
        conn.prepare("SELECT key_id, is_active, created_at FROM fingerprint_keys ORDER BY created_at DESC, key_id")?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)? != 0,
            row.get::<_, String>(2)?,
        ))
    })?;
    let mut keys = Vec::new();
    for row in rows {
        let (key_id, active, created_at) = row?;
        keys.push((
            key_id,
            active,
            parse_ts(&created_at).unwrap_or_else(Utc::now),
        ));
    }
    Ok(keys)
}

/// Credentials fingerprinted with a key other than the active one (after a rotation).
pub fn other_key_credential_count(conn: &Connection, active_key_id: &str) -> Result<usize> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM credentials WHERE fingerprint_key_id != ?1",
        params![active_key_id],
        |row| row.get(0),
    )?;
    Ok(count as usize)
}

// ---------------------------------------------------------------------- sources

pub fn upsert_source(conn: &Connection, source: &Source, now: &DateTime<Utc>) -> Result<()> {
    let options = serde_json::to_string(&source.options)?;
    conn.execute(
        "INSERT INTO sources (name, provider, options_json, enabled, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?5)
         ON CONFLICT(name) DO UPDATE SET
            provider = excluded.provider,
            options_json = excluded.options_json,
            enabled = excluded.enabled,
            updated_at = excluded.updated_at",
        params![
            source.name,
            source.provider,
            options,
            source.enabled as i64,
            ts(now)
        ],
    )?;
    Ok(())
}

fn source_from_row(row: &Row) -> rusqlite::Result<Source> {
    Ok(Source {
        id: Some(row.get("id")?),
        name: row.get("name")?,
        provider: row.get("provider")?,
        options: json(row, "options_json")?,
        enabled: row.get::<_, i64>("enabled")? != 0,
        origin: "cli".to_string(),
        created_at: Some(row.get("created_at")?),
    })
}

pub fn list_sources(conn: &Connection) -> Result<Vec<Source>> {
    let mut statement = conn.prepare(
        "SELECT id, name, provider, options_json, enabled, created_at FROM sources ORDER BY name",
    )?;
    let rows = statement.query_map([], source_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub fn get_source(conn: &Connection, name: &str) -> Result<Option<Source>> {
    conn.query_row(
        "SELECT id, name, provider, options_json, enabled, created_at FROM sources WHERE name = ?1",
        params![name],
        source_from_row,
    )
    .optional()
    .map_err(Into::into)
}

pub fn set_source_enabled(
    conn: &Connection,
    name: &str,
    enabled: bool,
    now: &DateTime<Utc>,
) -> Result<bool> {
    let changed = conn.execute(
        "UPDATE sources SET enabled = ?2, updated_at = ?3 WHERE name = ?1",
        params![name, enabled as i64, ts(now)],
    )? > 0;
    Ok(changed)
}

pub fn delete_source(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.execute("DELETE FROM sources WHERE name = ?1", params![name])? > 0)
}

// ----------------------------------------------------------------------- scans

pub fn begin_scan(
    conn: &Connection,
    key_id: &str,
    sources: &[String],
    now: &DateTime<Utc>,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO scans (started_at, status, fingerprint_key_id, requested_json)
         VALUES (?1, 'running', ?2, ?3)",
        params![ts(now), key_id, to_json(&sources)],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn finish_scan(
    conn: &Connection,
    scan_id: i64,
    status: ScanStatus,
    occurrences: usize,
    credentials: usize,
    error: Option<&str>,
    now: &DateTime<Utc>,
) -> Result<()> {
    conn.execute(
        "UPDATE scans SET finished_at = ?2, status = ?3, occurrence_count = ?4, credential_count = ?5, error = ?6
         WHERE id = ?1",
        params![scan_id, ts(now), status.as_str(), occurrences as i64, credentials as i64, error],
    )?;
    Ok(())
}

fn scan_from_row(row: &Row) -> rusqlite::Result<Scan> {
    Ok(Scan {
        id: row.get("id")?,
        started_at: ts_value(row, "started_at")?,
        finished_at: opt_ts(row, "finished_at")?,
        status: enum_value(row, "status", ScanStatus::Failed, ScanStatus::parse)?,
        fingerprint_key_id: row.get("fingerprint_key_id")?,
        sources: json(row, "requested_json")?,
        occurrence_count: row.get::<_, i64>("occurrence_count")? as usize,
        credential_count: row.get::<_, i64>("credential_count")? as usize,
        error: row.get("error")?,
    })
}

pub fn get_scan(conn: &Connection, scan_id: i64) -> Result<Option<Scan>> {
    conn.query_row(
        "SELECT * FROM scans WHERE id = ?1",
        params![scan_id],
        scan_from_row,
    )
    .optional()
    .map_err(Into::into)
}

pub fn require_scan(conn: &Connection, scan_id: i64) -> Result<Scan> {
    get_scan(conn, scan_id)?.ok_or_else(|| Error::NotFound(format!("scan {scan_id}")))
}

/// Newest scans first, whatever their status.
pub fn recent_scans(conn: &Connection, limit: usize) -> Result<Vec<Scan>> {
    let mut statement = conn.prepare("SELECT * FROM scans ORDER BY id DESC LIMIT ?1")?;
    let rows = statement.query_map(params![limit as i64], scan_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Newest scans that hold an inventory snapshot (completed or partial).
pub fn snapshot_scans(conn: &Connection, limit: usize) -> Result<Vec<Scan>> {
    let mut statement = conn.prepare(
        "SELECT * FROM scans WHERE status IN ('completed', 'partial') ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = statement.query_map(params![limit as i64], scan_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub fn insert_source_run(conn: &Connection, run: &SourceRun) -> Result<i64> {
    conn.execute(
        "INSERT INTO source_runs (scan_id, source_name, provider, status, occurrences, dependencies, duration_ms, identity, error, notes_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            run.scan_id,
            run.source_name,
            run.provider,
            run.status.as_str(),
            run.occurrences as i64,
            run.dependencies as i64,
            run.duration_ms as i64,
            run.identity,
            run.error,
            to_json(&run.notes),
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

fn run_from_row(row: &Row) -> rusqlite::Result<SourceRun> {
    Ok(SourceRun {
        id: Some(row.get("id")?),
        scan_id: row.get("scan_id")?,
        source_name: row.get("source_name")?,
        provider: row.get("provider")?,
        status: enum_value(
            row,
            "status",
            SourceRunStatus::Error,
            SourceRunStatus::parse,
        )?,
        occurrences: row.get::<_, i64>("occurrences")? as usize,
        dependencies: row.get::<_, i64>("dependencies")? as usize,
        duration_ms: row.get::<_, i64>("duration_ms")? as u64,
        identity: row.get("identity")?,
        error: row.get("error")?,
        notes: json(row, "notes_json")?,
    })
}

pub fn source_runs(conn: &Connection, scan_id: i64) -> Result<Vec<SourceRun>> {
    let mut statement = conn.prepare("SELECT * FROM source_runs WHERE scan_id = ?1 ORDER BY id")?;
    let rows = statement.query_map(params![scan_id], run_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

// ------------------------------------------------------------------- inventory

const OCCURRENCE_COLUMNS: &str = "scan_id, occ_key, credential_id, kind, identity_basis, provider, source, \
     storage_kind, resource_type, resource_id, location, field, credential_type, identity_hint, \
     is_placeholder, environment, environment_source, owner, owner_status, owner_source, tags_json, \
     account, region, cluster, namespace, created_at, modified_at, last_rotated_at, expires_at, \
     rotation_interval_days, rotation_due_at, rotation_status, validity, validity_basis, checked_at, \
     permissions_json, metadata_json, evidence_json";

const OCCURRENCE_PLACEHOLDERS: &str =
    "(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,\
     ?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36,?37,?38)";

fn occurrence_params(scan_id: i64, o: &Occurrence) -> Vec<Box<dyn rusqlite::ToSql>> {
    vec![
        Box::new(scan_id),
        Box::new(o.occ_key.clone()),
        Box::new(o.credential_id.clone()),
        Box::new(o.kind.as_str().to_string()),
        Box::new(o.identity_basis.as_str().to_string()),
        Box::new(o.provider.clone()),
        Box::new(o.source.clone()),
        Box::new(o.storage_kind.clone()),
        Box::new(o.resource_type.clone()),
        Box::new(o.resource_id.clone()),
        Box::new(o.location.clone()),
        Box::new(o.field.clone()),
        Box::new(o.credential_type.as_str().to_string()),
        Box::new(o.identity_hint.clone()),
        Box::new(o.is_placeholder as i64),
        Box::new(o.environment.as_str().to_string()),
        Box::new(o.environment_source.clone()),
        Box::new(o.owner.clone()),
        Box::new(o.owner_status.as_str().to_string()),
        Box::new(o.owner_source.clone()),
        Box::new(to_json(&o.tags)),
        Box::new(o.account.clone()),
        Box::new(o.region.clone()),
        Box::new(o.cluster.clone()),
        Box::new(o.namespace.clone()),
        Box::new(stamp(&o.created_at)),
        Box::new(stamp(&o.modified_at)),
        Box::new(stamp(&o.last_rotated_at)),
        Box::new(stamp(&o.expires_at)),
        Box::new(o.rotation_interval_days.map(i64::from)),
        Box::new(stamp(&o.rotation_due_at)),
        Box::new(o.rotation_status.as_str().to_string()),
        Box::new(o.validity.as_str().to_string()),
        Box::new(o.validity_basis.as_str().to_string()),
        Box::new(stamp(&o.checked_at)),
        Box::new(o.permissions.as_ref().map(to_json)),
        Box::new(to_json(&o.metadata)),
        Box::new(to_json(&o.evidence)),
    ]
}

/// Store the observations of one connector run. Credentials are upserted (keeping
/// the most specific type and the earliest discovery time); occurrences are
/// append-only per scan.
pub fn store_occurrences(
    conn: &Connection,
    key_id: &str,
    occurrences: &[NewOccurrence],
    now: &DateTime<Utc>,
) -> Result<()> {
    // SSI uses the connection from one thread at a time, so an unchecked transaction is safe here.
    let transaction = conn.unchecked_transaction()?;
    let mut known: HashMap<String, (String, CredentialType)> = HashMap::new();
    {
        let mut statement = transaction.prepare(
            "SELECT id, fingerprint, credential_type FROM credentials WHERE fingerprint_key_id = ?1",
        )?;
        let rows = statement.query_map(params![key_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (id, fingerprint, kind) = row?;
            let credential_type = CredentialType::parse(&kind).unwrap_or(CredentialType::Unknown);
            known.insert(fingerprint, (id, credential_type));
        }
    }
    let now = ts(now);
    for new in occurrences {
        let credential = &new.credential;
        let occurrence = &new.occurrence;
        match known.get(&credential.fingerprint) {
            None => {
                transaction.execute(
                    "INSERT INTO credentials (id, fingerprint, fingerprint_key_id, identity_basis, credential_type, identity_hint, first_discovered_at, last_discovered_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                    params![
                        credential.id,
                        credential.fingerprint,
                        key_id,
                        credential.identity_basis.as_str(),
                        credential.credential_type.as_str(),
                        credential.identity_hint,
                        now
                    ],
                )?;
                known.insert(
                    credential.fingerprint.clone(),
                    (credential.id.clone(), credential.credential_type),
                );
            }
            Some((id, known_type)) => {
                let keep = if credential.credential_type.specificity() > known_type.specificity() {
                    credential.credential_type
                } else {
                    *known_type
                };
                transaction.execute(
                    "UPDATE credentials SET last_discovered_at = ?2, credential_type = ?3,
                        identity_hint = COALESCE(?4, identity_hint) WHERE id = ?1",
                    params![id, now, keep.as_str(), credential.identity_hint],
                )?;
            }
        }
        let values = occurrence_params(occurrence.scan_id, occurrence);
        transaction.execute(
            &format!("INSERT OR REPLACE INTO occurrences ({OCCURRENCE_COLUMNS}) VALUES {OCCURRENCE_PLACEHOLDERS}"),
            rusqlite::params_from_iter(values.iter()),
        )?;
    }
    transaction.commit()?;
    Ok(())
}

fn occurrence_from_row(row: &Row) -> rusqlite::Result<Occurrence> {
    Ok(Occurrence {
        scan_id: row.get("scan_id")?,
        occ_key: row.get("occ_key")?,
        credential_id: row.get("credential_id")?,
        kind: enum_value(row, "kind", OccurrenceKind::Value, OccurrenceKind::parse)?,
        identity_basis: enum_value(
            row,
            "identity_basis",
            IdentityBasis::Value,
            IdentityBasis::parse,
        )?,
        provider: row.get("provider")?,
        source: row.get("source")?,
        storage_kind: row.get("storage_kind")?,
        resource_type: row.get("resource_type")?,
        resource_id: row.get("resource_id")?,
        location: row.get("location")?,
        field: row.get("field")?,
        credential_type: enum_value(
            row,
            "credential_type",
            CredentialType::Unknown,
            CredentialType::parse,
        )?,
        identity_hint: row.get("identity_hint")?,
        is_placeholder: row.get::<_, i64>("is_placeholder")? != 0,
        environment: enum_value(row, "environment", Environment::Unknown, Environment::parse)?,
        environment_source: row.get("environment_source")?,
        owner: row.get("owner")?,
        owner_status: enum_value(row, "owner_status", OwnerStatus::None, OwnerStatus::parse)?,
        owner_source: row.get("owner_source")?,
        tags: json(row, "tags_json")?,
        account: row.get("account")?,
        region: row.get("region")?,
        cluster: row.get("cluster")?,
        namespace: row.get("namespace")?,
        created_at: opt_ts(row, "created_at")?,
        modified_at: opt_ts(row, "modified_at")?,
        last_rotated_at: opt_ts(row, "last_rotated_at")?,
        expires_at: opt_ts(row, "expires_at")?,
        rotation_interval_days: row
            .get::<_, Option<i64>>("rotation_interval_days")?
            .map(|value| value as u32),
        rotation_due_at: opt_ts(row, "rotation_due_at")?,
        rotation_status: enum_value(
            row,
            "rotation_status",
            RotationStatus::Unknown,
            RotationStatus::parse,
        )?,
        validity: enum_value(row, "validity", Validity::Unknown, Validity::parse)?,
        validity_basis: enum_value(
            row,
            "validity_basis",
            ValidityBasis::None,
            ValidityBasis::parse,
        )?,
        checked_at: opt_ts(row, "checked_at")?,
        permissions: opt_json(row, "permissions_json")?,
        metadata: json(row, "metadata_json")?,
        evidence: json(row, "evidence_json")?,
    })
}

pub fn occurrences_for_scan(conn: &Connection, scan_id: i64) -> Result<Vec<Occurrence>> {
    let mut statement = conn
        .prepare("SELECT * FROM occurrences WHERE scan_id = ?1 ORDER BY credential_id, occ_key")?;
    let rows = statement.query_map(params![scan_id], occurrence_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Every observation of a credential across all scans, oldest first.
pub fn occurrences_of_credential(
    conn: &Connection,
    credential_id: &str,
) -> Result<Vec<Occurrence>> {
    let mut statement = conn
        .prepare("SELECT * FROM occurrences WHERE credential_id = ?1 ORDER BY scan_id, occ_key")?;
    let rows = statement.query_map(params![credential_id], occurrence_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

fn credential_from_row(row: &Row) -> rusqlite::Result<Credential> {
    Ok(Credential {
        id: row.get("id")?,
        fingerprint: row.get("fingerprint")?,
        fingerprint_key_id: row.get("fingerprint_key_id")?,
        identity_basis: enum_value(
            row,
            "identity_basis",
            IdentityBasis::Value,
            IdentityBasis::parse,
        )?,
        credential_type: enum_value(
            row,
            "credential_type",
            CredentialType::Unknown,
            CredentialType::parse,
        )?,
        identity_hint: row.get("identity_hint")?,
        first_discovered_at: ts_value(row, "first_discovered_at")?,
        last_discovered_at: ts_value(row, "last_discovered_at")?,
    })
}

/// Credentials present in a scan.
pub fn credentials_for_scan(conn: &Connection, scan_id: i64) -> Result<Vec<Credential>> {
    let mut statement = conn.prepare(
        "SELECT DISTINCT c.* FROM credentials c
         JOIN occurrences o ON o.credential_id = c.id
         WHERE o.scan_id = ?1 ORDER BY c.id",
    )?;
    let rows = statement.query_map(params![scan_id], credential_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Ids of every credential in the database.
pub fn known_credential_ids(conn: &Connection) -> Result<std::collections::HashSet<String>> {
    let mut statement = conn.prepare("SELECT id FROM credentials")?;
    let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
    rows.collect::<rusqlite::Result<std::collections::HashSet<_>>>()
        .map_err(Into::into)
}

pub fn credential_by_id(conn: &Connection, id: &str) -> Result<Option<Credential>> {
    conn.query_row(
        "SELECT * FROM credentials WHERE id = ?1",
        params![id],
        credential_from_row,
    )
    .optional()
    .map_err(Into::into)
}

/// Credentials whose id starts with `prefix`, for convenient `ssi inspect cred-ab12`.
pub fn credentials_by_prefix(conn: &Connection, prefix: &str) -> Result<Vec<Credential>> {
    let pattern = format!("{}%", prefix.to_ascii_lowercase());
    let mut statement = conn.prepare("SELECT * FROM credentials WHERE id LIKE ?1 ORDER BY id")?;
    let rows = statement.query_map(params![pattern], credential_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

// ----------------------------------------------------------------- dependencies

pub fn store_dependencies(conn: &Connection, dependencies: &[CredentialDependency]) -> Result<()> {
    // SSI uses the connection from one thread at a time, so an unchecked transaction is safe here.
    let transaction = conn.unchecked_transaction()?;
    for dependency in dependencies {
        let item = &dependency.dependency;
        transaction.execute(
            "INSERT OR REPLACE INTO dependencies (scan_id, credential_id, occ_key, kind, name, namespace, detail, confidence, evidence)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                dependency.scan_id,
                dependency.credential_id,
                dependency.occ_key,
                item.kind,
                item.name,
                item.namespace,
                item.detail,
                item.confidence.as_str(),
                item.evidence,
            ],
        )?;
    }
    transaction.commit()?;
    Ok(())
}

fn dependency_from_row(row: &Row) -> rusqlite::Result<CredentialDependency> {
    Ok(CredentialDependency {
        scan_id: row.get("scan_id")?,
        credential_id: row.get("credential_id")?,
        occ_key: row.get("occ_key")?,
        dependency: Dependency {
            kind: row.get("kind")?,
            name: row.get("name")?,
            namespace: row.get("namespace")?,
            detail: row.get("detail")?,
            confidence: enum_value(row, "confidence", Confidence::Medium, Confidence::parse)?,
            evidence: row.get("evidence")?,
        },
    })
}

pub fn dependencies_for_scan(conn: &Connection, scan_id: i64) -> Result<Vec<CredentialDependency>> {
    let mut statement = conn.prepare(
        "SELECT * FROM dependencies WHERE scan_id = ?1 ORDER BY credential_id, kind, name",
    )?;
    let rows = statement.query_map(params![scan_id], dependency_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub fn dependencies_of_credential(
    conn: &Connection,
    credential_id: &str,
    scan_id: Option<i64>,
) -> Result<Vec<CredentialDependency>> {
    let mut statement = conn.prepare(
        "SELECT * FROM dependencies WHERE credential_id = ?1 AND (?2 IS NULL OR scan_id = ?2)
         ORDER BY scan_id, kind, name",
    )?;
    let rows = statement.query_map(params![credential_id, scan_id], dependency_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

// ------------------------------------------------------------- audits, findings

pub fn create_audit(conn: &Connection, audit: &Audit) -> Result<i64> {
    conn.execute(
        "INSERT INTO audits (scan_id, policy_path, policy_sha256, created_at, occurrences_evaluated, credentials_evaluated, critical, high, medium, low, info)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            audit.scan_id,
            audit.policy_path,
            audit.policy_sha256,
            ts(&audit.created_at),
            audit.occurrences_evaluated as i64,
            audit.credentials_evaluated as i64,
            audit.critical as i64,
            audit.high as i64,
            audit.medium as i64,
            audit.low as i64,
            audit.info as i64,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn insert_findings(conn: &Connection, audit_id: i64, findings: &[Finding]) -> Result<()> {
    // SSI uses the connection from one thread at a time, so an unchecked transaction is safe here.
    let transaction = conn.unchecked_transaction()?;
    for finding in findings {
        transaction.execute(
            "INSERT OR REPLACE INTO findings (id, audit_id, rule_id, rule_name, fingerprint, severity, credential_id, occ_key, environment, confidence, explanation, recommendation, evidence_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                finding.id,
                audit_id,
                finding.rule_id,
                finding.rule_name,
                finding.fingerprint(),
                finding.severity.as_str(),
                finding.credential_id,
                finding.occ_key,
                finding.environment.as_str(),
                finding.confidence.as_str(),
                finding.explanation,
                finding.recommendation,
                to_json(&finding.evidence),
            ],
        )?;
    }
    transaction.commit()?;
    Ok(())
}

fn audit_from_row(row: &Row) -> rusqlite::Result<Audit> {
    let column = |name: &str| row.get::<_, i64>(name).map(|value| value as usize);
    Ok(Audit {
        id: row.get("id")?,
        scan_id: row.get("scan_id")?,
        policy_path: row.get("policy_path")?,
        policy_sha256: row.get("policy_sha256")?,
        created_at: ts_value(row, "created_at")?,
        occurrences_evaluated: column("occurrences_evaluated")?,
        credentials_evaluated: column("credentials_evaluated")?,
        critical: column("critical")?,
        high: column("high")?,
        medium: column("medium")?,
        low: column("low")?,
        info: column("info")?,
    })
}

pub fn latest_audit(conn: &Connection, scan_id: i64) -> Result<Option<Audit>> {
    conn.query_row(
        "SELECT * FROM audits WHERE scan_id = ?1 ORDER BY id DESC LIMIT 1",
        params![scan_id],
        audit_from_row,
    )
    .optional()
    .map_err(Into::into)
}

fn finding_from_row(row: &Row) -> rusqlite::Result<Finding> {
    Ok(Finding {
        id: row.get("id")?,
        audit_id: row.get("audit_id")?,
        rule_id: row.get("rule_id")?,
        rule_name: row.get("rule_name")?,
        severity: enum_value(row, "severity", Severity::Medium, Severity::parse)?,
        credential_id: row.get("credential_id")?,
        occ_key: row.get("occ_key")?,
        environment: enum_value(row, "environment", Environment::Unknown, Environment::parse)?,
        confidence: enum_value(row, "confidence", Confidence::Medium, Confidence::parse)?,
        explanation: row.get("explanation")?,
        recommendation: row.get("recommendation")?,
        evidence: json(row, "evidence_json")?,
    })
}

pub fn findings_for_audit(conn: &Connection, audit_id: i64) -> Result<Vec<Finding>> {
    let mut statement = conn.prepare(
        "SELECT * FROM findings WHERE audit_id = ?1 ORDER BY severity, rule_id, credential_id, occ_key",
    )?;
    let rows = statement.query_map(params![audit_id], finding_from_row)?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

// ------------------------------------------------------------------- audit log

pub fn add_log(
    conn: &Connection,
    now: &DateTime<Utc>,
    scan_id: Option<i64>,
    category: &str,
    action: &str,
    outcome: &str,
    detail: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO audit_log (ts, scan_id, category, action, outcome, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ts(now), scan_id, category, action, outcome, detail],
    )?;
    Ok(())
}

pub fn audit_log(conn: &Connection, limit: usize) -> Result<Vec<AuditLogEntry>> {
    let mut statement = conn.prepare("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?1")?;
    let rows = statement.query_map(params![limit as i64], |row| {
        Ok(AuditLogEntry {
            id: row.get("id")?,
            ts: ts_value(row, "ts")?,
            scan_id: row.get("scan_id")?,
            category: row.get("category")?,
            action: row.get("action")?,
            outcome: row.get("outcome")?,
            detail: row.get("detail")?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}
