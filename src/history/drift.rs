//! Snapshot comparison and drift detection.
//!
//! Every scan is an inventory snapshot. `diff` compares two snapshots on the
//! stable identity of occurrences (provider, resource, location, field) and on
//! credential identity (keyed fingerprint), and reports what was added,
//! removed, duplicated or changed between them.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::Serialize;

use crate::core::correlation::build_views;
use crate::error::Result;
use crate::governance::policy::Policy;
use crate::intelligence::RotationPolicy;
use crate::models::{CredentialView, Finding, Occurrence, Scan, ScanStatus};
use crate::storage::repositories;

/// Identity of a snapshot in a report.
#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub id: i64,
    pub started_at: DateTime<Utc>,
    pub status: ScanStatus,
    pub fingerprint_key_id: String,
}

/// A credential attribute that differs between the two snapshots.
#[derive(Clone, Serialize)]
pub struct AttributeChange {
    pub credential_id: String,
    pub credential_type: String,
    pub attribute: String,
    pub before: String,
    pub after: String,
    pub locations: Vec<String>,
}

/// A credential whose number of copies grew.
#[derive(Clone, Serialize)]
pub struct DuplicateChange {
    pub credential_id: String,
    pub credential_type: String,
    pub before: usize,
    pub after: usize,
    pub cross_environment: bool,
    pub environments: Vec<String>,
    pub added_locations: Vec<String>,
}

/// Result of comparing two snapshots.
#[derive(Serialize)]
pub struct DiffReport {
    pub from: Snapshot,
    pub to: Snapshot,
    /// False when the snapshots were fingerprinted with different keys: values
    /// can then not be compared, and only location-level drift is reported.
    pub comparable: bool,
    pub summary: BTreeMap<String, usize>,
    pub added: Vec<Occurrence>,
    pub removed: Vec<Occurrence>,
    pub new_credentials: Vec<String>,
    pub vanished_credentials: Vec<String>,
    pub new_duplicates: Vec<DuplicateChange>,
    pub attribute_changes: Vec<AttributeChange>,
    pub storage_changes: Vec<AttributeChange>,
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
    pub notes: Vec<String>,
}

/// The two most recent usable snapshots, oldest first.
pub fn latest_pair(conn: &Connection) -> Result<Option<(Scan, Scan)>> {
    let scans = repositories::snapshot_scans(conn, 2)?;
    Ok(match scans.as_slice() {
        [to, from, ..] => Some((from.clone(), to.clone())),
        _ => None,
    })
}

fn snapshot(scan: &Scan) -> Snapshot {
    Snapshot {
        id: scan.id,
        started_at: scan.started_at,
        status: scan.status,
        fingerprint_key_id: scan.fingerprint_key_id.clone(),
    }
}

fn live_count(view: &CredentialView) -> usize {
    view.occurrences
        .iter()
        .filter(|occurrence| !occurrence.is_placeholder)
        .count()
}

fn permissions_of(view: &CredentialView) -> BTreeMap<String, String> {
    view.occurrences
        .iter()
        .filter_map(|occurrence| {
            occurrence
                .permissions
                .as_ref()
                .map(|permissions| (occurrence.occ_key.clone(), format!("{permissions:?}")))
        })
        .collect()
}

/// Compare snapshot `from` with snapshot `to`.
pub fn diff(
    conn: &Connection,
    from_scan: &Scan,
    to_scan: &Scan,
    rotation: &RotationPolicy,
    policy: &Policy,
    now: DateTime<Utc>,
) -> Result<DiffReport> {
    if from_scan.id == to_scan.id {
        return Err(crate::error::Error::InvalidInput(
            "choose two different scans to compare".to_string(),
        ));
    }
    let comparable = from_scan.fingerprint_key_id == to_scan.fingerprint_key_id;
    let mut notes = Vec::new();
    if !comparable {
        notes.push(format!(
            "The snapshots use different fingerprint keys ({} and {}), so credential values cannot be compared. \
             Only locations are compared; run a fresh scan to rebuild the inventory with the current key.",
            from_scan.fingerprint_key_id, to_scan.fingerprint_key_id
        ));
    }

    let from_occurrences = repositories::occurrences_for_scan(conn, from_scan.id)?;
    let to_occurrences = repositories::occurrences_for_scan(conn, to_scan.id)?;
    let from_by_key: BTreeMap<&str, &Occurrence> = from_occurrences
        .iter()
        .map(|occurrence| (occurrence.occ_key.as_str(), occurrence))
        .collect();
    let to_by_key: BTreeMap<&str, &Occurrence> = to_occurrences
        .iter()
        .map(|occurrence| (occurrence.occ_key.as_str(), occurrence))
        .collect();

    // ---- locations ----
    let added: Vec<Occurrence> = to_occurrences
        .iter()
        .filter(|occurrence| !from_by_key.contains_key(occurrence.occ_key.as_str()))
        .cloned()
        .collect();
    let removed: Vec<Occurrence> = from_occurrences
        .iter()
        .filter(|occurrence| !to_by_key.contains_key(occurrence.occ_key.as_str()))
        .cloned()
        .collect();

    // ---- credentials ----
    let from_credentials = repositories::credentials_for_scan(conn, from_scan.id)?;
    let to_credentials = repositories::credentials_for_scan(conn, to_scan.id)?;
    let from_dependencies = repositories::dependencies_for_scan(conn, from_scan.id)?;
    let to_dependencies = repositories::dependencies_for_scan(conn, to_scan.id)?;
    // The key indexes above borrow the occurrence lists, so the views get their own copy.
    let from_views = build_views(
        &from_credentials,
        from_occurrences.clone(),
        &from_dependencies,
        rotation,
        now,
    );
    let to_views = build_views(
        &to_credentials,
        to_occurrences.clone(),
        &to_dependencies,
        rotation,
        now,
    );
    let from_index: BTreeMap<String, CredentialView> = from_views
        .into_iter()
        .map(|view| (view.credential.id.clone(), view))
        .collect();
    let to_index: BTreeMap<String, CredentialView> = to_views
        .into_iter()
        .map(|view| (view.credential.id.clone(), view))
        .collect();

    let mut new_credentials: Vec<String> = Vec::new();
    let mut vanished_credentials: Vec<String> = Vec::new();
    let mut new_duplicates = Vec::new();
    let mut attribute_changes = Vec::new();
    let mut storage_changes = Vec::new();

    if comparable {
        for (id, after) in &to_index {
            match from_index.get(id) {
                None => new_credentials.push(id.clone()),
                Some(before) => {
                    compare_credential(
                        before,
                        after,
                        &mut new_duplicates,
                        &mut attribute_changes,
                        policy,
                        &mut storage_changes,
                        &from_occurrences,
                        &to_occurrences,
                    );
                }
            }
        }
        for id in from_index.keys() {
            if !to_index.contains_key(id) {
                vanished_credentials.push(id.clone());
            }
        }
    } else {
        notes.push(
            "Credential-level changes (duplicates, ownership, permissions, findings) are not reported across different fingerprint keys."
                .to_string(),
        );
    }

    // ---- findings ----
    let mut new_findings = Vec::new();
    let mut resolved_findings = Vec::new();
    let from_audit = repositories::latest_audit(conn, from_scan.id)?;
    let to_audit = repositories::latest_audit(conn, to_scan.id)?;
    match (from_audit, to_audit) {
        (Some(from), Some(to)) if comparable => {
            let before: BTreeSet<String> = repositories::findings_for_audit(conn, from.id)?
                .iter()
                .map(Finding::fingerprint)
                .collect();
            let after: BTreeSet<String> = repositories::findings_for_audit(conn, to.id)?
                .iter()
                .map(Finding::fingerprint)
                .collect();
            new_findings = repositories::findings_for_audit(conn, to.id)?
                .into_iter()
                .filter(|finding| !before.contains(&finding.fingerprint()))
                .collect();
            resolved_findings = repositories::findings_for_audit(conn, from.id)?
                .into_iter()
                .filter(|finding| !after.contains(&finding.fingerprint()))
                .collect();
        }
        (None, _) | (_, None) => notes.push(
            "Both snapshots need an audit to compare findings; run `ssi audit --scan <id>` for the missing one."
                .to_string(),
        ),
        _ => {}
    }

    let mut summary = BTreeMap::new();
    summary.insert("added_occurrences".to_string(), added.len());
    summary.insert("removed_occurrences".to_string(), removed.len());
    summary.insert("new_credentials".to_string(), new_credentials.len());
    summary.insert(
        "vanished_credentials".to_string(),
        vanished_credentials.len(),
    );
    summary.insert("new_duplicates".to_string(), new_duplicates.len());
    summary.insert("attribute_changes".to_string(), attribute_changes.len());
    summary.insert("storage_changes".to_string(), storage_changes.len());
    summary.insert("new_findings".to_string(), new_findings.len());
    summary.insert("resolved_findings".to_string(), resolved_findings.len());

    Ok(DiffReport {
        from: snapshot(from_scan),
        to: snapshot(to_scan),
        comparable,
        summary,
        added,
        removed,
        new_credentials,
        vanished_credentials,
        new_duplicates,
        attribute_changes,
        storage_changes,
        new_findings,
        resolved_findings,
        notes,
    })
}

#[allow(clippy::too_many_arguments)]
fn compare_credential(
    before: &CredentialView,
    after: &CredentialView,
    new_duplicates: &mut Vec<DuplicateChange>,
    attribute_changes: &mut Vec<AttributeChange>,
    policy: &Policy,
    storage_changes: &mut Vec<AttributeChange>,
    before_occurrences: &[Occurrence],
    after_occurrences: &[Occurrence],
) {
    let id = &after.credential.id;
    let credential_type = after.credential.credential_type.as_str().to_string();
    let change =
        |attribute: &str, before: String, after: String, view: &CredentialView| AttributeChange {
            credential_id: view.credential.id.clone(),
            credential_type: view.credential.credential_type.as_str().to_string(),
            attribute: attribute.to_string(),
            before,
            after,
            locations: view.locations(),
        };

    let count_before = live_count(before);
    let count_after = live_count(after);
    if count_after > 1 && count_after > count_before {
        let old: BTreeSet<String> = before
            .occurrences
            .iter()
            .map(|occurrence| occurrence.occ_key.clone())
            .collect();
        new_duplicates.push(DuplicateChange {
            credential_id: id.clone(),
            credential_type: credential_type.clone(),
            before: count_before,
            after: count_after,
            cross_environment: after.known_environments() > 1,
            environments: after
                .environments
                .iter()
                .map(|value| value.as_str().to_string())
                .collect(),
            added_locations: after
                .occurrences
                .iter()
                .filter(|occurrence| !old.contains(&occurrence.occ_key))
                .map(|occurrence| occurrence.describe())
                .collect(),
        });
    }

    if before.owner != after.owner {
        attribute_changes.push(change(
            "owner",
            before.owner.clone().unwrap_or_else(|| "(none)".to_string()),
            after.owner.clone().unwrap_or_else(|| "(none)".to_string()),
            after,
        ));
    } else if before.owner_status != after.owner_status {
        attribute_changes.push(change(
            "owner_status",
            before.owner_status.as_str().to_string(),
            after.owner_status.as_str().to_string(),
            after,
        ));
    }
    if before.primary_environment != after.primary_environment {
        attribute_changes.push(change(
            "environment",
            before.primary_environment.as_str().to_string(),
            after.primary_environment.as_str().to_string(),
            after,
        ));
    }
    if before.validity != after.validity {
        attribute_changes.push(change(
            "validity",
            before.validity.as_str().to_string(),
            after.validity.as_str().to_string(),
            after,
        ));
    }
    let permissions_before = permissions_of(before);
    let permissions_after = permissions_of(after);
    if permissions_before != permissions_after {
        attribute_changes.push(change(
            "permissions",
            summary_of(&permissions_before),
            summary_of(&permissions_after),
            after,
        ));
    }

    // Approved-storage status of the locations present in both snapshots.
    for current in after_occurrences
        .iter()
        .filter(|occurrence| occurrence.credential_id == *id)
    {
        let Some(previous) = before_occurrences
            .iter()
            .filter(|occurrence| occurrence.occ_key == current.occ_key)
            .next()
        else {
            continue;
        };
        let was_approved = policy.is_approved(previous.environment, &previous.storage_kind);
        let is_approved = policy.is_approved(current.environment, &current.storage_kind);
        if was_approved != is_approved || previous.storage_kind != current.storage_kind {
            storage_changes.push(AttributeChange {
                credential_id: id.clone(),
                credential_type: credential_type.clone(),
                attribute: "approved_storage".to_string(),
                before: format!(
                    "{} ({})",
                    previous.storage_kind,
                    if was_approved {
                        "approved"
                    } else {
                        "unapproved"
                    }
                ),
                after: format!(
                    "{} ({})",
                    current.storage_kind,
                    if is_approved {
                        "approved"
                    } else {
                        "unapproved"
                    }
                ),
                locations: vec![current.describe()],
            });
        }
    }
}

fn summary_of(permissions: &BTreeMap<String, String>) -> String {
    match permissions.len() {
        0 => "no permission information".to_string(),
        count => format!("{count} occurrence(s) with policy statements"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_copies_do_not_count() {
        let view = CredentialView {
            credential: crate::models::Credential {
                id: "cred_x".to_string(),
                fingerprint: "hmac-sha256:00".to_string(),
                fingerprint_key_id: "k".to_string(),
                identity_basis: crate::models::IdentityBasis::Value,
                credential_type: crate::models::CredentialType::Password,
                identity_hint: None,
                first_discovered_at: Utc::now(),
                last_discovered_at: Utc::now(),
            },
            fingerprint_short: "00".to_string(),
            occurrence_count: 2,
            providers: vec![],
            storage_kinds: vec![],
            environments: vec![],
            primary_environment: crate::models::Environment::Unknown,
            owner: None,
            owner_status: crate::models::OwnerStatus::None,
            validity: crate::models::Validity::Unknown,
            validity_basis: crate::models::ValidityBasis::None,
            expires_at: None,
            rotation_due_at: None,
            rotation_status: crate::models::RotationStatus::Unknown,
            dependency_count: 0,
            risk: Default::default(),
            occurrences: vec![],
        };
        assert_eq!(live_count(&view), 0);
    }
}
