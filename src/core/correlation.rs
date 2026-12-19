//! Correlation and aggregation: the occurrences of one scan grouped by logical
//! credential, with credential-level attributes derived from all copies.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use crate::intelligence::ownership::{self, Resolution};
use crate::intelligence::{expiration, validity, RotationPolicy};
use crate::models::common::{Environment, OccurrenceKind};
use crate::models::{Credential, CredentialDependency, CredentialView, Occurrence, RiskSummary};
use crate::util::short_fingerprint;

/// Group occurrences by credential and derive the credential-level view.
pub fn build_views(
    credentials: &[Credential],
    occurrences: Vec<Occurrence>,
    dependencies: &[CredentialDependency],
    rotation: &RotationPolicy,
    now: DateTime<Utc>,
) -> Vec<CredentialView> {
    let mut grouped: std::collections::BTreeMap<String, Vec<Occurrence>> =
        std::collections::BTreeMap::new();
    for occurrence in occurrences {
        grouped
            .entry(occurrence.credential_id.clone())
            .or_default()
            .push(occurrence);
    }
    let mut dependency_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for dependency in dependencies {
        *dependency_counts
            .entry(dependency.credential_id.clone())
            .or_default() += 1;
    }
    credentials
        .iter()
        .filter_map(|credential| {
            grouped.remove(&credential.id).map(|occurrences| {
                view_of(
                    credential.clone(),
                    occurrences,
                    &dependency_counts,
                    rotation,
                    now,
                )
            })
        })
        .collect()
}

fn view_of(
    credential: Credential,
    mut occurrences: Vec<Occurrence>,
    dependency_counts: &std::collections::BTreeMap<String, usize>,
    rotation: &RotationPolicy,
    now: DateTime<Utc>,
) -> CredentialView {
    let mut providers = BTreeSet::new();
    let mut storage_kinds = BTreeSet::new();
    let mut environments = BTreeSet::new();
    let mut ownerships = Vec::new();
    let mut validities = Vec::new();
    let mut expiries = Vec::new();
    let mut deadlines = Vec::new();

    for occurrence in &mut occurrences {
        // Recompute the rotation with the policy in effect for this evaluation.
        let outcome = expiration::evaluate(
            rotation,
            occurrence.credential_type,
            occurrence.environment,
            expiration::Dates {
                last_rotated_at: occurrence.last_rotated_at,
                created_at: occurrence.created_at,
                modified_at: occurrence.modified_at,
                interval_days: occurrence.rotation_interval_days,
            },
            occurrence.kind == OccurrenceKind::Encrypted,
            now,
        );
        occurrence.rotation_due_at = outcome.due_at;
        occurrence.rotation_status = outcome.status;
        providers.insert(occurrence.provider.clone());
        storage_kinds.insert(occurrence.storage_kind.clone());
        environments.insert(occurrence.environment);
        ownerships.push(Resolution {
            owner: occurrence.owner.clone(),
            status: occurrence.owner_status,
            source: occurrence.owner_source.clone(),
        });
        validities.push((occurrence.validity, occurrence.validity_basis));
        expiries.extend(occurrence.expires_at);
        deadlines.extend(outcome.due_at);
    }

    let owner = ownership::combine(&ownerships);
    let (validity, validity_basis) = validity::merge(validities);
    let dependency_count = dependency_counts.get(&credential.id).copied().unwrap_or(0);
    CredentialView {
        fingerprint_short: short_fingerprint(&credential.fingerprint, 12),
        credential,
        occurrence_count: occurrences.len(),
        providers: providers.into_iter().collect(),
        storage_kinds: storage_kinds.into_iter().collect(),
        primary_environment: environments
            .iter()
            .copied()
            .max_by_key(|value| value.rank())
            .unwrap_or(Environment::Unknown),
        environments: {
            let mut values: Vec<Environment> = environments.iter().copied().collect();
            values.sort_by_key(|value| std::cmp::Reverse(value.rank()));
            values
        },
        owner: owner.owner,
        owner_status: owner.status,
        validity,
        validity_basis,
        expires_at: expiries.into_iter().min(),
        rotation_due_at: deadlines.into_iter().min(),
        rotation_status: expiration::worst(
            occurrences
                .iter()
                .map(|occurrence| occurrence.rotation_status),
        ),
        dependency_count,
        risk: RiskSummary::default(),
        occurrences,
    }
}
