//! Inventory statistics for `ssi inventory stats`.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::governance::policy::Policy;
use crate::models::common::{OwnerStatus, RiskLevel, Severity};
use crate::models::{Audit, CredentialView, Occurrence, SourceRun};

/// Distributions and coverage of one snapshot.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Stats {
    pub occurrences: usize,
    pub credentials: usize,
    pub placeholders: usize,
    pub value_correlated: usize,
    pub resource_identity: usize,
    pub duplicates: usize,
    pub cross_environment_duplicates: usize,
    pub by_environment: BTreeMap<String, usize>,
    pub by_provider: BTreeMap<String, usize>,
    pub by_storage_kind: BTreeMap<String, usize>,
    pub by_type: BTreeMap<String, usize>,
    pub validity: BTreeMap<String, usize>,
    pub rotation: BTreeMap<String, usize>,
    pub owners: BTreeMap<String, usize>,
    pub approved_storage: BTreeMap<String, usize>,
    pub risk: BTreeMap<String, usize>,
    pub findings: BTreeMap<String, usize>,
    pub sources: BTreeMap<String, SourceStats>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SourceStats {
    pub status: String,
    pub occurrences: usize,
    pub dependencies: usize,
}

fn count<K: std::string::ToString>(map: &mut BTreeMap<String, usize>, key: K) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}

/// Compute statistics from the views of a snapshot.
pub fn compute(
    views: &[CredentialView],
    occurrences: &[Occurrence],
    audit: Option<&Audit>,
    policy: &Policy,
    runs: &[SourceRun],
) -> Stats {
    let mut stats = Stats::default();
    stats.occurrences = occurrences.len();
    stats.credentials = views.len();
    for run in runs {
        stats.sources.insert(
            run.source_name.clone(),
            SourceStats {
                status: run.status.as_str().to_string(),
                occurrences: run.occurrences,
                dependencies: run.dependencies,
            },
        );
    }
    for view in views {
        match view.credential.identity_basis {
            crate::models::IdentityBasis::Value => stats.value_correlated += 1,
            crate::models::IdentityBasis::Resource => stats.resource_identity += 1,
        }
        if view.is_duplicate() {
            stats.duplicates += 1;
        }
        if view.is_duplicate() && view.known_environments() > 1 {
            stats.cross_environment_duplicates += 1;
        }
        count(&mut stats.by_type, view.credential.credential_type);
        count(&mut stats.validity, view.validity);
        count(&mut stats.rotation, view.rotation_status);
        count(
            &mut stats.owners,
            match view.owner_status {
                OwnerStatus::Confirmed => "confirmed",
                OwnerStatus::Inferred => "inferred",
                OwnerStatus::Conflicting => "conflicting",
                OwnerStatus::None => "none",
            },
        );
        count(
            &mut stats.risk,
            match view.risk.level {
                RiskLevel::None => "none",
                other => other.as_str(),
            },
        );
        for occurrence in &view.occurrences {
            if occurrence.is_placeholder {
                stats.placeholders += 1;
            }
            count(&mut stats.by_environment, occurrence.environment);
            count(&mut stats.by_provider, &occurrence.provider);
            count(&mut stats.by_storage_kind, &occurrence.storage_kind);
            count(
                &mut stats.approved_storage,
                if policy.is_approved(occurrence.environment, &occurrence.storage_kind) {
                    "approved"
                } else {
                    "unapproved"
                },
            );
        }
    }
    if let Some(audit) = audit {
        for severity in Severity::ALL {
            if audit.count(*severity) > 0 {
                stats
                    .findings
                    .insert(severity.as_str().to_string(), audit.count(*severity));
            }
        }
    }
    stats
}

impl Stats {
    /// Percentage of credentials with any ownership information.
    pub fn owner_coverage(&self) -> u32 {
        if self.credentials == 0 {
            return 0;
        }
        let known = self.owners.get("confirmed").copied().unwrap_or(0)
            + self.owners.get("inferred").copied().unwrap_or(0);
        (known * 100 / self.credentials) as u32
    }
}
