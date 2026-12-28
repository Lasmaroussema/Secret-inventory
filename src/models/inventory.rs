use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::common::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub attribute: String,
    pub source: String,
    pub observed_at: DateTime<Utc>,
    pub confidence: Confidence,
    pub method: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

impl Evidence {
    pub fn new(
        attribute: impl Into<String>,
        source: impl Into<String>,
        confidence: Confidence,
        method: impl Into<String>,
        observed_at: DateTime<Utc>,
    ) -> Self {
        Evidence {
            attribute: attribute.into(),
            source: source.into(),
            observed_at,
            confidence,
            method: method.into(),
            limitations: Vec::new(),
        }
    }

    pub fn limited(mut self, limitation: impl Into<String>) -> Self {
        self.limitations.push(limitation.into());
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionStatement {
    pub effect: String,
    pub actions: Vec<String>,
    pub resources: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    pub status: PermissionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted: Vec<PermissionStatement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

impl Permissions {
    pub fn not_evaluated(reason: impl Into<String>) -> Self {
        Permissions {
            status: PermissionStatus::NotEvaluated,
            source: None,
            granted: Vec::new(),
            limitations: vec![reason.into()],
        }
    }

    pub fn from_statements(source: impl Into<String>, granted: Vec<PermissionStatement>) -> Self {
        let status = if granted.is_empty() {
            PermissionStatus::NotEvaluated
        } else {
            PermissionStatus::Partial
        };
        Permissions {
            status,
            source: Some(source.into()),
            granted,
            limitations: vec![
                "Only policies found in the scanned state are included; inline and \
                 permission-boundary policies may grant more."
                    .to_string(),
            ],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub confidence: Confidence,
    pub evidence: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkTarget {
    Resource {
        provider: String,
        resource_id: String,
        field: Option<String>,
    },
    File {
        resource_id: String,
        field: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub target: LinkTarget,
    pub dependency: Dependency,
}

#[derive(Clone, Default, Debug)]
pub struct RawOccurrence {
    pub provider: String,
    pub storage_kind: String,
    pub kind: Option<OccurrenceKind>,
    pub resource_type: String,
    pub resource_id: String,
    pub location: String,
    pub field: Option<String>,
    pub secret: Option<Zeroizing<String>>,
    pub credential_type: Option<CredentialType>,
    pub identity_hint: Option<String>,
    pub is_placeholder: bool,
    pub tags: BTreeMap<String, String>,
    pub account: Option<String>,
    pub region: Option<String>,
    pub cluster: Option<String>,
    pub namespace: Option<String>,
    pub inferred_owner: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub last_rotated_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub rotation_interval_days: Option<u32>,
    pub permissions: Option<Permissions>,
    pub metadata: BTreeMap<String, String>,
    pub evidence: Vec<Evidence>,
}

impl RawOccurrence {
    pub fn kind(&self) -> OccurrenceKind {
        self.kind.unwrap_or(OccurrenceKind::Value)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Occurrence {
    pub scan_id: i64,
    pub occ_key: String,
    pub credential_id: String,
    pub kind: OccurrenceKind,
    pub identity_basis: IdentityBasis,
    pub provider: String,
    pub source: String,
    pub storage_kind: String,
    pub resource_type: String,
    pub resource_id: String,
    pub location: String,
    pub field: Option<String>,
    pub credential_type: CredentialType,
    pub identity_hint: Option<String>,
    pub is_placeholder: bool,
    pub environment: Environment,
    pub environment_source: String,
    pub owner: Option<String>,
    pub owner_status: OwnerStatus,
    pub owner_source: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub account: Option<String>,
    pub region: Option<String>,
    pub cluster: Option<String>,
    pub namespace: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub last_rotated_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub rotation_interval_days: Option<u32>,
    pub rotation_due_at: Option<DateTime<Utc>>,
    pub rotation_status: RotationStatus,
    pub validity: Validity,
    pub validity_basis: ValidityBasis,
    pub checked_at: Option<DateTime<Utc>>,
    pub permissions: Option<Permissions>,
    pub metadata: BTreeMap<String, String>,
    pub evidence: Vec<Evidence>,
}

impl Occurrence {
    pub fn describe(&self) -> String {
        match &self.field {
            Some(field) if !field.is_empty() => format!("{} [{}]", self.location, field),
            _ => self.location.clone(),
        }
    }

    pub fn tag(&self, key: &str) -> Option<&str> {
        self.tags.get(key).map(String::as_str)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    pub id: String,
    pub fingerprint: String,
    pub fingerprint_key_id: String,
    pub identity_basis: IdentityBasis,
    pub credential_type: CredentialType,
    pub identity_hint: Option<String>,
    pub first_discovered_at: DateTime<Utc>,
    pub last_discovered_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskSummary {
    pub level: RiskLevel,
    pub score: u32,
    pub findings: BTreeMap<String, usize>,
}

impl RiskSummary {
    pub fn from_findings(severities: &[Severity]) -> Self {
        let mut findings = BTreeMap::new();
        let mut score = 0u32;
        for severity in severities {
            *findings.entry(severity.as_str().to_string()).or_insert(0) += 1;
            score = score.saturating_add(severity.weight());
        }
        score = score.min(100);
        RiskSummary {
            level: RiskLevel::from_score(score),
            score,
            findings,
        }
    }
}

#[derive(Clone, Debug)]
pub struct NewOccurrence {
    pub credential: Credential,
    pub occurrence: Occurrence,
}

#[derive(Clone, Debug, Serialize)]
pub struct CredentialView {
    #[serde(flatten)]
    pub credential: Credential,
    pub fingerprint_short: String,
    pub occurrence_count: usize,
    pub providers: Vec<String>,
    pub storage_kinds: Vec<String>,
    pub environments: Vec<Environment>,
    pub primary_environment: Environment,
    pub owner: Option<String>,
    pub owner_status: OwnerStatus,
    pub validity: Validity,
    pub validity_basis: ValidityBasis,
    pub expires_at: Option<DateTime<Utc>>,
    pub rotation_due_at: Option<DateTime<Utc>>,
    pub rotation_status: RotationStatus,
    pub dependency_count: usize,
    pub risk: RiskSummary,
    pub occurrences: Vec<Occurrence>,
}

impl CredentialView {
    pub fn is_duplicate(&self) -> bool {
        self.credential.identity_basis == IdentityBasis::Value
            && self
                .occurrences
                .iter()
                .filter(|occurrence| !occurrence.is_placeholder)
                .count()
                > 1
    }

    pub fn known_environments(&self) -> usize {
        self.environments
            .iter()
            .filter(|environment| **environment != Environment::Unknown)
            .count()
    }

    pub fn locations(&self) -> Vec<String> {
        self.occurrences.iter().map(Occurrence::describe).collect()
    }
}
