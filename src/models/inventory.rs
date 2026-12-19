//! Inventory data model: occurrences, logical credentials and their relationships.
//!
//! A **credential** is the logical secret. An **occurrence** is one physical copy
//! of it in a specific place. One credential has many occurrences; equal HMAC
//! fingerprints prove that two occurrences hold the same value.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::common::*;

/// Provenance of a single attribute value. Every attribute SSI reports carries one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Attribute this evidence supports, for example `environment` or `owner`.
    pub attribute: String,
    /// Connector or subsystem that observed the value.
    pub source: String,
    pub observed_at: DateTime<Utc>,
    pub confidence: Confidence,
    /// How the value was obtained, for example `tag`, `config:by_path`, `heuristic:path`.
    pub method: String,
    /// What this evidence does not prove.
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

/// One Allow/Deny statement attached to an identity that can use a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionStatement {
    pub effect: String,
    pub actions: Vec<String>,
    pub resources: Vec<String>,
}

/// What an identity can do through a credential. SSI distinguishes granted
/// permissions (this struct) from effective permissions and observed usage,
/// which require provider-side evaluation and are reported as limitations.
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

/// A workload, pipeline or resource that consumes a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    /// `workload`, `pipeline`, `helm_release`, `container_service` or `resource`.
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// How the consumer reaches the credential, for example `env DB_PASSWORD (secretKeyRef)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub confidence: Confidence,
    pub evidence: String,
}

/// Address of the occurrence(s) a [`Link`] attaches a dependency to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkTarget {
    /// All occurrences of a resource (optionally restricted to one field).
    Resource {
        provider: String,
        resource_id: String,
        field: Option<String>,
    },
    /// Occurrences of a file (optionally restricted to one field).
    File {
        resource_id: String,
        field: Option<String>,
    },
}

/// A dependency emitted by a connector. Links are resolved against the whole scan
/// after every connector has run, so a Kubernetes manifest in a repository can be
/// attached to the live Secret discovered by the Kubernetes connector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub target: LinkTarget,
    pub dependency: Dependency,
}

/// Raw occurrence produced by a connector before normalization.
///
/// `secret` is transient plaintext: it is fingerprinted by the normalizer and
/// then dropped. It is never written to the database, logs or reports.
#[derive(Clone, Default, Debug)]
pub struct RawOccurrence {
    pub provider: String,
    pub storage_kind: String,
    /// Defaults to [`OccurrenceKind::Value`] when a secret is supplied.
    pub kind: Option<OccurrenceKind>,
    pub resource_type: String,
    pub resource_id: String,
    pub location: String,
    pub field: Option<String>,
    pub secret: Option<Zeroizing<String>>,
    pub credential_type: Option<CredentialType>,
    /// Unredacted identifier (user name, access key id); the normalizer redacts it.
    pub identity_hint: Option<String>,
    pub is_placeholder: bool,
    pub tags: BTreeMap<String, String>,
    pub account: Option<String>,
    pub region: Option<String>,
    pub cluster: Option<String>,
    pub namespace: Option<String>,
    /// Owner suggested by the provider context (repository organization, namespace).
    pub inferred_owner: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub modified_at: Option<DateTime<Utc>>,
    pub last_rotated_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    /// Provider-defined rotation interval, which overrides the policy default.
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

/// Normalized occurrence persisted for one scan. Rows are immutable: every scan
/// appends its own observations, which is what makes historical comparison exact.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Occurrence {
    pub scan_id: i64,
    /// Stable hash of the physical locator (provider, resource, location, field).
    pub occ_key: String,
    pub credential_id: String,
    pub kind: OccurrenceKind,
    pub identity_basis: IdentityBasis,
    pub provider: String,
    /// Name of the registered source that discovered this occurrence.
    pub source: String,
    pub storage_kind: String,
    pub resource_type: String,
    pub resource_id: String,
    pub location: String,
    pub field: Option<String>,
    pub credential_type: CredentialType,
    /// Redacted identifier, for example the first and last characters of an access key id.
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
    /// Kubernetes namespace, or the scan root for filesystem occurrences.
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
    /// Human-readable description of where this occurrence physically lives.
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

/// A logical credential: one secret value (or one resource whose value was not read).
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

/// Risk of a credential derived from its findings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskSummary {
    pub level: RiskLevel,
    pub score: u32,
    /// Number of findings per severity.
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

/// A normalized occurrence together with the logical credential it belongs to,
/// as produced by the normalizer for storage.
#[derive(Clone, Debug)]
pub struct NewOccurrence {
    pub credential: Credential,
    pub occurrence: Occurrence,
}

/// Aggregated view of a credential within one scan.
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

    /// Number of distinct known environments this credential appears in.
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
