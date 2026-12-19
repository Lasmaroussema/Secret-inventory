//! Connector interface shared by every provider integration.
//!
//! A connector discovers *metadata* and, when explicitly enabled, *values*.
//! Values exist only transiently inside [`RawOccurrence::secret`] until the
//! normalizer fingerprints them. Connectors never write to the inventory and
//! never modify the systems they inspect.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::core::detection::Detector;
use crate::error::Result;
use crate::models::{Link, RawOccurrence};

/// What a connector is able to discover. The provider catalog declares these
/// for `ssi providers`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Resource metadata (names, tags, timestamps).
    pub metadata: bool,
    /// Fingerprinting of secret values (opt-in through the source's `read_values`).
    pub values: bool,
    /// Online validity verification (opt-in through `ssi scan --verify`).
    pub validity: bool,
    /// Granted permissions of the identities behind credentials.
    pub permissions: bool,
    /// Workloads and pipelines that consume a credential.
    pub dependencies: bool,
}

/// Result of authentication: a sanitized identity and optional notes.
#[derive(Clone, Debug, Default)]
pub struct AuthInfo {
    /// For example an assumed-role ARN, an API server URL or a login name.
    pub identity: Option<String>,
    pub notes: Vec<String>,
}

/// Sanitized record of one API activity. Never contains secret values.
#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub action: String,
    pub outcome: String,
    pub detail: Option<String>,
}

/// Everything a connector observed during one scan.
#[derive(Clone, Debug, Default)]
pub struct Discovery {
    pub occurrences: Vec<RawOccurrence>,
    pub links: Vec<Link>,
    /// Limitations and skipped scope; never contains secret values.
    pub notes: Vec<String>,
    pub audit: Vec<AuditEvent>,
    /// True when part of the requested scope could not be covered.
    pub partial: bool,
}

impl Discovery {
    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    pub fn event(
        &mut self,
        action: impl Into<String>,
        outcome: impl Into<String>,
        detail: Option<String>,
    ) {
        self.audit.push(AuditEvent {
            action: action.into(),
            outcome: outcome.into(),
            detail,
        });
    }
}

/// Services offered to connectors while a scan runs. Token verification and
/// HTTP are not part of it: only the normalizer talks to providers, and only
/// when `ssi scan --verify` was requested.
pub struct ScanContext<'a> {
    pub detector: &'a Detector,
    pub now: DateTime<Utc>,
    /// Upper bound on resources processed per connector run.
    pub max_resources: usize,
}

#[async_trait]
pub trait Connector: Send + Sync {
    /// Verify configuration and credentials using a read-only call.
    async fn authenticate(&self) -> Result<AuthInfo>;

    /// Discover credentials. Plaintext values may only live in
    /// `RawOccurrence::secret` of the returned occurrences.
    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery>;
}
