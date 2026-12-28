use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::core::detection::Detector;
use crate::error::Result;
use crate::models::{Link, RawOccurrence};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub metadata: bool,
    pub values: bool,
    pub validity: bool,
    pub permissions: bool,
    pub dependencies: bool,
}

#[derive(Clone, Debug, Default)]
pub struct AuthInfo {
    pub identity: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub action: String,
    pub outcome: String,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Discovery {
    pub occurrences: Vec<RawOccurrence>,
    pub links: Vec<Link>,
    pub notes: Vec<String>,
    pub audit: Vec<AuditEvent>,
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

pub struct ScanContext<'a> {
    pub detector: &'a Detector,
    pub now: DateTime<Utc>,
    pub max_resources: usize,
}

#[async_trait]
pub trait Connector: Send + Sync {
    async fn authenticate(&self) -> Result<AuthInfo>;

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery>;
}
