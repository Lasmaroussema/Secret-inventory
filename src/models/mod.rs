//! Domain model shared by every layer.

pub mod common;
pub mod inventory;
pub mod scan;

pub use common::{
    Confidence, CredentialType, Environment, IdentityBasis, OccurrenceKind, OwnerStatus, RiskLevel,
    RotationStatus, Severity, Validity, ValidityBasis,
};
pub use inventory::{
    Credential, CredentialView, Dependency, Evidence, Link, LinkTarget, NewOccurrence, Occurrence,
    PermissionStatement, Permissions, RawOccurrence, RiskSummary,
};
pub use scan::{
    Audit, AuditLogEntry, CredentialDependency, Finding, Scan, ScanStatus, Source, SourceRun,
    SourceRunStatus,
};
