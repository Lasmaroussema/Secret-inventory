//! Expiration and rotation.
//!
//! Two independent timestamps are tracked: `expires_at` (when a credential stops
//! working) and `rotation_due_at` (when the organization wants it replaced). A
//! perfectly valid credential can have an overdue rotation.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::models::common::{CredentialType, Environment, RotationStatus};

/// Organization-defined rotation deadlines.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RotationPolicy {
    /// A rotation is `due_soon` this many days before its deadline.
    pub warn_before_days: u32,
    /// Maximum age of any credential without a more specific rule.
    pub default_max_age_days: u32,
    /// Maximum age per credential type (`password`, `aws_access_key`, ...).
    pub by_type: BTreeMap<String, u32>,
    /// Maximum age per environment; overrides the type rule when both exist.
    pub by_environment: BTreeMap<String, u32>,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        let mut by_type = BTreeMap::new();
        for (name, days) in [
            (CredentialType::AwsAccessKey, 90),
            (CredentialType::AwsSecretKey, 90),
            (CredentialType::ServiceAccountToken, 90),
            (CredentialType::Jwt, 30),
            (CredentialType::PrivateKey, 365),
            (CredentialType::ApiKey, 365),
            (CredentialType::Token, 90),
            (CredentialType::ConnectionString, 180),
            (CredentialType::Password, 90),
            (CredentialType::GenericSecret, 180),
        ] {
            by_type.insert(name.as_str().to_string(), days);
        }
        RotationPolicy {
            warn_before_days: 14,
            default_max_age_days: 180,
            by_type,
            by_environment: BTreeMap::new(),
        }
    }
}

impl RotationPolicy {
    /// Maximum age for a credential. The environment rule is the stricter
    /// organization-wide rule and wins over the type default.
    pub fn max_age(
        &self,
        credential_type: CredentialType,
        environment: Environment,
    ) -> Option<u32> {
        self.by_environment
            .get(environment.as_str())
            .or_else(|| self.by_type.get(credential_type.as_str()))
            .copied()
            .or(Some(self.default_max_age_days))
            .filter(|days| *days > 0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub due_at: Option<DateTime<Utc>>,
    pub status: RotationStatus,
    /// How the deadline was derived, recorded as evidence.
    pub basis: Option<String>,
    /// The deadline counts from the modification time of the containing
    /// resource, which is an estimate rather than a reported rotation.
    pub estimated: bool,
}

/// Timestamps known about one occurrence of a credential.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dates {
    /// Last rotation reported by the provider.
    pub last_rotated_at: Option<DateTime<Utc>>,
    /// Creation of the credential or of the resource that holds it.
    pub created_at: Option<DateTime<Utc>>,
    /// Last change of the containing resource, such as a file's modification
    /// time. The value was written at or before that moment, so it is the most
    /// recent time the credential can have changed: a deadline counted from it
    /// reports `overdue` only when the credential certainly is.
    pub modified_at: Option<DateTime<Utc>>,
    /// Provider-defined rotation interval (for example an AWS rotation rule).
    pub interval_days: Option<u32>,
}

/// Derive the rotation deadline and status.
///
/// The anchor is the last reported rotation, else the creation time, else the
/// modification time of the resource. `interval_days` takes precedence over the
/// policy.
pub fn evaluate(
    policy: &RotationPolicy,
    credential_type: CredentialType,
    environment: Environment,
    dates: Dates,
    not_applicable: bool,
    now: DateTime<Utc>,
) -> Outcome {
    let unknown = Outcome {
        due_at: None,
        status: RotationStatus::Unknown,
        basis: None,
        estimated: false,
    };
    if not_applicable {
        return Outcome {
            due_at: None,
            status: RotationStatus::NotApplicable,
            basis: None,
            estimated: false,
        };
    }
    let (anchor, anchor_name, estimated) =
        match (dates.last_rotated_at, dates.created_at, dates.modified_at) {
            (Some(anchor), _, _) => (anchor, "last rotation", false),
            (None, Some(anchor), _) => (anchor, "creation", false),
            (None, None, Some(anchor)) => (anchor, "resource modification", true),
            (None, None, None) => return unknown,
        };
    let Some(days) = dates
        .interval_days
        .or_else(|| policy.max_age(credential_type, environment))
    else {
        return unknown;
    };
    let due_at = anchor + Duration::days(i64::from(days));
    let basis = format!(
        "{anchor_name} + {days} days ({})",
        if dates.interval_days.is_some() {
            "provider rotation interval"
        } else {
            "rotation policy"
        }
    );
    let status = if due_at <= now {
        RotationStatus::Overdue
    } else if due_at <= now + Duration::days(i64::from(policy.warn_before_days)) {
        RotationStatus::DueSoon
    } else {
        RotationStatus::Current
    };
    Outcome {
        due_at: Some(due_at),
        status,
        basis: Some(basis),
        estimated,
    }
}

/// Most urgent status across the occurrences of one credential.
pub fn worst(values: impl IntoIterator<Item = RotationStatus>) -> RotationStatus {
    use RotationStatus::*;
    values
        .into_iter()
        .fold(NotApplicable, |worst, value| match (worst, value) {
            (Overdue, _) | (_, Overdue) => Overdue,
            (DueSoon, _) | (_, DueSoon) => DueSoon,
            (Unknown, _) | (_, Unknown) => Unknown,
            (Current, _) | (_, Current) => Current,
            _ => NotApplicable,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn environment_rule_overrides_type_default() {
        let mut policy = RotationPolicy::default();
        policy.by_environment.insert("production".to_string(), 60);
        assert_eq!(
            policy.max_age(CredentialType::ApiKey, Environment::Production),
            Some(60)
        );
        assert_eq!(
            policy.max_age(CredentialType::ApiKey, Environment::Staging),
            Some(365)
        );
        policy.by_type.remove("unknown");
        assert_eq!(
            policy.max_age(CredentialType::Unknown, Environment::Staging),
            Some(180)
        );
    }

    #[test]
    fn statuses_follow_the_deadline() {
        let policy = RotationPolicy::default();
        let now = at("2026-06-01T00:00:00Z");
        let created = Some(at("2026-01-01T00:00:00Z"));
        let overdue = evaluate(
            &policy,
            CredentialType::Password,
            Environment::Production,
            Dates {
                created_at: created,
                ..Dates::default()
            },
            false,
            now,
        );
        assert_eq!(overdue.status, RotationStatus::Overdue);
        assert_eq!(overdue.due_at, Some(at("2026-04-01T00:00:00Z")));
        assert_eq!(
            overdue.basis.as_deref(),
            Some("creation + 90 days (rotation policy)")
        );
        assert!(!overdue.estimated);

        let rotated = |at: DateTime<Utc>| Dates {
            last_rotated_at: Some(at),
            created_at: created,
            ..Dates::default()
        };
        let soon = evaluate(
            &policy,
            CredentialType::Password,
            Environment::Production,
            rotated(at("2026-03-10T00:00:00Z")),
            false,
            now,
        );
        assert_eq!(soon.status, RotationStatus::DueSoon);

        let current = evaluate(
            &policy,
            CredentialType::Password,
            Environment::Production,
            rotated(at("2026-05-20T00:00:00Z")),
            false,
            now,
        );
        assert_eq!(current.status, RotationStatus::Current);
    }

    #[test]
    fn modification_time_is_the_last_resort_anchor() {
        let policy = RotationPolicy::default();
        let now = at("2026-06-01T00:00:00Z");
        let modified = Dates {
            modified_at: Some(at("2026-01-01T00:00:00Z")),
            ..Dates::default()
        };
        let outcome = evaluate(
            &policy,
            CredentialType::Password,
            Environment::Production,
            modified,
            false,
            now,
        );
        assert_eq!(outcome.status, RotationStatus::Overdue);
        assert!(
            outcome.estimated,
            "a file's modification time is not a reported rotation"
        );
        assert_eq!(
            outcome.basis.as_deref(),
            Some("resource modification + 90 days (rotation policy)")
        );

        // A reported creation date is preferred over the modification time.
        let both = Dates {
            created_at: Some(at("2026-05-20T00:00:00Z")),
            ..modified
        };
        let outcome = evaluate(
            &policy,
            CredentialType::Password,
            Environment::Production,
            both,
            false,
            now,
        );
        assert_eq!(outcome.status, RotationStatus::Current);
        assert!(!outcome.estimated);
    }

    #[test]
    fn missing_dates_and_encrypted_values_stay_explicit() {
        let policy = RotationPolicy::default();
        let now = at("2026-06-01T00:00:00Z");
        let unknown = evaluate(
            &policy,
            CredentialType::Password,
            Environment::Production,
            Dates::default(),
            false,
            now,
        );
        assert_eq!(unknown.status, RotationStatus::Unknown);
        assert!(unknown.due_at.is_none());
        let not_applicable = evaluate(
            &policy,
            CredentialType::AnsibleVaultSecret,
            Environment::Production,
            Dates::default(),
            true,
            now,
        );
        assert_eq!(not_applicable.status, RotationStatus::NotApplicable);
    }

    #[test]
    fn worst_picks_the_most_urgent() {
        assert_eq!(
            worst([RotationStatus::Current, RotationStatus::Overdue]),
            RotationStatus::Overdue
        );
        assert_eq!(
            worst([RotationStatus::Current, RotationStatus::DueSoon]),
            RotationStatus::DueSoon
        );
        assert_eq!(
            worst([RotationStatus::Current, RotationStatus::Unknown]),
            RotationStatus::Unknown
        );
        assert_eq!(worst([]), RotationStatus::NotApplicable);
    }
}
