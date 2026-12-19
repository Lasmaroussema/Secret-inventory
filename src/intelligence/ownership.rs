//! Ownership resolution.
//!
//! Confirmed ownership comes from explicit sources: ownership tags, Kubernetes
//! labels and annotations, or mappings in `ssi.yaml`. Ownership derived from
//! context (the organization that owns a repository, for example) is reported as
//! inferred so that nobody mistakes a guess for an assignment.

use std::collections::BTreeMap;

use crate::intelligence::environment::CompiledMappings;
use crate::models::OwnerStatus;

pub struct Hints<'a> {
    pub location: &'a str,
    pub resource_id: &'a str,
    pub namespace: Option<&'a str>,
    pub tags: &'a BTreeMap<String, String>,
    /// Tag keys that name an owning team, in priority order.
    pub tag_keys: &'a [&'a str],
    /// Owner suggested by the provider context (repository organization, namespace).
    pub inferred_owner: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub owner: Option<String>,
    pub status: OwnerStatus,
    pub source: Option<String>,
}

impl Resolution {
    fn confirmed(owner: String, source: String) -> Self {
        Resolution {
            owner: Some(owner),
            status: OwnerStatus::Confirmed,
            source: Some(source),
        }
    }

    fn inferred(owner: String, source: String) -> Self {
        Resolution {
            owner: Some(owner),
            status: OwnerStatus::Inferred,
            source: Some(source),
        }
    }

    pub fn none() -> Self {
        Resolution {
            owner: None,
            status: OwnerStatus::None,
            source: None,
        }
    }
}

pub fn resolve(mappings: &CompiledMappings, hints: &Hints) -> Resolution {
    // 1. Explicit user-defined ownership.
    for (rules, value, source) in [
        (
            &mappings.by_namespace,
            hints.namespace,
            "config:by_namespace",
        ),
        (
            &mappings.by_resource,
            Some(hints.resource_id),
            "config:by_resource",
        ),
        (&mappings.by_path, Some(hints.location), "config:by_path"),
    ] {
        if let Some(value) = value {
            if let Some(owner) = rules
                .iter()
                .find(|(matcher, _)| matcher.is_match(value))
                .map(|(_, owner)| owner)
            {
                return Resolution::confirmed(owner.clone(), source.to_string());
            }
        }
    }

    // 2. Ownership tags, labels and annotations (case-insensitive key match).
    for key in hints.tag_keys {
        let wanted = key.to_ascii_lowercase();
        for (name, value) in hints.tags {
            if name.to_ascii_lowercase() == wanted && !value.trim().is_empty() {
                return Resolution::confirmed(value.trim().to_string(), format!("tag:{name}"));
            }
        }
    }

    // 3. Contextual inference.
    if let Some(owner) = hints
        .inferred_owner
        .map(str::trim)
        .filter(|owner| !owner.is_empty())
    {
        return Resolution::inferred(owner.to_string(), "inferred:provider-context".to_string());
    }

    Resolution::none()
}

/// Combine the ownership of every occurrence into one credential-level value.
/// Different confirmed owners on different copies is a conflict, not a majority vote.
pub fn combine(resolutions: &[Resolution]) -> Resolution {
    let mut confirmed: Vec<&str> = Vec::new();
    let mut inferred: Vec<&str> = Vec::new();
    let mut confirmed_source = None;
    let mut inferred_source = None;
    for resolution in resolutions {
        let Some(owner) = resolution
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|owner| !owner.is_empty())
        else {
            continue;
        };
        match resolution.status {
            OwnerStatus::Confirmed => {
                if !confirmed.contains(&owner) {
                    confirmed.push(owner);
                }
                confirmed_source = confirmed_source.or_else(|| resolution.source.clone());
            }
            OwnerStatus::Inferred => {
                if !inferred.contains(&owner) {
                    inferred.push(owner);
                }
                inferred_source = inferred_source.or_else(|| resolution.source.clone());
            }
            _ => {}
        }
    }
    if confirmed.len() == 1 {
        return Resolution::confirmed(
            confirmed[0].to_string(),
            confirmed_source.unwrap_or_default(),
        );
    }
    if confirmed.len() > 1 {
        return Resolution {
            owner: Some(confirmed.join(", ")),
            status: OwnerStatus::Conflicting,
            source: confirmed_source,
        };
    }
    if let Some(owner) = inferred.first() {
        return Resolution::inferred(owner.to_string(), inferred_source.unwrap_or_default());
    }
    Resolution::none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mappings;

    fn mappings(yaml: &str) -> CompiledMappings {
        let mappings: Mappings = serde_yaml::from_str(yaml).unwrap();
        CompiledMappings::compile(&mappings).unwrap()
    }

    fn hints<'a>(
        resource_id: &'a str,
        tags: &'a BTreeMap<String, String>,
        inferred: Option<&'a str>,
    ) -> Hints<'a> {
        Hints {
            location: resource_id,
            resource_id,
            namespace: None,
            tags,
            tag_keys: &["owner", "team"],
            inferred_owner: inferred,
        }
    }

    #[test]
    fn tags_are_confirmed_ownership() {
        let mut tags = BTreeMap::new();
        tags.insert("Team".to_string(), "payments".to_string());
        let resolution = resolve(&mappings(""), &hints("prod/db", &tags, Some("acme")));
        assert_eq!(resolution.status, OwnerStatus::Confirmed);
        assert_eq!(resolution.owner.as_deref(), Some("payments"));
        assert_eq!(resolution.source.as_deref(), Some("tag:Team"));
    }

    #[test]
    fn context_is_only_inferred() {
        let tags = BTreeMap::new();
        let resolution = resolve(
            &mappings(""),
            &hints("acme/payments-api", &tags, Some("acme")),
        );
        assert_eq!(resolution.status, OwnerStatus::Inferred);
        assert_eq!(resolution.owner.as_deref(), Some("acme"));
        assert_eq!(
            resolve(&mappings(""), &hints("x", &tags, None)),
            Resolution::none()
        );
    }

    #[test]
    fn explicit_mapping_wins() {
        let tags = BTreeMap::new();
        let resolution = resolve(
            &mappings("by_resource:\n  'prod/*': platform\n"),
            &hints("prod/db", &tags, None),
        );
        assert_eq!(resolution.status, OwnerStatus::Confirmed);
        assert_eq!(resolution.owner.as_deref(), Some("platform"));
    }

    #[test]
    fn conflicting_confirmed_owners_are_reported() {
        let a = Resolution::confirmed("payments".to_string(), "tag:owner".to_string());
        let b = Resolution::confirmed("platform".to_string(), "tag:owner".to_string());
        let c = Resolution::inferred("acme".to_string(), "x".to_string());
        let combined = combine(&[a.clone(), b.clone(), c.clone()]);
        assert_eq!(combined.status, OwnerStatus::Conflicting);
        assert_eq!(combined.owner.as_deref(), Some("payments, platform"));
        let same = combine(&[a.clone(), a.clone(), c]);
        assert_eq!(same.status, OwnerStatus::Confirmed);
        assert_eq!(same.owner.as_deref(), Some("payments"));
        assert_eq!(
            combine(&[Resolution::none(), Resolution::none()]),
            Resolution::none()
        );
    }
}
