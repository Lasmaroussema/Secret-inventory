//! Normalization: turn raw connector output into storable occurrences.
//!
//! This is the only place where plaintext exists after a connector returns. It
//! is fingerprinted (and, on explicit request, verified) and then dropped.
//! Everything the normalizer returns is metadata, enriched with environment,
//! ownership, rotation and validity together with the evidence for each.

use chrono::{DateTime, Utc};

use crate::core::detection::classifier::key_is_secret_like;
use crate::core::fingerprint::{occurrence_key, Fingerprinter};
use crate::intelligence::environment::CompiledMappings;
use crate::intelligence::{environment, expiration, ownership, validity, RotationPolicy};
use crate::models::common::{
    parse_ts, Confidence, CredentialType, IdentityBasis, OccurrenceKind, OwnerStatus, Validity,
    ValidityBasis,
};
use crate::models::{Credential, Evidence, Occurrence, RawOccurrence, Source};
use crate::util::redact;

/// Everything the normalizer needs; shared by all connectors of a scan.
pub struct Normalizer<'a> {
    pub fingerprinter: &'a Fingerprinter,
    pub env_mappings: &'a CompiledMappings,
    pub owner_mappings: &'a CompiledMappings,
    pub environment_tag_keys: &'a [&'a str],
    pub owner_tag_keys: &'a [&'a str],
    pub rotation: &'a RotationPolicy,
    pub now: DateTime<Utc>,
    pub verify: bool,
    pub http: Option<&'a reqwest::Client>,
    pub endpoints: &'a validity::Endpoints,
}

/// A normalized occurrence with its logical credential.
pub struct Normalized {
    pub credential: Credential,
    pub occurrence: Occurrence,
    /// Result of an opt-in network verification, for the audit log.
    pub verification: Option<(Validity, String)>,
}

/// Longest value kept for a tag or metadata entry.
const VALUE_LIMIT: usize = 200;

/// Convert embedded JWT claims into timestamps and make sure no tag or metadata
/// entry carries secret material.
fn sanitize(raw: &mut RawOccurrence) {
    raw.expires_at = raw.expires_at.or_else(|| {
        raw.metadata
            .remove("jwt_exp")
            .and_then(|value| parse_ts(&value))
    });
    raw.created_at = raw.created_at.or_else(|| {
        raw.metadata
            .remove("jwt_iat")
            .and_then(|value| parse_ts(&value))
    });
    for map in [&mut raw.tags, &mut raw.metadata] {
        map.retain(|key, _| !key_is_secret_like(key));
        for value in map.values_mut() {
            if value.chars().count() > VALUE_LIMIT {
                *value = value.chars().take(VALUE_LIMIT).collect();
            }
        }
    }
}

impl Normalizer<'_> {
    /// Normalize one raw occurrence. Returns `None` for entries without a location.
    pub async fn normalize(&self, mut raw: RawOccurrence, source: &Source) -> Option<Normalized> {
        sanitize(&mut raw);
        if raw.resource_id.is_empty() && raw.location.is_empty() {
            return None;
        }
        let provider = raw.provider.clone();
        let credential_type = raw.credential_type.unwrap_or(CredentialType::Unknown);
        let secret = raw.secret.take();
        let mut kind = raw.kind();
        if kind == OccurrenceKind::Value && secret.as_ref().is_none_or(|value| value.is_empty()) {
            kind = OccurrenceKind::Reference;
        }

        // 1. Identity. The value is used here, for the optional verification, and never again.
        let mut verification = None;
        let mut validity = Validity::Unknown;
        let mut validity_basis = ValidityBasis::None;
        let mut validity_method: Option<String> = None;
        let (fingerprint, identity_basis) = match kind {
            OccurrenceKind::Value => {
                let value = secret.as_ref().expect("value kind implies a secret");
                let fingerprint = self.fingerprinter.fingerprint_value(value.as_bytes());
                if self.verify && validity::is_supported(value) {
                    if let Some(http) = self.http {
                        match validity::verify(value, http, self.endpoints).await {
                            Some(result) => {
                                verification = Some((result.validity, result.detail.clone()));
                                validity = result.validity;
                                validity_basis = ValidityBasis::Verified;
                                validity_method = Some(result.method.to_string());
                            }
                            None => {}
                        }
                    }
                }
                (fingerprint, IdentityBasis::Value)
            }
            OccurrenceKind::Reference | OccurrenceKind::Encrypted => {
                let locator = Fingerprinter::resource_locator(
                    &raw.provider,
                    &raw.resource_type,
                    &raw.resource_id,
                    &raw.location,
                    raw.field.as_deref(),
                );
                (
                    self.fingerprinter.fingerprint_resource(&locator),
                    IdentityBasis::Resource,
                )
            }
        };
        // The plaintext value is zeroed here.
        drop(secret);

        if validity_basis == ValidityBasis::None {
            let (validity_from_metadata, basis, method) =
                validity::from_metadata(kind, raw.expires_at, self.now);
            validity = validity_from_metadata;
            validity_basis = basis;
            validity_method = method.map(str::to_string);
        }

        // 2. Environment and ownership.
        let namespace = if raw.provider == "filesystem" {
            None
        } else {
            raw.namespace.clone()
        };
        let (environment, environment_source) = environment::resolve(
            self.env_mappings,
            &environment::Hints {
                location: &raw.location,
                resource_id: &raw.resource_id,
                namespace: namespace.as_deref(),
                cluster: raw.cluster.as_deref(),
                account: raw.account.as_deref(),
                tags: &raw.tags,
                tag_keys: self.environment_tag_keys,
            },
        );
        let owner = ownership::resolve(
            self.owner_mappings,
            &ownership::Hints {
                location: &raw.location,
                resource_id: &raw.resource_id,
                namespace: namespace.as_deref(),
                tags: &raw.tags,
                tag_keys: self.owner_tag_keys,
                inferred_owner: raw.inferred_owner.as_deref(),
            },
        );

        // 3. Rotation deadline.
        let rotation = expiration::evaluate(
            self.rotation,
            credential_type,
            environment,
            expiration::Dates {
                last_rotated_at: raw.last_rotated_at,
                created_at: raw.created_at,
                modified_at: raw.modified_at,
                interval_days: raw.rotation_interval_days,
            },
            kind == OccurrenceKind::Encrypted,
            self.now,
        );

        // 4. Evidence for every derived attribute.
        let mut evidence = raw.evidence.clone();
        if !evidence.iter().any(|item| item.attribute == "identity") {
            evidence.push(
                Evidence::new(
                    "identity",
                    &provider,
                    Confidence::High,
                    format!(
                        "{}:{}",
                        source.provider,
                        if identity_basis == IdentityBasis::Value {
                            "value-fingerprint"
                        } else {
                            "resource-identity"
                        }
                    ),
                    self.now,
                )
                .limited(
                    "The secret value was not available; identity is the resource location and \
                     correlation with other copies is unknown.",
                ),
            );
        }
        let mut environment_evidence = Evidence::new(
            "environment",
            &provider,
            environment::confidence(&environment_source),
            format!("env:{environment_source}"),
            self.now,
        );
        if environment_source.starts_with("heuristic") {
            environment_evidence = environment_evidence.limited(
                "Inferred from naming conventions; confirm it with a tag or an explicit mapping.",
            );
        } else if environment_source == "none" {
            environment_evidence = environment_evidence
                .limited("No environment information was found; the credential stays `unknown`.");
        }
        evidence.push(environment_evidence);
        if owner.owner.is_some() {
            let mut owner_evidence = Evidence::new(
                "owner",
                &provider,
                match owner.status {
                    OwnerStatus::Confirmed => Confidence::High,
                    _ => Confidence::Low,
                },
                format!("owner:{}", owner.source.as_deref().unwrap_or("none")),
                self.now,
            );
            if owner.status == OwnerStatus::Inferred {
                owner_evidence = owner_evidence.limited(
                    "Inferred from provider context; this is not an explicit ownership assignment.",
                );
            }
            evidence.push(owner_evidence);
        }
        if let Some(due_at) = rotation.due_at {
            let mut rotation_evidence = Evidence::new(
                "rotation",
                &provider,
                if rotation.estimated {
                    Confidence::Medium
                } else {
                    Confidence::High
                },
                format!(
                    "rotation:{}; due {}",
                    rotation.basis.as_deref().unwrap_or("rotation policy"),
                    crate::models::common::ts(&due_at)
                ),
                self.now,
            );
            if rotation.estimated {
                rotation_evidence = rotation_evidence.limited(
                    "No rotation or creation date is known; the deadline counts from the last change \
                     of the file or resource, so it is an estimate.",
                );
            }
            evidence.push(rotation_evidence);
        }
        if validity_basis != ValidityBasis::None {
            let mut validity_evidence = Evidence::new(
                "validity",
                &provider,
                Confidence::High,
                format!(
                    "validity:{}",
                    validity_method.as_deref().unwrap_or("unknown")
                ),
                self.now,
            );
            if validity_basis == ValidityBasis::Metadata {
                validity_evidence = validity_evidence.limited(
                    "Derived from expiry metadata, not from a verification against the provider.",
                );
            }
            evidence.push(validity_evidence);
        }

        let credential_id = self.fingerprinter.credential_id(&fingerprint);
        let occurrence = Occurrence {
            scan_id: 0,
            occ_key: occurrence_key(
                &raw.provider,
                &raw.resource_type,
                &raw.resource_id,
                &raw.location,
                raw.field.as_deref(),
            ),
            credential_id: credential_id.clone(),
            kind,
            identity_basis,
            provider,
            source: source.name.clone(),
            storage_kind: raw.storage_kind,
            resource_type: raw.resource_type,
            resource_id: raw.resource_id,
            location: raw.location,
            field: raw.field,
            credential_type,
            identity_hint: raw.identity_hint.map(|hint| redact(&hint)),
            is_placeholder: raw.is_placeholder,
            environment,
            environment_source,
            owner: owner.owner,
            owner_status: owner.status,
            owner_source: owner.source,
            tags: raw.tags,
            account: raw.account,
            region: raw.region,
            cluster: raw.cluster,
            namespace,
            created_at: raw.created_at,
            modified_at: raw.modified_at,
            last_rotated_at: raw.last_rotated_at,
            expires_at: raw.expires_at,
            rotation_interval_days: raw.rotation_interval_days,
            rotation_due_at: rotation.due_at,
            rotation_status: rotation.status,
            validity,
            validity_basis,
            checked_at: if validity_basis == ValidityBasis::Verified {
                Some(self.now)
            } else {
                None
            },
            permissions: raw.permissions,
            metadata: raw.metadata,
            evidence,
        };
        let credential = Credential {
            id: credential_id,
            fingerprint,
            fingerprint_key_id: self.fingerprinter.key_id().to_string(),
            identity_basis,
            credential_type,
            identity_hint: occurrence.identity_hint.clone(),
            first_discovered_at: self.now,
            last_discovered_at: self.now,
        };
        Some(Normalized {
            credential,
            occurrence,
            verification,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mappings;
    use crate::core::fingerprint::load_or_create;
    use std::collections::BTreeMap;
    use zeroize::Zeroizing;

    fn normalizer<'a>(
        fingerprinter: &'a Fingerprinter,
        mappings: &'a CompiledMappings,
        tag_keys: &'a [&'a str],
        rotation: &'a RotationPolicy,
        endpoints: &'a validity::Endpoints,
        now: DateTime<Utc>,
    ) -> Normalizer<'a> {
        Normalizer {
            fingerprinter,
            env_mappings: mappings,
            owner_mappings: mappings,
            environment_tag_keys: tag_keys,
            // Distinct from the environment keys, as in the default configuration.
            owner_tag_keys: &["owner", "team"],
            rotation,
            now,
            verify: false,
            http: None,
            endpoints,
        }
    }

    fn source() -> Source {
        Source {
            id: None,
            name: "infra".to_string(),
            provider: "filesystem".to_string(),
            options: BTreeMap::new(),
            enabled: true,
            origin: "cli".to_string(),
            created_at: None,
        }
    }

    #[tokio::test]
    async fn values_are_fingerprinted_and_never_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (fingerprinter, _) = load_or_create(dir.path()).unwrap();
        let mappings = CompiledMappings::compile(&Mappings::default()).unwrap();
        let tag_keys = ["environment"];
        let rotation = RotationPolicy::default();
        let endpoints = validity::Endpoints::default();
        let now = crate::models::common::parse_ts("2026-06-01T00:00:00Z").unwrap();
        let normalizer = normalizer(
            &fingerprinter,
            &mappings,
            &tag_keys,
            &rotation,
            &endpoints,
            now,
        );

        let mut raw = RawOccurrence {
            provider: "filesystem".to_string(),
            storage_kind: "dotenv_file".to_string(),
            resource_type: "dotenv".to_string(),
            resource_id: "prod/.env".to_string(),
            location: "prod/.env:3".to_string(),
            field: Some("DB_PASSWORD".to_string()),
            secret: Some(Zeroizing::new("p@ss-word-1".to_string())),
            credential_type: Some(CredentialType::Password),
            identity_hint: Some("AKIAIOSFODNN7EXAMPLE".to_string()),
            tags: [
                ("environment".to_string(), "production".to_string()),
                ("password".to_string(), "leak".to_string()),
            ]
            .into_iter()
            .collect(),
            metadata: [
                ("jwt_exp".to_string(), "2027-01-01T00:00:00Z".to_string()),
                ("note".to_string(), "x".repeat(300)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        raw.created_at = Some(crate::models::common::parse_ts("2026-01-01T00:00:00Z").unwrap());
        let normalized = normalizer.normalize(raw, &source()).await.unwrap();
        let occurrence = &normalized.occurrence;

        assert_eq!(
            normalized.credential.fingerprint,
            fingerprinter.fingerprint_value(b"p@ss-word-1")
        );
        assert_eq!(occurrence.identity_basis, IdentityBasis::Value);
        assert_eq!(occurrence.kind, OccurrenceKind::Value);
        assert_eq!(
            occurrence.environment,
            crate::models::Environment::Production
        );
        assert_eq!(occurrence.environment_source, "tag:environment");
        assert_eq!(occurrence.owner_status, OwnerStatus::None);
        // Production rule: 90 days from creation.
        assert_eq!(
            occurrence.rotation_status,
            crate::models::RotationStatus::Overdue
        );
        assert_eq!(occurrence.identity_hint.as_deref(), Some("AKIA****MPLE"));
        assert_eq!(
            occurrence
                .expires_at
                .map(|value| crate::models::common::ts(&value))
                .as_deref(),
            Some("2027-01-01T00:00:00Z")
        );
        // A tag named like a secret is dropped rather than persisted.
        assert!(!occurrence.tags.contains_key("password"));
        assert_eq!(occurrence.metadata["note"].chars().count(), VALUE_LIMIT);
        let attributes: Vec<&str> = occurrence
            .evidence
            .iter()
            .map(|item| item.attribute.as_str())
            .collect();
        for attribute in ["identity", "environment", "rotation"] {
            assert!(
                attributes.contains(&attribute),
                "missing evidence for {attribute}: {attributes:?}"
            );
        }
        assert!(!occurrence
            .evidence
            .iter()
            .any(|item| item.attribute == "validity"));
    }

    #[tokio::test]
    async fn metadata_only_occurrences_use_resource_identity() {
        let dir = tempfile::tempdir().unwrap();
        let (fingerprinter, _) = load_or_create(dir.path()).unwrap();
        let mappings = CompiledMappings::compile(&Mappings::default()).unwrap();
        let tag_keys = ["env", "owner"];
        let rotation = RotationPolicy::default();
        let endpoints = validity::Endpoints::default();
        let now = crate::models::common::parse_ts("2026-06-01T00:00:00Z").unwrap();
        let normalizer = normalizer(
            &fingerprinter,
            &mappings,
            &tag_keys,
            &rotation,
            &endpoints,
            now,
        );

        let mut other = source();
        other.name = "k8s".to_string();
        other.provider = "kubernetes".to_string();
        let raw = RawOccurrence {
            provider: "kubernetes".to_string(),
            storage_kind: "kubernetes_secret".to_string(),
            resource_type: "Opaque".to_string(),
            resource_id: "prod/db".to_string(),
            location: "api/v1/namespaces/prod/secrets/db".to_string(),
            credential_type: Some(CredentialType::Password),
            kind: Some(OccurrenceKind::Reference),
            namespace: Some("prod".to_string()),
            tags: [("owner".to_string(), "payments".to_string())]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let first = normalizer.normalize(raw.clone(), &other).await.unwrap();
        let second = normalizer.normalize(raw, &other).await.unwrap();
        assert_eq!(
            first.credential.id, second.credential.id,
            "the same resource keeps the same identity"
        );
        assert_eq!(first.occurrence.identity_basis, IdentityBasis::Resource);
        assert_eq!(first.occurrence.kind, OccurrenceKind::Reference);
        assert_eq!(
            first.occurrence.environment,
            crate::models::Environment::Production
        );
        assert_eq!(first.occurrence.environment_source, "heuristic:namespace");
        assert_eq!(first.occurrence.owner.as_deref(), Some("payments"));
        assert_eq!(first.occurrence.owner_status, OwnerStatus::Confirmed);
        assert_eq!(first.occurrence.validity, Validity::Unknown);
        assert!(first.verification.is_none());
    }
}
