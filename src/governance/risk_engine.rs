//! Deterministic policy evaluation and risk scoring.
//!
//! `evaluate` turns credentials into findings; it never modifies infrastructure
//! and never has access to secret values. Findings are deduplicated by a stable
//! fingerprint (rule, credential, occurrence) so two audits can be compared.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use crate::governance::policy::Policy;
use crate::intelligence::permissions;
use crate::models::common::{
    ts, Confidence, Environment, IdentityBasis, OccurrenceKind, OwnerStatus, RotationStatus,
    Severity, Validity, ValidityBasis,
};
use crate::models::{CredentialView, Evidence, Finding, Occurrence, RiskSummary};
use crate::util::short_hash;

pub struct RuleDef {
    pub id: &'static str,
    /// Stable name used in policies, reports and SARIF rule ids.
    pub name: &'static str,
    pub title: &'static str,
    pub help: &'static str,
}

/// The rule catalog. Every finding belongs to exactly one of these.
pub const RULES: &[RuleDef] = &[
    RuleDef {
        id: "SSI001",
        name: "unapproved_storage",
        title: "Credential stored in an unapproved location",
        help: "The storage kind is not listed under `approved_storage` for the credential's environment.",
    },
    RuleDef {
        id: "SSI002",
        name: "plaintext_storage",
        title: "Credential stored in plaintext",
        help: "The environment forbids plaintext files (`forbid_plaintext_files`) and this occurrence holds the value in readable form.",
    },
    RuleDef {
        id: "SSI003",
        name: "git_storage",
        title: "Credential stored in a Git repository",
        help: "The environment forbids Git storage (`forbid_git_storage`); the occurrence is inside a Git working tree or in a storage kind listed under `storage_classes.git_storage`.",
    },
    RuleDef {
        id: "SSI004",
        name: "missing_owner",
        title: "Credential without an owner",
        help: "The environment requires an owner (`require_owner`) and no ownership information was found.",
    },
    RuleDef {
        id: "SSI005",
        name: "no_rotation_policy",
        title: "Credential without a rotation or expiration policy",
        help: "The environment requires a policy (`require_expiration_or_rotation_policy`) and neither an expiry nor a rotation deadline could be derived.",
    },
    RuleDef {
        id: "SSI006",
        name: "rotation_overdue",
        title: "Credential rotation is overdue",
        help: "The rotation deadline derived from the rotation policy has passed.",
    },
    RuleDef {
        id: "SSI007",
        name: "obsolete_credential",
        title: "Expired or invalid credential still present",
        help: "The credential is expired (expiry metadata) or invalid (verification) but is still stored in the infrastructure.",
    },
    RuleDef {
        id: "SSI008",
        name: "duplicate_credential",
        title: "Duplicated credential",
        help: "The same secret value exists in more than one place (equal keyed fingerprints).",
    },
    RuleDef {
        id: "SSI009",
        name: "cross_environment_duplicate",
        title: "Credential shared across environments",
        help: "The same secret value exists in more than one environment, which lets a lower environment compromise a higher one.",
    },
    RuleDef {
        id: "SSI010",
        name: "excessive_permissions",
        title: "Credential with excessive permissions",
        help: "Policies attached to the identity grant a full wildcard or an entire sensitive service.",
    },
    RuleDef {
        id: "SSI011",
        name: "unreferenced_secret",
        title: "Secret not referenced by any discovered workload",
        help: "No workload in the namespace references the secret. This is a hint, not proof that the secret is unused.",
    },
    RuleDef {
        id: "SSI012",
        name: "conflicting_ownership",
        title: "Conflicting ownership information",
        help: "Different copies of the credential carry different confirmed owners.",
    },
];

pub const RULE_NAMES: &[&str] = &[
    "unapproved_storage",
    "plaintext_storage",
    "git_storage",
    "missing_owner",
    "no_rotation_policy",
    "rotation_overdue",
    "obsolete_credential",
    "duplicate_credential",
    "cross_environment_duplicate",
    "excessive_permissions",
    "unreferenced_secret",
    "conflicting_ownership",
];

pub fn rule(name: &str) -> &'static RuleDef {
    RULES
        .iter()
        .find(|rule| rule.name == name)
        .expect("rule name is validated")
}

/// Severity used when a policy does not override it.
pub fn default_severity(rule_name: &str, environment: Environment) -> Severity {
    use Severity::*;
    match (rule_name, environment) {
        ("unapproved_storage", Environment::Production) => Critical,
        ("unapproved_storage", Environment::Staging) => High,
        ("unapproved_storage", _) => Medium,
        ("plaintext_storage", Environment::Production) => Critical,
        ("plaintext_storage", _) => High,
        ("git_storage", Environment::Production) => High,
        ("git_storage", Environment::Staging) => Medium,
        ("git_storage", _) => Low,
        ("missing_owner", Environment::Production) => High,
        ("missing_owner", Environment::Staging) => Medium,
        ("missing_owner", _) => Low,
        ("no_rotation_policy", Environment::Production) => High,
        ("no_rotation_policy", _) => Low,
        ("rotation_overdue", _) => High,
        ("obsolete_credential", Environment::Production) => High,
        ("obsolete_credential", _) => Medium,
        ("cross_environment_duplicate", Environment::Production) => High,
        ("cross_environment_duplicate", _) | ("duplicate_credential", _) => Medium,
        ("excessive_permissions", _) => High,
        ("unreferenced_secret", _) => Info,
        ("conflicting_ownership", _) => Medium,
        (other, _) => unreachable!("unknown rule {other}"),
    }
}

struct Draft<'a> {
    rule: &'static RuleDef,
    occurrence: Option<&'a Occurrence>,
    environment: Environment,
    confidence: Confidence,
    explanation: String,
    recommendation: String,
    evidence: Vec<Evidence>,
}

fn list(items: impl IntoIterator<Item = String>) -> String {
    let items: Vec<String> = items.into_iter().collect();
    items.join(", ")
}

fn quote_list(items: &[String]) -> String {
    items
        .iter()
        .map(|item| format!("`{item}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn truncate(items: Vec<String>, limit: usize) -> String {
    let mut shown: Vec<String> = items.iter().take(limit).cloned().collect();
    if items.len() > limit {
        shown.push(format!("and {} more", items.len() - limit));
    }
    list(shown)
}

fn evidence_of(occurrence: &Occurrence, attribute: &str) -> Vec<Evidence> {
    occurrence
        .evidence
        .iter()
        .filter(|evidence| evidence.attribute == attribute)
        .cloned()
        .collect()
}

fn build(
    policy: &Policy,
    policy_sha256: &str,
    view: &CredentialView,
    draft: Draft,
    now: DateTime<Utc>,
) -> Finding {
    let rule_def = draft.rule;
    let fingerprint = format!(
        "{}|{}|{}",
        rule_def.id,
        view.credential.id,
        draft
            .occurrence
            .map(|occurrence| occurrence.occ_key.as_str())
            .unwrap_or("-")
    );
    let mut evidence = vec![Evidence::new(
        "policy",
        "policy-engine",
        Confidence::High,
        format!(
            "policy:{}:{}",
            policy_sha256.chars().take(12).collect::<String>(),
            rule_def.name
        ),
        now,
    )];
    evidence.extend(draft.evidence);
    Finding {
        id: format!("{}-{}", rule_def.id, short_hash(&fingerprint, 8)),
        audit_id: 0,
        rule_id: rule_def.id.to_string(),
        rule_name: rule_def.name.to_string(),
        severity: policy.severity(rule_def.name, draft.environment),
        credential_id: view.credential.id.clone(),
        occ_key: draft
            .occurrence
            .map(|occurrence| occurrence.occ_key.clone()),
        environment: draft.environment,
        confidence: draft.confidence,
        explanation: draft.explanation,
        recommendation: draft.recommendation,
        evidence,
    }
}

/// Evaluate every credential against the policy.
pub fn evaluate(
    policy: &Policy,
    policy_sha256: &str,
    views: &[CredentialView],
    now: DateTime<Utc>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for view in views {
        let live: Vec<&Occurrence> = view
            .occurrences
            .iter()
            .filter(|occurrence| !occurrence.is_placeholder)
            .collect();
        if live.is_empty() {
            continue;
        }
        let environment = view.primary_environment;
        let rules = policy.rules_for(environment);
        let credential = &view.credential;
        let kind = credential.credential_type.as_str();
        let id = credential.id.as_str();
        let locations: Vec<String> = live
            .iter()
            .map(|occurrence| occurrence.describe())
            .collect();

        // ------------------------------------------------ credential-level rules
        match view.owner_status {
            OwnerStatus::None if rules.require_owner => findings.push(build(
                policy,
                policy_sha256,
                view,
                Draft {
                    rule: rule("missing_owner"),
                    occurrence: None,
                    environment,
                    confidence: Confidence::High,
                    explanation: format!(
                        "No owner is assigned to {kind} credential {id} in {environment} ({} location{}).",
                        live.len(),
                        if live.len() == 1 { "" } else { "s" }
                    ),
                    recommendation: "Add an ownership tag (for example `owner` or `team`) to the resource, \
                        or map its path, namespace or resource id under `ownership.mappings` in ssi.yaml."
                        .to_string(),
                    evidence: Vec::new(),
                },
                now,
            )),
            OwnerStatus::Conflicting => findings.push(build(
                policy,
                policy_sha256,
                view,
                Draft {
                    rule: rule("conflicting_ownership"),
                    occurrence: None,
                    environment,
                    confidence: Confidence::High,
                    explanation: format!(
                        "Copies of {kind} credential {id} carry different confirmed owners: {}.",
                        view.owner.clone().unwrap_or_default()
                    ),
                    recommendation: "Agree on a single owning team and align the ownership tags on every copy."
                        .to_string(),
                    evidence: live
                        .iter()
                        .flat_map(|occurrence| evidence_of(occurrence, "owner"))
                        .collect(),
                },
                now,
            )),
            _ => {}
        }

        if rules.require_expiration_or_rotation_policy
            && view.expires_at.is_none()
            && view.rotation_status == RotationStatus::Unknown
        {
            findings.push(build(
                policy,
                policy_sha256,
                view,
                Draft {
                    rule: rule("no_rotation_policy"),
                    occurrence: None,
                    environment,
                    confidence: Confidence::Medium,
                    explanation: format!(
                        "{kind} credential {id} in {environment} has neither an expiration date nor a rotation deadline."
                    ),
                    recommendation: "Enable provider rotation, set a maximum age in the policy \
                        (`rotation_policy.by_type` or `by_environment`), or record an expiry on the resource."
                        .to_string(),
                    evidence: live
                        .iter()
                        .flat_map(|occurrence| evidence_of(occurrence, "rotation"))
                        .collect(),
                },
                now,
            ));
        }

        if view.rotation_status == RotationStatus::Overdue {
            let basis = view.occurrences.iter().find_map(|occurrence| {
                occurrence
                    .evidence
                    .iter()
                    .find(|evidence| evidence.attribute == "rotation")
                    .map(|evidence| (evidence.confidence, evidence.method.clone()))
            });
            findings.push(build(
                policy,
                policy_sha256,
                view,
                Draft {
                    rule: rule("rotation_overdue"),
                    occurrence: None,
                    environment,
                    confidence: basis.as_ref().map(|(confidence, _)| *confidence).unwrap_or(Confidence::Medium),
                    explanation: format!(
                        "Rotation of {kind} credential {id} in {environment} is overdue: the deadline was {}{}.",
                        view.rotation_due_at.map(|value| ts(&value)).unwrap_or_default(),
                        basis
                            .as_ref()
                            .map(|(_, method)| format!(" ({method})"))
                            .unwrap_or_default()
                    ),
                    recommendation: "Rotate the credential at its source, update every consumer listed by \
                        `ssi inspect`, and remove copies that are no longer needed."
                        .to_string(),
                    evidence: live
                        .iter()
                        .flat_map(|occurrence| evidence_of(occurrence, "rotation"))
                        .collect(),
                },
                now,
            ));
        }

        if matches!(view.validity, Validity::Expired | Validity::Invalid)
            && view.validity_basis != ValidityBasis::None
        {
            findings.push(build(
                policy,
                policy_sha256,
                view,
                Draft {
                    rule: rule("obsolete_credential"),
                    occurrence: None,
                    environment,
                    confidence: Confidence::High,
                    explanation: format!(
                        "{kind} credential {id} is {} but is still stored in {} location{}: {}.",
                        view.validity,
                        live.len(),
                        if live.len() == 1 { "" } else { "s" },
                        truncate(locations.clone(), 5)
                    ),
                    recommendation:
                        "Delete the credential from every location. An expired copy is clutter, \
                        and a revoked key can be reactivated."
                            .to_string(),
                    evidence: live
                        .iter()
                        .flat_map(|occurrence| evidence_of(occurrence, "validity"))
                        .collect(),
                },
                now,
            ));
        }

        if credential.identity_basis == IdentityBasis::Value && live.len() > 1 {
            let cross_environment = view.known_environments() > 1;
            let (rule_name, explanation, recommendation) =
                if cross_environment {
                    (
                    "cross_environment_duplicate",
                    format!(
                        "The same {kind} value is used in several environments ({}): {}.",
                        list(view.environments.iter().map(|value| value.as_str().to_string())),
                        truncate(locations.clone(), 5)
                    ),
                    "Give each environment its own credential. A credential shared with a lower \
                        environment exposes the higher one to anyone who can read the lower one."
                        .to_string(),
                )
                } else {
                    (
                        "duplicate_credential",
                        format!(
                            "The same {kind} value exists in {} locations: {}.",
                            live.len(),
                            truncate(locations.clone(), 5)
                        ),
                        "Confirm that every copy is required. If not, remove the extra copies and \
                        rotate the credential, since each copy multiplies its exposure."
                            .to_string(),
                    )
                };
            findings.push(build(
                policy,
                policy_sha256,
                view,
                Draft {
                    rule: rule(rule_name),
                    occurrence: None,
                    environment,
                    confidence: Confidence::High,
                    explanation,
                    recommendation,
                    evidence: live
                        .iter()
                        .map(|occurrence| {
                            occurrence
                                .evidence
                                .iter()
                                .find(|evidence| evidence.attribute == "identity")
                                .cloned()
                        })
                        .flatten()
                        .collect(),
                },
                now,
            ));
        }

        let actions: BTreeSet<String> = live
            .iter()
            .filter_map(|occurrence| occurrence.permissions.as_ref())
            .flat_map(permissions::excessive_actions)
            .collect();
        if !actions.is_empty() {
            findings.push(build(
                policy,
                policy_sha256,
                view,
                Draft {
                    rule: rule("excessive_permissions"),
                    occurrence: None,
                    environment,
                    confidence: Confidence::Medium,
                    explanation: format!(
                        "{kind} credential {id} is granted overly broad permissions: {}.",
                        quote_list(&actions.into_iter().collect::<Vec<_>>())
                    ),
                    recommendation:
                        "Reduce the attached policies to least privilege; wildcards such as \
                        `*` or `iam:*` are rarely needed for a single workload."
                            .to_string(),
                    evidence: live
                        .iter()
                        .flat_map(|occurrence| evidence_of(occurrence, "permissions"))
                        .collect(),
                },
                now,
            ));
        }

        // ------------------------------------------------ occurrence-level rules
        for occurrence in &live {
            let environment = occurrence.environment;
            let rules = policy.rules_for(environment);
            let location = occurrence.describe();
            let env_evidence = evidence_of(occurrence, "environment");

            if rules.require_approved_storage
                && !policy.is_approved(environment, &occurrence.storage_kind)
            {
                let (verdict, approved) = match policy.approved_for(environment) {
                    Some(kinds) if !kinds.is_empty() => (
                        format!("is not an approved location for {environment}"),
                        format!("Approved for {environment}: {}.", quote_list(kinds)),
                    ),
                    _ => (
                        format!("cannot be checked: the policy defines no approved storage for {environment}"),
                        format!("Add an `approved_storage.{environment}` list to the policy."),
                    ),
                };
                findings.push(build(
                    policy,
                    policy_sha256,
                    view,
                    Draft {
                        rule: rule("unapproved_storage"),
                        occurrence: Some(occurrence),
                        environment,
                        confidence: Confidence::High,
                        explanation: format!(
                            "{kind} credential {id} is stored as {} at {location}, which {verdict}.",
                            occurrence.storage_kind
                        ),
                        recommendation: format!(
                            "Move the credential into an approved store and remove this copy, or declare \
                             `{}` as approved for {environment} if this is intentional. {approved}",
                            occurrence.storage_kind
                        ),
                        evidence: env_evidence.clone(),
                    },
                    now,
                ));
            }

            if rules.forbid_plaintext_files
                && occurrence.kind == OccurrenceKind::Value
                && policy
                    .storage_classes
                    .plaintext_files
                    .contains(&occurrence.storage_kind)
            {
                findings.push(build(
                    policy,
                    policy_sha256,
                    view,
                    Draft {
                        rule: rule("plaintext_storage"),
                        occurrence: Some(occurrence),
                        environment,
                        confidence: Confidence::High,
                        explanation: format!(
                            "{kind} credential {id} is stored in readable form as {} at {location}, \
                             and {environment} forbids plaintext files.",
                            occurrence.storage_kind
                        ),
                        recommendation: "Delete the plaintext copy and inject the credential at runtime \
                            from an approved store."
                            .to_string(),
                        evidence: env_evidence,
                    },
                    now,
                ));
            } else if rules.forbid_git_storage
                && (policy
                    .storage_classes
                    .git_storage
                    .contains(&occurrence.storage_kind)
                    || occurrence.tag("in_git") == Some("true"))
            {
                findings.push(build(
                    policy,
                    policy_sha256,
                    view,
                    Draft {
                        rule: rule("git_storage"),
                        occurrence: Some(occurrence),
                        environment,
                        confidence: Confidence::High,
                        explanation: format!(
                            "{kind} credential {id} at {location} is stored in a Git repository, \
                             and {environment} forbids Git storage."
                        ),
                        recommendation:
                            "If the file is tracked, remove it from the repository and \
                            rotate the credential: Git history keeps every committed copy. Keep \
                            only a template with placeholders."
                                .to_string(),
                        evidence: env_evidence,
                    },
                    now,
                ));
            }

            if occurrence.tag("workload_references") == Some("0")
                && occurrence
                    .metadata
                    .get("pod_scan_complete")
                    .map(String::as_str)
                    == Some("true")
            {
                findings.push(build(
                    policy,
                    policy_sha256,
                    view,
                    Draft {
                        rule: rule("unreferenced_secret"),
                        occurrence: Some(occurrence),
                        environment,
                        confidence: Confidence::Low,
                        explanation: format!(
                            "No workload found in namespace {} references {location}.",
                            occurrence.namespace.clone().unwrap_or_default()
                        ),
                        recommendation: "Confirm manually before deleting it: SSI can only see the \
                            workloads it was allowed to list, and external consumers are invisible to it."
                            .to_string(),
                        evidence: Vec::new(),
                    },
                    now,
                ));
            }
        }
    }
    findings
}

/// Whether a finding of `severity` meets a `--fail-on` threshold.
pub fn exceeds(severity: Severity, threshold: Severity) -> bool {
    severity <= threshold
}

/// Attach the aggregated risk to each credential based on its findings.
pub fn apply_risk(views: &mut [CredentialView], findings: &[Finding]) {
    for view in views {
        let severities: Vec<Severity> = findings
            .iter()
            .filter(|finding| finding.credential_id == view.credential.id)
            .map(|finding| finding.severity)
            .collect();
        view.risk = RiskSummary::from_findings(&severities);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governance::policy::parse;
    use crate::models::common::storage_kinds;
    use crate::models::{Credential, Occurrence, RiskLevel};
    use chrono::Duration;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn occurrence(environment: Environment, storage_kind: &str, provider: &str) -> Occurrence {
        let stamp = now();
        Occurrence {
            scan_id: 1,
            occ_key: format!("occ_{provider}_{storage_kind}_{environment}"),
            credential_id: "cred_test".to_string(),
            kind: OccurrenceKind::Value,
            identity_basis: IdentityBasis::Value,
            provider: provider.to_string(),
            source: provider.to_string(),
            storage_kind: storage_kind.to_string(),
            resource_type: "dotenv".to_string(),
            resource_id: ".env".to_string(),
            location: ".env:1".to_string(),
            field: Some("DB_PASSWORD".to_string()),
            credential_type: crate::models::CredentialType::Password,
            identity_hint: None,
            is_placeholder: false,
            environment,
            environment_source: "heuristic:path".to_string(),
            owner: None,
            owner_status: OwnerStatus::None,
            owner_source: None,
            tags: Default::default(),
            account: None,
            region: None,
            cluster: None,
            namespace: None,
            created_at: Some(stamp - Duration::days(400)),
            modified_at: None,
            last_rotated_at: None,
            expires_at: None,
            rotation_interval_days: None,
            rotation_due_at: None,
            rotation_status: RotationStatus::Unknown,
            validity: Validity::Unknown,
            validity_basis: ValidityBasis::None,
            checked_at: None,
            permissions: None,
            metadata: Default::default(),
            evidence: Vec::new(),
        }
    }

    /// A view aggregated the way `core::correlation` does it: the primary
    /// environment is the most sensitive one among the occurrences.
    fn view(occurrences: Vec<Occurrence>) -> CredentialView {
        let stamp = now();
        let mut environments: Vec<Environment> = occurrences
            .iter()
            .map(|occurrence| occurrence.environment)
            .collect();
        environments.sort();
        environments.dedup();
        let primary_environment = environments
            .iter()
            .copied()
            .max_by_key(|environment| environment.rank())
            .unwrap_or(Environment::Unknown);
        let mut providers: Vec<String> = occurrences
            .iter()
            .map(|occurrence| occurrence.provider.clone())
            .collect();
        providers.sort();
        providers.dedup();
        let mut storage_kinds: Vec<String> = occurrences
            .iter()
            .map(|occurrence| occurrence.storage_kind.clone())
            .collect();
        storage_kinds.sort();
        storage_kinds.dedup();
        CredentialView {
            credential: Credential {
                id: "cred_test".to_string(),
                fingerprint: "hmac-sha256:00".to_string(),
                fingerprint_key_id: "k".to_string(),
                identity_basis: IdentityBasis::Value,
                credential_type: crate::models::CredentialType::Password,
                identity_hint: None,
                first_discovered_at: stamp,
                last_discovered_at: stamp,
            },
            fingerprint_short: "00".to_string(),
            occurrence_count: occurrences.len(),
            providers,
            storage_kinds,
            environments,
            primary_environment,
            owner: None,
            owner_status: OwnerStatus::None,
            validity: Validity::Unknown,
            validity_basis: ValidityBasis::None,
            expires_at: None,
            rotation_due_at: None,
            rotation_status: RotationStatus::Unknown,
            dependency_count: 0,
            risk: RiskSummary::default(),
            occurrences,
        }
    }

    fn names(findings: &[Finding]) -> Vec<String> {
        let mut names: Vec<String> = findings
            .iter()
            .map(|finding| finding.rule_name.to_string())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    #[test]
    fn catalog_names_match_the_rules() {
        let from_rules: Vec<&str> = RULES.iter().map(|rule| rule.name).collect();
        assert_eq!(from_rules, RULE_NAMES);
        assert_eq!(rule("unapproved_storage").id, "SSI001");
        assert_eq!(rule("conflicting_ownership").id, "SSI012");
    }

    #[test]
    fn production_dotenv_credential_triggers_the_expected_rules() {
        let policy = parse(crate::governance::policy::DEFAULT_POLICY).unwrap();
        let mut views = vec![view(vec![occurrence(
            Environment::Production,
            storage_kinds::DOTENV_FILE,
            "filesystem",
        )])];
        let findings = evaluate(&policy, "sha", &views, now());
        assert_eq!(
            names(&findings),
            vec![
                "missing_owner",
                "no_rotation_policy",
                "plaintext_storage",
                "unapproved_storage"
            ]
        );
        assert!(findings
            .iter()
            .all(|finding| finding.id.starts_with("SSI")
                && finding.evidence[0].attribute == "policy"));

        apply_risk(&mut views, &findings);
        assert_eq!(views[0].risk.level, RiskLevel::Critical);
        // 40 + 40 + 25 + 25 = 130, capped at 100.
        assert_eq!(views[0].risk.score, 100);
        assert_eq!(views[0].risk.findings.get("critical"), Some(&2));
    }

    #[test]
    fn approved_stores_in_development_are_quiet() {
        let policy = parse(crate::governance::policy::DEFAULT_POLICY).unwrap();
        let views = vec![view(vec![occurrence(
            Environment::Development,
            storage_kinds::AWS_SECRETS_MANAGER,
            "aws",
        )])];
        let findings = evaluate(&policy, "sha", &views, now());
        assert!(findings.is_empty(), "{:?}", names(&findings));
    }

    #[test]
    fn duplicates_and_cross_environment_duplicates() {
        let policy = parse(crate::governance::policy::DEFAULT_POLICY).unwrap();
        let same = view(vec![
            occurrence(
                Environment::Production,
                storage_kinds::KUBERNETES_SECRET,
                "kubernetes",
            ),
            occurrence(
                Environment::Production,
                storage_kinds::AWS_SECRETS_MANAGER,
                "aws",
            ),
        ]);
        // Production also demands an owner and a rotation policy under the default policy.
        assert_eq!(
            names(&evaluate(&policy, "sha", &[same], now())),
            vec![
                "duplicate_credential",
                "missing_owner",
                "no_rotation_policy"
            ]
        );

        let across = view(vec![
            occurrence(
                Environment::Production,
                storage_kinds::KUBERNETES_SECRET,
                "kubernetes",
            ),
            occurrence(
                Environment::Staging,
                storage_kinds::KUBERNETES_SECRET,
                "kubernetes",
            ),
        ]);
        assert_eq!(
            names(&evaluate(&policy, "sha", &[across], now())),
            vec![
                "cross_environment_duplicate",
                "missing_owner",
                "no_rotation_policy"
            ]
        );
    }

    #[test]
    fn placeholders_are_ignored() {
        let policy = parse(crate::governance::policy::DEFAULT_POLICY).unwrap();
        let mut placeholder = occurrence(
            Environment::Production,
            storage_kinds::DOTENV_FILE,
            "filesystem",
        );
        placeholder.is_placeholder = true;
        let findings = evaluate(&policy, "sha", &[view(vec![placeholder])], now());
        assert!(findings.is_empty());
    }

    #[test]
    fn thresholds_compare_severities() {
        assert!(exceeds(Severity::Critical, Severity::High));
        assert!(exceeds(Severity::High, Severity::High));
        assert!(!exceeds(Severity::Medium, Severity::High));
    }
}
