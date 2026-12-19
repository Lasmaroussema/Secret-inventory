//! Policy-as-code: schema, loading, validation and approved-storage evaluation.
//!
//! Policies are plain YAML, evaluated locally and deterministically. Every
//! unknown key, environment, storage kind or rule name is rejected so that a
//! typo cannot silently disable a control.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::intelligence::expiration::RotationPolicy;
use crate::models::common::{storage_kinds, CredentialType, Environment, Severity};
use crate::util::sha256_hex;

pub const API_VERSION: &str = "v1";

/// The embedded baseline policy; `ssi policy default` prints it.
pub const DEFAULT_POLICY: &str = include_str!("../../policies/default.yaml");

/// Storage kind groups referenced by rules.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct StorageClasses {
    /// Kinds that hold the credential in readable form.
    pub plaintext_files: Vec<String>,
    /// Kinds that count as "stored in Git".
    pub git_storage: Vec<String>,
    /// Kinds that hold the credential encrypted at rest.
    pub encrypted_stores: Vec<String>,
}

impl Default for StorageClasses {
    fn default() -> Self {
        StorageClasses {
            plaintext_files: Vec::new(),
            git_storage: Vec::new(),
            encrypted_stores: Vec::new(),
        }
    }
}

/// Rule switches. `None` means "inherit", which is what lets an environment
/// entry override only the flags it cares about.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RuleSet {
    pub forbid_plaintext_files: Option<bool>,
    pub forbid_git_storage: Option<bool>,
    pub require_owner: Option<bool>,
    pub require_expiration_or_rotation_policy: Option<bool>,
    pub require_approved_storage: Option<bool>,
}

/// Rules in effect for one environment, with inheritance resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveRules {
    pub forbid_plaintext_files: bool,
    pub forbid_git_storage: bool,
    pub require_owner: bool,
    pub require_expiration_or_rotation_policy: bool,
    pub require_approved_storage: bool,
}

/// A complete policy document.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub api_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub approved_storage: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub storage_classes: StorageClasses,
    #[serde(default)]
    pub rules: BTreeMap<String, RuleSet>,
    #[serde(default)]
    pub rotation_policy: RotationPolicy,
    /// rule name -> environment (or `default`) -> severity.
    #[serde(default)]
    pub severity: BTreeMap<String, BTreeMap<String, Severity>>,
}

impl Policy {
    pub fn rules_for(&self, environment: Environment) -> EffectiveRules {
        let base = self.rules.get("all").copied().unwrap_or_default();
        let specific = self
            .rules
            .get(environment.as_str())
            .copied()
            .unwrap_or_default();
        fn merge(specific: Option<bool>, base: Option<bool>, default: bool) -> bool {
            specific.or(base).unwrap_or(default)
        }
        EffectiveRules {
            forbid_plaintext_files: merge(
                specific.forbid_plaintext_files,
                base.forbid_plaintext_files,
                false,
            ),
            forbid_git_storage: merge(specific.forbid_git_storage, base.forbid_git_storage, false),
            require_owner: merge(specific.require_owner, base.require_owner, false),
            require_expiration_or_rotation_policy: merge(
                specific.require_expiration_or_rotation_policy,
                base.require_expiration_or_rotation_policy,
                false,
            ),
            // Unapproved storage is flagged by default whenever a policy is evaluated.
            require_approved_storage: merge(
                specific.require_approved_storage,
                base.require_approved_storage,
                true,
            ),
        }
    }

    /// Approved storage kinds for an environment, or `None` when the policy
    /// does not define the environment.
    pub fn approved_for(&self, environment: Environment) -> Option<&Vec<String>> {
        self.approved_storage.get(environment.as_str())
    }

    pub fn is_approved(&self, environment: Environment, storage_kind: &str) -> bool {
        self.approved_for(environment)
            .is_some_and(|kinds| kinds.iter().any(|kind| kind == storage_kind))
    }

    /// Severity of a rule in an environment: the override, else the rule default.
    pub fn severity(&self, rule: &str, environment: Environment) -> Severity {
        self.severity
            .get(rule)
            .and_then(|overrides| {
                overrides
                    .get(environment.as_str())
                    .or_else(|| overrides.get("default"))
            })
            .copied()
            .unwrap_or_else(|| super::risk_engine::default_severity(rule, environment))
    }

    /// Semantic validation; collects every problem so they can be fixed in one pass.
    pub fn validate(&self) -> Result<()> {
        let mut errors = Vec::new();
        if self.api_version != API_VERSION {
            errors.push(format!(
                "api_version must be `{API_VERSION}` (found `{}`)",
                self.api_version
            ));
        }
        let environments = Environment::names();
        let rule_names = super::risk_engine::RULE_NAMES;
        for (environment, kinds) in &self.approved_storage {
            if !environments.contains(&environment.as_str()) {
                errors.push(format!(
                    "approved_storage: unknown environment `{environment}`; expected one of {}",
                    environments.join(", ")
                ));
            }
            check_kinds(
                &mut errors,
                &format!("approved_storage.{environment}"),
                kinds,
            );
        }
        for (name, kinds) in [
            ("plaintext_files", &self.storage_classes.plaintext_files),
            ("git_storage", &self.storage_classes.git_storage),
            ("encrypted_stores", &self.storage_classes.encrypted_stores),
        ] {
            check_kinds(&mut errors, &format!("storage_classes.{name}"), kinds);
        }
        // A requirement that cannot match anything is almost certainly a mistake.
        for environment in Environment::ALL {
            if self.rules_for(*environment).forbid_plaintext_files
                && self.storage_classes.plaintext_files.is_empty()
            {
                errors.push(format!(
                    "rules: plaintext files are forbidden for {environment} but \
                     `storage_classes.plaintext_files` is empty, so the plaintext_storage rule \
                     cannot fire"
                ));
            }
        }
        for key in self.rules.keys() {
            if key != "all" && !environments.contains(&key.as_str()) {
                errors.push(format!(
                    "rules: unknown environment `{key}`; expected `all` or one of {}",
                    environments.join(", ")
                ));
            }
        }
        let rotation = &self.rotation_policy;
        if rotation.warn_before_days == 0 {
            errors.push("rotation_policy.warn_before_days must be greater than 0".to_string());
        }
        if rotation.default_max_age_days == 0 {
            errors.push("rotation_policy.default_max_age_days must be greater than 0".to_string());
        }
        let types = CredentialType::names();
        for (name, days) in &rotation.by_type {
            if !types.contains(&name.as_str()) {
                errors.push(format!(
                    "rotation_policy.by_type: unknown credential type `{name}`; expected one of {}",
                    types.join(", ")
                ));
            }
            if *days == 0 {
                errors.push(format!(
                    "rotation_policy.by_type.{name} must be greater than 0"
                ));
            }
        }
        for (name, days) in &rotation.by_environment {
            if !environments.contains(&name.as_str()) {
                errors.push(format!(
                    "rotation_policy.by_environment: unknown environment `{name}`; expected one of {}",
                    environments.join(", ")
                ));
            }
            if *days == 0 {
                errors.push(format!(
                    "rotation_policy.by_environment.{name} must be greater than 0"
                ));
            }
        }
        for (rule, overrides) in &self.severity {
            if !rule_names.contains(&rule.as_str()) {
                errors.push(format!(
                    "severity: unknown rule `{rule}`; expected one of {}",
                    rule_names.join(", ")
                ));
            }
            for key in overrides.keys() {
                if key != "default" && !environments.contains(&key.as_str()) {
                    errors.push(format!(
                        "severity.{rule}: unknown environment `{key}`; expected `default` or one of {}",
                        environments.join(", ")
                    ));
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Error::Policy(format!(
                "invalid policy:\n  - {}",
                errors.join("\n  - ")
            )))
        }
    }
}

fn check_kinds(errors: &mut Vec<String>, field: &str, kinds: &[String]) {
    for kind in kinds {
        if !storage_kinds::is_known(kind) {
            errors.push(format!(
                "{field}: unknown storage kind `{kind}`; expected one of {}",
                storage_kinds::names().join(", ")
            ));
        }
    }
}

/// A policy together with where it came from.
#[derive(Clone, Debug)]
pub struct Loaded {
    pub policy: Policy,
    /// Path as recorded on audits; `<default>` for the embedded policy.
    pub path: String,
    pub sha256: String,
}

impl Loaded {
    /// The embedded default policy.
    pub fn embedded() -> Result<Loaded> {
        let policy = parse(DEFAULT_POLICY)?;
        Ok(Loaded {
            sha256: sha256_hex(DEFAULT_POLICY.as_bytes()),
            policy,
            path: "<default>".to_string(),
        })
    }

    pub fn from_file(path: &Path) -> Result<Loaded> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Error::Policy(format!("cannot read {}: {error}", path.display())))?;
        let policy = parse(&text)?;
        Ok(Loaded {
            sha256: sha256_hex(text.as_bytes()),
            policy,
            path: crate::util::to_forward_slashes(path),
        })
    }
}

/// Parse and validate a policy document.
pub fn parse(text: &str) -> Result<Policy> {
    let policy: Policy = serde_yaml::from_str(text)
        .map_err(|error| Error::Policy(format!("invalid YAML: {error}")))?;
    policy.validate()?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_valid() {
        let policy = parse(DEFAULT_POLICY).unwrap();
        assert_eq!(policy.api_version, "v1");
        assert!(policy.is_approved(Environment::Production, storage_kinds::AWS_SECRETS_MANAGER));
        assert!(!policy.is_approved(Environment::Production, storage_kinds::DOTENV_FILE));
        assert!(policy.is_approved(Environment::Development, storage_kinds::DOTENV_FILE));
        assert!(policy.is_approved(Environment::Unknown, storage_kinds::KUBERNETES_SECRET));
    }

    #[test]
    fn rules_inherit_from_all_and_default_to_flagging_unapproved_storage() {
        let policy = parse(DEFAULT_POLICY).unwrap();
        let production = policy.rules_for(Environment::Production);
        assert!(
            production.forbid_plaintext_files
                && production.require_owner
                && production.require_approved_storage
        );
        let development = policy.rules_for(Environment::Development);
        assert!(
            !development.forbid_plaintext_files
                && !development.require_owner
                && development.require_approved_storage
        );
        let custom = parse("api_version: v1\napproved_storage: {}\nrules:\n  all:\n    require_approved_storage: false\n  staging:\n    require_owner: true\n").unwrap();
        assert!(
            !custom
                .rules_for(Environment::Staging)
                .require_approved_storage
        );
        assert!(custom.rules_for(Environment::Staging).require_owner);
    }

    #[test]
    fn severity_overrides_fall_back_to_rule_defaults() {
        let policy = parse(DEFAULT_POLICY).unwrap();
        assert_eq!(
            policy.severity("unapproved_storage", Environment::Production),
            Severity::Critical
        );
        assert_eq!(
            policy.severity("unapproved_storage", Environment::Development),
            Severity::Medium
        );
        assert_eq!(
            policy.severity("duplicate_credential", Environment::Production),
            Severity::Medium
        );
    }

    #[test]
    fn validation_reports_every_problem() {
        let error = parse(
            "api_version: v2\napproved_storage:\n  prod: [dotenv_file, mystery_store]\nrules:\n  all:\n    require_owner: true\n  produciton:\n    require_owner: true\nseverity:\n  no_such_rule:\n    default: high\n",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("api_version must be `v1`"), "{error}");
        assert!(error.contains("unknown environment `prod`"), "{error}");
        assert!(
            error.contains("unknown storage kind `mystery_store`"),
            "{error}"
        );
        assert!(
            error.contains("unknown environment `produciton`"),
            "{error}"
        );
        assert!(error.contains("unknown rule `no_such_rule`"), "{error}");
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let error = parse("api_version: v1\napproved_storage: {}\nforbid_plainText_files: true\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("invalid YAML"), "{error}");
    }

    #[test]
    fn a_requirement_that_cannot_match_is_rejected() {
        let rules =
            "approved_storage: {}\nrules:\n  production:\n    forbid_plaintext_files: true\n";
        let error = parse(&format!("api_version: v1\n{rules}"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("plaintext files are forbidden for production")
                && error.contains("`storage_classes.plaintext_files` is empty"),
            "{error}"
        );
        // Naming the kinds that count as plaintext makes the same rules valid.
        parse(&format!(
            "api_version: v1\n{rules}storage_classes:\n  plaintext_files: [dotenv_file]\n"
        ))
        .unwrap();
    }
}
