//! Environment classification.
//!
//! Resolution follows the priority order of the product specification; the
//! returned source string records which step decided, so reports can distinguish
//! explicit mappings from guesses:
//!
//! 1. explicit user-defined mappings (`ssi.yaml`)
//! 2. cloud account and subscription mappings
//! 3. Kubernetes cluster and namespace mappings
//! 4. resource tags and labels
//! 5. path and naming conventions (heuristic)
//!
//! Anything else stays explicitly `unknown`.

use std::collections::BTreeMap;

use globset::{Glob, GlobMatcher};

use crate::config::Mappings;
use crate::error::{Error, Result};
use crate::models::Environment;

/// Glob mappings compiled once per scan.
pub struct CompiledMappings {
    pub by_path: Vec<(GlobMatcher, String)>,
    pub by_resource: Vec<(GlobMatcher, String)>,
    pub by_namespace: Vec<(GlobMatcher, String)>,
    pub by_account: Vec<(GlobMatcher, String)>,
    pub by_cluster: Vec<(GlobMatcher, String)>,
}

impl CompiledMappings {
    pub fn compile(mappings: &Mappings) -> Result<Self> {
        Ok(CompiledMappings {
            by_path: compile(&mappings.by_path)?,
            by_resource: compile(&mappings.by_resource)?,
            by_namespace: compile(&mappings.by_namespace)?,
            by_account: compile(&mappings.by_account)?,
            by_cluster: compile(&mappings.by_cluster)?,
        })
    }
}

fn compile(patterns: &BTreeMap<String, String>) -> Result<Vec<(GlobMatcher, String)>> {
    let mut compiled = Vec::new();
    for (pattern, value) in patterns {
        let glob = Glob::new(pattern)
            .map_err(|error| Error::Config(format!("invalid glob `{pattern}`: {error}")))?;
        compiled.push((glob.compile_matcher(), value.clone()));
    }
    Ok(compiled)
}

fn first_match<'a>(rules: &'a [(GlobMatcher, String)], value: &str) -> Option<&'a str> {
    rules
        .iter()
        .find(|(matcher, _)| matcher.is_match(value))
        .map(|(_, value)| value.as_str())
}

/// Everything known about where an occurrence lives.
pub struct Hints<'a> {
    pub location: &'a str,
    pub resource_id: &'a str,
    pub namespace: Option<&'a str>,
    pub cluster: Option<&'a str>,
    pub account: Option<&'a str>,
    pub tags: &'a BTreeMap<String, String>,
    pub tag_keys: &'a [&'a str],
}

/// Resolve the environment and record how it was determined.
pub fn resolve(mappings: &CompiledMappings, hints: &Hints) -> (Environment, String) {
    // 1. Explicit user-defined mappings, most specific scope first.
    if let Some(namespace) = hints.namespace {
        if let Some(value) = first_match(&mappings.by_namespace, namespace) {
            return (label(value), "config:by_namespace".to_string());
        }
    }
    if let Some(account) = hints.account {
        if let Some(value) = first_match(&mappings.by_account, account) {
            return (label(value), "config:by_account".to_string());
        }
    }
    if let Some(cluster) = hints.cluster {
        if let Some(value) = first_match(&mappings.by_cluster, cluster) {
            return (label(value), "config:by_cluster".to_string());
        }
    }
    if let Some(value) = first_match(&mappings.by_resource, hints.resource_id) {
        return (label(value), "config:by_resource".to_string());
    }
    if let Some(value) = first_match(&mappings.by_path, hints.location) {
        return (label(value), "config:by_path".to_string());
    }

    // 2. Tags, labels and annotations (case-insensitive key match).
    for key in hints.tag_keys {
        let wanted = key.to_ascii_lowercase();
        for (name, value) in hints.tags {
            if name.to_ascii_lowercase() == wanted {
                if let Some(environment) = Environment::from_label(value) {
                    return (environment, format!("tag:{name}"));
                }
            }
        }
    }

    // 3. Naming conventions. Tokens closest to the resource are checked first.
    let scopes = [
        hints.namespace.map(|value| (value, "heuristic:namespace")),
        hints.cluster.map(|value| (value, "heuristic:cluster")),
        Some((hints.resource_id, "heuristic:resource-name")),
        Some((hints.location, "heuristic:path")),
    ];
    for (scope, source) in scopes.into_iter().flatten() {
        let tokens = crate::util::split_tokens(scope);
        if let Some(environment) = tokens
            .iter()
            .rev()
            .find_map(|token| Environment::from_label(token))
        {
            return (environment, source.to_string());
        }
    }

    (Environment::Unknown, "none".to_string())
}

fn label(value: &str) -> Environment {
    Environment::from_label(value).unwrap_or(Environment::Unknown)
}

/// Confidence of an environment value, by how it was determined.
pub fn confidence(source: &str) -> crate::models::Confidence {
    use crate::models::Confidence;
    match source {
        "none" => Confidence::Low,
        source if source.starts_with("config") => Confidence::High,
        source if source.starts_with("tag") => Confidence::High,
        _ => Confidence::Medium,
    }
}

/// Human-readable explanation of an environment source.
pub fn describe(source: &str) -> &'static str {
    match source {
        "none" => "no environment information found",
        source if source.starts_with("config") => "explicit mapping in ssi.yaml",
        source if source.starts_with("tag") => "resource tag or label",
        source if source.starts_with("heuristic") => {
            "inferred from naming conventions; may be inaccurate"
        }
        _ => "unknown method",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mappings(yaml: &str) -> CompiledMappings {
        let mappings: Mappings = serde_yaml::from_str(yaml).unwrap();
        CompiledMappings::compile(&mappings).unwrap()
    }

    fn hints<'a>(
        resource_id: &'a str,
        namespace: Option<&'a str>,
        tags: &'a BTreeMap<String, String>,
    ) -> Hints<'a> {
        Hints {
            location: resource_id,
            resource_id,
            namespace,
            cluster: None,
            account: None,
            tags,
            tag_keys: &["environment", "env"],
        }
    }

    #[test]
    fn explicit_mapping_wins_over_tags_and_names() {
        let mappings = mappings("by_namespace:\n  'prod-*': staging\n");
        let mut tags = BTreeMap::new();
        tags.insert("environment".to_string(), "development".to_string());
        let (environment, source) = resolve(&mappings, &hints("prod-api", Some("prod-eu"), &tags));
        assert_eq!(environment, Environment::Staging);
        assert_eq!(source, "config:by_namespace");
    }

    #[test]
    fn tags_win_over_naming_conventions() {
        let mappings = mappings("");
        let mut tags = BTreeMap::new();
        tags.insert("Environment".to_string(), "staging".to_string());
        let (environment, source) = resolve(&mappings, &hints("prod-api/config.yaml", None, &tags));
        assert_eq!(environment, Environment::Staging);
        assert_eq!(source, "tag:Environment");
    }

    #[test]
    fn naming_conventions_are_the_last_resort() {
        let mappings = mappings("");
        let empty = BTreeMap::new();
        let (environment, _) = resolve(
            &mappings,
            &hints("infra/prod/payments/config.yaml", None, &empty),
        );
        assert_eq!(environment, Environment::Production);
        let (environment, _) = resolve(&mappings, &hints("services", Some("team-staging"), &empty));
        assert_eq!(environment, Environment::Staging);
        let (environment, source) = resolve(&mappings, &hints("README.md", None, &empty));
        assert_eq!(environment, Environment::Unknown);
        assert_eq!(source, "none");
    }

    #[test]
    fn nearby_tokens_win_over_distant_ones() {
        let mappings = mappings("");
        let empty = BTreeMap::new();
        let (environment, _) = resolve(
            &mappings,
            &hints("prod/fixtures/config.test.yaml", None, &empty),
        );
        assert_eq!(environment, Environment::Testing);
    }
}
