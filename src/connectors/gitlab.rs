//! GitLab connector: project and group CI/CD variables.
//!
//! GitLab's API returns variable values to any token with the Maintainer role.
//! SSI records metadata by default and only uses values when `read_values` is
//! enabled. Variables are recognized as credentials when their key looks secret
//! (`DEPLOY_TOKEN`) or GitLab masks them, since masking is only possible for
//! values GitLab treats as secret.
//!
//! Required token scope: `read_api` (plus Maintainer for values). All requests
//! are `GET`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::connectors::common::flexible_date;
use crate::connectors::http_util::{
    build_client, get_json_ok, get_with_headers, status_error, token_from_env, trim_slash,
    validate_endpoint,
};
use crate::core::detection::classifier::{is_env_reference, key_is_secret_like, type_for_key};
use crate::core::detection::{classify_leaf, Classified};
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::GITLAB_CI_VARIABLE;
use crate::models::common::{Confidence, CredentialType, OccurrenceKind};
use crate::models::{Dependency, Evidence, Link, LinkTarget, RawOccurrence, Source};

const MAX_PAGES: usize = 200;

pub struct GitlabConnector {
    source: Source,
}

/// A project or group whose variables are inventoried.
struct Scope {
    resource_id: String,
    resource_type: &'static str,
    /// Human-readable `group/project` path.
    location: String,
    /// Top-level group, used as inferred owner.
    owner: Option<String>,
}

impl GitlabConnector {
    pub const PROVIDER: &'static str = "gitlab";

    pub fn new(source: &Source) -> Self {
        GitlabConnector {
            source: source.clone(),
        }
    }

    fn base(&self) -> String {
        trim_slash(
            &self
                .source
                .opt_str("url")
                .unwrap_or_else(|| "https://gitlab.com".to_string()),
        )
        .to_string()
    }

    fn token(&self) -> Result<String> {
        token_from_env(
            &self
                .source
                .opt_str("token_env")
                .unwrap_or_else(|| "GITLAB_TOKEN".to_string()),
        )
    }

    fn ca_cert(&self) -> Option<PathBuf> {
        self.source.opt_str("ca_cert").map(PathBuf::from)
    }

    fn headers(&self, token: &str) -> Vec<(&'static str, String)> {
        vec![("PRIVATE-TOKEN", token.to_string())]
    }

    /// Collect a page-based list. GitLab advertises the next page in the
    /// `X-Next-Page` header; without it, a page shorter than the page size is
    /// the last one.
    async fn paged(
        &self,
        client: &reqwest::Client,
        headers: &[(&str, String)],
        url: &str,
        what: &str,
        discovery: &mut Discovery,
    ) -> Result<Vec<Value>> {
        const PER_PAGE: usize = 100;
        let mut items = Vec::new();
        let mut page = 1;
        while page <= MAX_PAGES {
            let (status, response_headers, body) = get_with_headers(
                client,
                &format!("{url}?per_page={PER_PAGE}&page={page}"),
                headers,
            )
            .await?;
            if !status.is_success() {
                return Err(status_error(what, status));
            }
            let batch = body.as_array().cloned().unwrap_or_default();
            if batch.is_empty() {
                break;
            }
            let count = batch.len();
            items.extend(batch);
            let advertised = response_headers
                .get("x-next-page")
                .and_then(|value| value.to_str().ok())
                .filter(|next| !next.is_empty())
                .and_then(|next| next.parse::<usize>().ok());
            match advertised {
                Some(next) => page = next,
                None if count < PER_PAGE => break,
                None => page += 1,
            }
        }
        if page > MAX_PAGES {
            discovery.partial = true;
            discovery.note(format!("{what}: stopped after {MAX_PAGES} pages"));
        }
        Ok(items)
    }
}

fn flag(variable: &Value, key: &str) -> bool {
    variable.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn stamp(variable: &Value, key: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    variable
        .get(key)
        .and_then(Value::as_str)
        .and_then(flexible_date)
}

/// Variables that hold credentials: secret-looking keys or masked variables.
fn is_credential(key: &str, masked: bool) -> bool {
    masked || key_is_secret_like(key)
}

fn occurrence(
    scope: &Scope,
    variable: &Value,
    key: &str,
    classified: Option<&Classified>,
    credential_type: CredentialType,
    read_values: bool,
    ctx: &ScanContext,
) -> RawOccurrence {
    let environment_scope = variable
        .get("environment_scope")
        .and_then(Value::as_str)
        .unwrap_or("*")
        .to_string();
    let mut tags = BTreeMap::new();
    tags.insert(
        "gitlab_protected".to_string(),
        flag(variable, "protected").to_string(),
    );
    tags.insert(
        "gitlab_masked".to_string(),
        flag(variable, "masked").to_string(),
    );
    tags.insert(
        "gitlab_hidden".to_string(),
        flag(variable, "hidden").to_string(),
    );
    tags.insert("environment_scope".to_string(), environment_scope.clone());
    // A variable scoped to one GitLab environment belongs to that environment.
    if environment_scope != "*" {
        tags.insert("environment".to_string(), environment_scope.clone());
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("environment_scope".to_string(), environment_scope);
    if let Some(description) = variable.get("description").and_then(Value::as_str) {
        if !description.trim().is_empty() {
            metadata.insert(
                "description".to_string(),
                description.chars().take(200).collect(),
            );
        }
    }
    if let Some(variable_type) = variable.get("variable_type").and_then(Value::as_str) {
        metadata.insert("variable_type".to_string(), variable_type.to_string());
    }
    RawOccurrence {
        provider: GitlabConnector::PROVIDER.to_string(),
        storage_kind: GITLAB_CI_VARIABLE.to_string(),
        kind: Some(if classified.is_some() {
            OccurrenceKind::Value
        } else {
            OccurrenceKind::Reference
        }),
        resource_type: scope.resource_type.to_string(),
        resource_id: scope.resource_id.clone(),
        location: scope.location.clone(),
        field: Some(key.to_string()),
        secret: classified.map(|classified| classified.secret.clone()),
        credential_type: Some(credential_type),
        is_placeholder: classified.is_some_and(|classified| classified.is_placeholder),
        tags,
        inferred_owner: scope.owner.clone(),
        created_at: stamp(variable, "created_at"),
        modified_at: stamp(variable, "updated_at"),
        expires_at: stamp(variable, "expires_at"),
        metadata,
        evidence: vec![
            Evidence::new(
                "identity",
                "gitlab",
                Confidence::High,
                if read_values { "gitlab-api:value" } else { "gitlab-api:metadata" },
                ctx.now,
            )
            .limited(if read_values {
                "Variable value read from the GitLab API solely to compute its fingerprint."
            } else {
                "Variable values were not used (read_values = false); correlation with other copies is unknown."
            }),
            Evidence::new("location", "gitlab", Confidence::High, "gitlab-api:variables", ctx.now),
        ],
        ..Default::default()
    }
}

fn pipeline_link(scope: &Scope, key: &str) -> Link {
    Link {
        target: LinkTarget::Resource {
            provider: GitlabConnector::PROVIDER.to_string(),
            resource_id: scope.resource_id.clone(),
            field: Some(key.to_string()),
        },
        dependency: Dependency {
            kind: "pipeline".to_string(),
            name: scope.location.clone(),
            namespace: None,
            detail: Some(
                "CI/CD variable exposed to every pipeline whose environment scope matches"
                    .to_string(),
            ),
            confidence: Confidence::High,
            evidence: format!("{}/variables/{key}", scope.resource_id),
        },
    }
}

#[async_trait]
impl Connector for GitlabConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        let base = self.base();
        validate_endpoint(&base, "GitLab API")?;
        let token = self.token()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(30))?;
        let user = get_json_ok(
            &client,
            &format!("{base}/api/v4/user"),
            &self.headers(&token),
            "GitLab GET /user",
        )
        .await?;
        Ok(AuthInfo {
            identity: Some(format!(
                "GitLab user {}",
                user.get("username")
                    .and_then(Value::as_str)
                    .unwrap_or("(unknown)")
            )),
            notes: Vec::new(),
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let base = self.base();
        validate_endpoint(&base, "GitLab API")?;
        let token = self.token()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(30))?;
        let headers = self.headers(&token);
        let read_values = self.source.opt_bool("read_values", false);
        let mut discovery = Discovery::default();

        let scopes: Vec<(&'static str, u64)> = [
            ("project", self.source.opt_u64("project_id")),
            ("group", self.source.opt_u64("group_id")),
        ]
        .into_iter()
        .filter_map(|(kind, id)| id.map(|id| (kind, id)))
        .collect();
        if scopes.is_empty() {
            return Err(Error::InvalidInput(
                "GitLab sources need `project_id` or `group_id` (or both)".to_string(),
            ));
        }

        let mut skipped = 0usize;
        for (kind, id) in scopes {
            let info = get_json_ok(
                &client,
                &format!("{base}/api/v4/{kind}s/{id}"),
                &headers,
                &format!("get {kind} {id}"),
            )
            .await?;
            let path = info
                .get("path_with_namespace")
                .or_else(|| info.get("full_path"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let scope = Scope {
                resource_id: format!("{kind}s/{id}"),
                resource_type: if kind == "project" {
                    "project_variable"
                } else {
                    "group_variable"
                },
                location: if path.is_empty() {
                    format!("{kind}s/{id}")
                } else {
                    path.to_string()
                },
                owner: path
                    .split('/')
                    .next()
                    .filter(|owner| !owner.is_empty())
                    .map(str::to_string),
            };
            let variables = self
                .paged(
                    &client,
                    &headers,
                    &format!("{}/api/v4/{kind}s/{id}/variables", self.base()),
                    &format!("list {} variables of {}", kind, scope.location),
                    &mut discovery,
                )
                .await?;
            discovery.event(
                format!("list {kind} variables ({})", scope.location),
                "ok",
                Some(format!("{} variables", variables.len())),
            );

            for variable in variables {
                let Some(key) = variable
                    .get("key")
                    .and_then(Value::as_str)
                    .filter(|key| !key.is_empty())
                else {
                    continue;
                };
                let masked = flag(&variable, "masked");
                if !is_credential(key, masked) {
                    skipped += 1;
                    continue;
                }
                if discovery.occurrences.len() >= ctx.max_resources {
                    discovery.partial = true;
                    discovery.note(format!(
                        "stopped at {} occurrences (resource limit)",
                        ctx.max_resources
                    ));
                    break;
                }

                let mut classified: Vec<Classified> = Vec::new();
                if read_values {
                    let value = Zeroizing::new(
                        variable
                            .get("value")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    );
                    if !value.trim().is_empty() && !is_env_reference(&value) {
                        classified = classify_leaf(key, key, &value, ctx.detector, true);
                        if classified.is_empty() {
                            // Masked variables are secret by definition even when nothing in the name or format says so.
                            classified.push(Classified {
                                field: key.to_string(),
                                secret: value.clone(),
                                credential_type: CredentialType::GenericSecret,
                                identity_hint: None,
                                is_placeholder: false,
                                method: "masked-variable",
                                confidence: Confidence::High,
                                metadata: BTreeMap::new(),
                            });
                        }
                    }
                }
                let credential_type = if key_is_secret_like(key) {
                    type_for_key(key)
                } else {
                    CredentialType::GenericSecret
                };
                if classified.is_empty() {
                    let occurrence = occurrence(
                        &scope,
                        &variable,
                        key,
                        None,
                        credential_type,
                        read_values,
                        ctx,
                    );
                    discovery.links.push(pipeline_link(&scope, key));
                    discovery.occurrences.push(occurrence);
                } else {
                    for found in &classified {
                        let occurrence = occurrence(
                            &scope,
                            &variable,
                            key,
                            Some(found),
                            found.credential_type,
                            read_values,
                            ctx,
                        );
                        discovery.links.push(pipeline_link(&scope, key));
                        discovery.occurrences.push(occurrence);
                    }
                }
            }
        }

        if skipped > 0 {
            discovery.note(format!(
                "{skipped} CI/CD variables with non-secret names (and not masked) were not inventoried"
            ));
        }
        if !read_values {
            discovery.note(
                "metadata-only discovery: variable values were not used, so these variables cannot be \
                 correlated with copies elsewhere (set `read_values: true` to enable correlation)"
                    .to_string(),
            );
        }
        discovery.event(
            "scan",
            "ok",
            Some(format!(
                "{} occurrences, {} ms",
                discovery.occurrences.len(),
                started.elapsed().as_millis()
            )),
        );
        Ok(discovery)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::test_support::{scan_context, source, MockApi, Route};
    use serde_json::json;

    #[tokio::test]
    async fn metadata_discovery_keeps_credential_variables_and_links_pipelines() {
        let api = MockApi::start(vec![
            Route::get("/api/v4/user", 200, r#"{"username":"ci-bot"}"#),
            Route::get("/api/v4/projects/12/variables", 200, r#"[
                {"key":"DEPLOY_TOKEN","value":"glpat-should-not-be-used","masked":true,"protected":true,"environment_scope":"production","created_at":"2025-01-01T00:00:00Z","updated_at":"2025-06-01T00:00:00Z"},
                {"key":"APP_NAME","value":"api","masked":false,"protected":false,"environment_scope":"*"}
            ]"#),
            Route::get("/api/v4/projects/12", 200, r#"{"path_with_namespace":"payments/api","visibility":"private"}"#),
        ])
        .await;
        std::env::set_var("SSI_TEST_GITLAB_TOKEN", "test-token");
        let connector = GitlabConnector::new(&source(
            "gl",
            "gitlab",
            &[
                ("url", json!(api.base_url)),
                ("project_id", json!(12)),
                ("token_env", json!("SSI_TEST_GITLAB_TOKEN")),
            ],
        ));
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector.discover(&scan_context(detector)).await.unwrap();
        assert_eq!(
            discovery.occurrences.len(),
            1,
            "APP_NAME is not a credential"
        );
        let occurrence = &discovery.occurrences[0];
        assert_eq!(occurrence.kind(), OccurrenceKind::Reference);
        assert!(
            occurrence.secret.is_none(),
            "values are not used in metadata mode"
        );
        assert_eq!(occurrence.field.as_deref(), Some("DEPLOY_TOKEN"));
        assert_eq!(occurrence.credential_type, Some(CredentialType::Token));
        assert_eq!(
            occurrence.tags.get("environment").map(String::as_str),
            Some("production")
        );
        assert_eq!(occurrence.inferred_owner.as_deref(), Some("payments"));
        assert_eq!(discovery.links.len(), 1);
        assert_eq!(discovery.links[0].dependency.kind, "pipeline");
        assert!(discovery
            .notes
            .iter()
            .any(|note| note.contains("1 CI/CD variables")));
        api.stop();
    }

    #[tokio::test]
    async fn value_discovery_fingerprints_values() {
        let api = MockApi::start(vec![
            Route::get("/api/v4/user", 200, r#"{"username":"ci-bot"}"#),
            Route::get(
                "/api/v4/groups/7/variables",
                200,
                r#"[
                {"key":"DB_PASSWORD","value":"p@ss-word-1","masked":true,"environment_scope":"*"}
            ]"#,
            ),
            Route::get("/api/v4/groups/7", 200, r#"{"full_path":"platform"}"#),
        ])
        .await;
        std::env::set_var("SSI_TEST_GITLAB_TOKEN", "test-token");
        let connector = GitlabConnector::new(&source(
            "gl",
            "gitlab",
            &[
                ("url", json!(api.base_url)),
                ("group_id", json!(7)),
                ("token_env", json!("SSI_TEST_GITLAB_TOKEN")),
                ("read_values", json!(true)),
            ],
        ));
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector.discover(&scan_context(detector)).await.unwrap();
        assert_eq!(discovery.occurrences.len(), 1);
        assert_eq!(discovery.occurrences[0].kind(), OccurrenceKind::Value);
        assert_eq!(
            discovery.occurrences[0].secret.as_ref().unwrap().as_str(),
            "p@ss-word-1"
        );
        assert_eq!(
            discovery.occurrences[0].credential_type,
            Some(CredentialType::Password)
        );
        api.stop();
    }

    #[tokio::test]
    async fn a_scope_is_required() {
        let connector = GitlabConnector::new(&source("gl", "gitlab", &[]));
        std::env::set_var("GITLAB_TOKEN", "test-token");
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let error = connector
            .discover(&scan_context(detector))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::InvalidInput(_)));
    }
}
