//! GitHub connector: GitHub Actions secrets.
//!
//! GitHub never exposes secret values, so discovery is metadata-only (names and
//! timestamps per repository, environment and organization). Workflow files are
//! read to link each secret to the pipelines that reference it.
//!
//! Token scopes: `repo` for repository and environment secrets and for workflow
//! files, `admin:org` for organization secrets. Every request is a `GET`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use regex::Regex;
use reqwest::header::LINK;
use serde_json::Value;

use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::connectors::http_util::{
    bearer, build_client, get_json, get_json_ok, get_with_headers, next_link, status_error,
    token_from_env, trim_slash, validate_endpoint,
};
use crate::core::detection::classifier::{key_is_secret_like, type_for_key};
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::GITHUB_ACTIONS_SECRET;
use crate::models::common::{parse_ts, Confidence, CredentialType, OccurrenceKind};
use crate::models::{Dependency, Evidence, Link, LinkTarget, RawOccurrence, Source};

/// Upper bound on workflow files read per repository.
const MAX_WORKFLOWS: usize = 50;
/// Upper bound on pages followed for any list.
const MAX_PAGES: usize = 50;

pub struct GithubConnector {
    source: Source,
}

/// A place where GitHub Actions secrets can live.
struct Scope {
    /// `owner/repo`, `owner/repo/environments/<name>` or `orgs/<owner>`.
    resource_id: String,
    resource_type: &'static str,
    owner: String,
    repo: Option<String>,
    environment: Option<String>,
}

impl GithubConnector {
    pub const PROVIDER: &'static str = "github";

    pub fn new(source: &Source) -> Self {
        GithubConnector {
            source: source.clone(),
        }
    }

    fn api(&self) -> String {
        trim_slash(
            &self
                .source
                .opt_str("api_url")
                .unwrap_or_else(|| "https://api.github.com".to_string()),
        )
        .to_string()
    }

    fn token(&self) -> Result<String> {
        token_from_env(
            &self
                .source
                .opt_str("token_env")
                .unwrap_or_else(|| "GITHUB_TOKEN".to_string()),
        )
    }

    fn ca_cert(&self) -> Option<PathBuf> {
        self.source.opt_str("ca_cert").map(PathBuf::from)
    }

    fn headers(&self, token: &str) -> Vec<(&'static str, String)> {
        let mut headers = bearer(token);
        headers.push(("Accept", "application/vnd.github+json".to_string()));
        headers.push(("X-GitHub-Api-Version", "2022-11-28".to_string()));
        headers
    }

    /// Collect the items of a JSON array across `Link: rel="next"` pages.
    async fn paged(
        &self,
        client: &reqwest::Client,
        headers: &[(&str, String)],
        url: &str,
        what: &str,
        discovery: &mut Discovery,
    ) -> Result<Vec<Value>> {
        let mut items = Vec::new();
        let mut next = Some(url.to_string());
        let mut pages = 0;
        while let Some(url) = next.take() {
            pages += 1;
            if pages > MAX_PAGES {
                discovery.partial = true;
                discovery.note(format!("{what}: stopped after {MAX_PAGES} pages"));
                break;
            }
            let (status, response_headers, body) = get_with_headers(client, &url, headers).await?;
            if !status.is_success() {
                return Err(status_error(what, status));
            }
            items.extend(body.as_array().cloned().unwrap_or_default());
            next = next_link(
                response_headers
                    .get(LINK)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or(""),
            );
        }
        Ok(items)
    }

    /// Repositories in scope: one, or every repository of an organization or user.
    async fn repositories(
        &self,
        client: &reqwest::Client,
        headers: &[(&str, String)],
        discovery: &mut Discovery,
    ) -> Result<Vec<Value>> {
        let owner = self.source.require_str("owner")?;
        if let Some(repo) = self.source.opt_str("repo") {
            let url = format!("{}/repos/{owner}/{repo}", self.api());
            let repository = get_json_ok(
                client,
                &url,
                headers,
                &format!("get repository {owner}/{repo}"),
            )
            .await?;
            return Ok(vec![repository]);
        }
        if !self.source.opt_bool("all_repos", false) {
            return Err(Error::InvalidInput(
                "GitHub sources need either `repo` (one repository) or `all_repos: true` (every repository of the owner)"
                    .to_string(),
            ));
        }
        let query = "?per_page=100&type=all";
        let organizations = format!("{}/orgs/{owner}/repos{query}", self.api());
        let (status, _) = get_json(client, &organizations, headers).await?;
        let list_url = if status.as_u16() == 404 {
            // `owner` is a user, not an organization.
            format!("{}/users/{owner}/repos{query}", self.api())
        } else {
            organizations
        };
        let repositories = self
            .paged(
                client,
                headers,
                &list_url,
                &format!("list repositories of {owner}"),
                discovery,
            )
            .await?;
        discovery.event(
            "list repositories",
            "ok",
            Some(format!("{} repositories", repositories.len())),
        );
        Ok(repositories)
    }

    /// Secrets of a scope. Missing permissions are reported, not fatal.
    async fn secrets(
        &self,
        client: &reqwest::Client,
        headers: &[(&str, String)],
        scope: &Scope,
        discovery: &mut Discovery,
    ) -> Result<Vec<Value>> {
        let api = self.api();
        let url = match (&scope.repo, &scope.environment) {
            (Some(repo), Some(environment)) => {
                format!(
                    "{api}/repos/{}/{repo}/environments/{environment}/secrets",
                    scope.owner
                )
            }
            (Some(repo), None) => format!("{api}/repos/{}/{repo}/actions/secrets", scope.owner),
            _ => format!("{api}/orgs/{}/actions/secrets", scope.owner),
        };
        let what = format!("list secrets of {}", scope.resource_id);
        let (status, body) = get_json(client, &url, headers).await?;
        match status.as_u16() {
            403 | 404 => {
                discovery.partial = true;
                discovery.note(format!(
                    "{}: secrets not readable ({}); the token needs the `repo` scope, or `admin:org` for organization secrets",
                    scope.resource_id,
                    crate::connectors::http_util::describe_status(status)
                ));
                discovery.event(what, "denied", None);
                Ok(Vec::new())
            }
            _ if !status.is_success() => Err(status_error(&what, status)),
            _ => {
                let secrets = body
                    .get("secrets")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                discovery.event(what, "ok", Some(format!("{} secrets", secrets.len())));
                Ok(secrets)
            }
        }
    }

    /// Deployment environment names of a repository.
    async fn environments(
        &self,
        client: &reqwest::Client,
        headers: &[(&str, String)],
        owner: &str,
        repo: &str,
        discovery: &mut Discovery,
    ) -> Vec<String> {
        let url = format!("{}/repos/{owner}/{repo}/environments", self.api());
        match get_json(client, &url, headers).await {
            Ok((status, body)) if status.is_success() => body
                .get("environments")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.get("name").and_then(Value::as_str))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            Ok((status, _)) if status.as_u16() == 403 || status.as_u16() == 404 => Vec::new(),
            Ok((status, _)) => {
                discovery.note(format!(
                    "{owner}/{repo}: environments not readable ({})",
                    crate::connectors::http_util::describe_status(status)
                ));
                Vec::new()
            }
            Err(error) => {
                discovery.note(format!(
                    "{owner}/{repo}: environments not readable ({error})"
                ));
                Vec::new()
            }
        }
    }

    /// Text of the repository's workflow files, for dependency mapping.
    async fn workflow_texts(
        &self,
        client: &reqwest::Client,
        headers: &[(&str, String)],
        owner: &str,
        repo: &str,
        discovery: &mut Discovery,
    ) -> Vec<(String, String)> {
        let api = self.api();
        let url = format!("{api}/repos/{owner}/{repo}/actions/workflows?per_page=100");
        let Ok((status, body)) = get_json(client, &url, headers).await else {
            discovery.note(format!(
                "{owner}/{repo}: workflows not readable; pipeline references are unknown"
            ));
            return Vec::new();
        };
        if !status.is_success() {
            discovery.note(format!(
                "{owner}/{repo}: workflows not readable; pipeline references are unknown"
            ));
            discovery.event("list workflows", "denied", None);
            return Vec::new();
        }
        let paths: Vec<String> = body
            .get("workflows")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("path").and_then(Value::as_str))
                    .take(MAX_WORKFLOWS)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut texts = Vec::new();
        for path in paths {
            let url = format!("{api}/repos/{owner}/{repo}/contents/{path}");
            let Ok(body) = get_json_ok(client, &url, headers, "read workflow").await else {
                continue;
            };
            let Some(encoded) = body.get("content").and_then(Value::as_str) else {
                continue;
            };
            let Ok(decoded) =
                base64::engine::general_purpose::STANDARD.decode(encoded.replace('\n', ""))
            else {
                continue;
            };
            if let Ok(text) = String::from_utf8(decoded) {
                texts.push((path, text));
            }
        }
        texts
    }
}

fn secret_reference() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)").expect("static regex"))
}

/// Whether a workflow can see a secret of `scope`: environment secrets are only
/// exposed to jobs deployed to that environment.
fn workflow_uses_scope(text: &str, scope: &Scope) -> bool {
    let Some(environment) = &scope.environment else {
        return true;
    };
    text.lines().any(|line| {
        let line = line.trim();
        line.starts_with("environment:") && line.contains(environment.as_str())
    })
}

fn secret_type(name: &str) -> CredentialType {
    if key_is_secret_like(name) {
        type_for_key(name)
    } else {
        CredentialType::GenericSecret
    }
}

fn occurrence(
    secret: &Value,
    scope: &Scope,
    name: &str,
    repository: Option<&Value>,
    ctx: &ScanContext,
) -> RawOccurrence {
    let mut tags = std::collections::BTreeMap::new();
    let mut metadata = std::collections::BTreeMap::new();
    metadata.insert("scope".to_string(), scope.resource_id.clone());
    if let Some(environment) = &scope.environment {
        tags.insert("environment".to_string(), environment.clone());
    }
    if let Some(repository) = repository {
        if let Some(visibility) = repository.get("visibility").and_then(Value::as_str) {
            tags.insert("repository_visibility".to_string(), visibility.to_string());
        }
        if repository.get("archived").and_then(Value::as_bool) == Some(true) {
            tags.insert("repository_archived".to_string(), "true".to_string());
        }
    }
    RawOccurrence {
        provider: GithubConnector::PROVIDER.to_string(),
        storage_kind: GITHUB_ACTIONS_SECRET.to_string(),
        kind: Some(OccurrenceKind::Reference),
        resource_type: scope.resource_type.to_string(),
        resource_id: scope.resource_id.clone(),
        location: scope.resource_id.clone(),
        field: Some(name.to_string()),
        credential_type: Some(secret_type(name)),
        inferred_owner: Some(scope.owner.clone()),
        created_at: secret
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_ts),
        modified_at: secret
            .get("updated_at")
            .and_then(Value::as_str)
            .and_then(parse_ts),
        tags,
        metadata,
        evidence: vec![
            Evidence::new("identity", "github", Confidence::High, "github-api:metadata", ctx.now).limited(
                "GitHub never exposes Actions secret values; correlation with other copies is unknown.",
            ),
            Evidence::new("location", "github", Confidence::High, "github-api:secrets", ctx.now),
        ],
        ..Default::default()
    }
}

#[async_trait]
impl Connector for GithubConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        let api = self.api();
        validate_endpoint(&api, "GitHub API")?;
        let token = self.token()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(30))?;
        let user = get_json_ok(
            &client,
            &format!("{api}/user"),
            &self.headers(&token),
            "GitHub GET /user",
        )
        .await?;
        Ok(AuthInfo {
            identity: Some(format!(
                "GitHub login {}",
                user.get("login")
                    .and_then(Value::as_str)
                    .unwrap_or("(unknown)")
            )),
            notes: Vec::new(),
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let api = self.api();
        validate_endpoint(&api, "GitHub API")?;
        let token = self.token()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(30))?;
        let headers = self.headers(&token);
        let mut discovery = Discovery::default();
        let mut occurrences: Vec<RawOccurrence> = Vec::new();
        let mut links: Vec<Link> = Vec::new();
        let owner = self.source.require_str("owner")?;
        let single_repo = self.source.opt_str("repo");

        let repositories = self.repositories(&client, &headers, &mut discovery).await?;
        for repository in &repositories {
            if occurrences.len() >= ctx.max_resources {
                discovery.partial = true;
                discovery.note(format!(
                    "stopped at {} occurrences (resource limit)",
                    ctx.max_resources
                ));
                break;
            }
            let Some(full_name) = repository.get("full_name").and_then(Value::as_str) else {
                continue;
            };
            let Some((repo_owner, repo)) = full_name.split_once('/') else {
                continue;
            };
            let workflows = self
                .workflow_texts(&client, &headers, repo_owner, repo, &mut discovery)
                .await;
            let mut scopes = vec![Scope {
                resource_id: full_name.to_string(),
                resource_type: "repository_secret",
                owner: repo_owner.to_string(),
                repo: Some(repo.to_string()),
                environment: None,
            }];
            for environment in self
                .environments(&client, &headers, repo_owner, repo, &mut discovery)
                .await
            {
                scopes.push(Scope {
                    resource_id: format!("{full_name}/environments/{environment}"),
                    resource_type: "environment_secret",
                    owner: repo_owner.to_string(),
                    repo: Some(repo.to_string()),
                    environment: Some(environment),
                });
            }
            for scope in &scopes {
                let secrets = self
                    .secrets(&client, &headers, scope, &mut discovery)
                    .await?;
                let mut seen = BTreeSet::new();
                for secret in secrets {
                    let name = secret.get("name").and_then(Value::as_str).unwrap_or("");
                    if name.is_empty() || !seen.insert(name.to_string()) {
                        continue;
                    }
                    for (path, text) in &workflows {
                        let referenced = secret_reference().captures_iter(text).any(|capture| {
                            capture.get(1).is_some_and(|value| value.as_str() == name)
                        });
                        if referenced && workflow_uses_scope(text, scope) {
                            links.push(Link {
                                target: LinkTarget::Resource {
                                    provider: Self::PROVIDER.to_string(),
                                    resource_id: scope.resource_id.clone(),
                                    field: Some(name.to_string()),
                                },
                                dependency: Dependency {
                                    kind: "pipeline".to_string(),
                                    name: format!("{full_name}/{path}"),
                                    namespace: None,
                                    detail: Some(format!("workflow references secrets.{name}")),
                                    confidence: Confidence::High,
                                    evidence: format!("{full_name}/contents/{path}"),
                                },
                            });
                        }
                    }
                    occurrences.push(occurrence(&secret, scope, name, Some(repository), ctx));
                }
            }
        }

        // Organization secrets are shared by every repository of the organization.
        if single_repo.is_none() {
            let scope = Scope {
                resource_id: format!("orgs/{owner}"),
                resource_type: "organization_secret",
                owner: owner.clone(),
                repo: None,
                environment: None,
            };
            for secret in self
                .secrets(&client, &headers, &scope, &mut discovery)
                .await?
            {
                let name = secret.get("name").and_then(Value::as_str).unwrap_or("");
                if !name.is_empty() {
                    occurrences.push(occurrence(&secret, &scope, name, None, ctx));
                }
            }
        }

        discovery.occurrences = occurrences;
        discovery.links = links;
        discovery.event(
            "scan",
            "ok",
            Some(format!(
                "{} repositories, {} occurrences, {} ms",
                repositories.len(),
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
    use crate::connectors::test_support::{scan_context, source, MockApi};
    use serde_json::json;

    fn connector(api: &MockApi) -> GithubConnector {
        std::env::set_var("SSI_TEST_GITHUB_TOKEN", "ghp_test_token");
        GithubConnector::new(&source(
            "gh",
            "github",
            &[
                ("owner", json!("acme")),
                ("repo", json!("payments")),
                ("api_url", json!(api.base_url)),
                ("token_env", json!("SSI_TEST_GITHUB_TOKEN")),
            ],
        ))
    }

    fn workflow(text: &str) -> String {
        json!({ "content": base64::engine::general_purpose::STANDARD.encode(text), "encoding": "base64" }).to_string()
    }

    #[tokio::test]
    async fn discovers_repository_and_environment_secrets_with_pipeline_links() {
        let api = MockApi::start(vec![
            crate::connectors::test_support::Route::get("/user", 200, r#"{"login":"ci-bot"}"#.to_string()),
            crate::connectors::test_support::Route::get("/repos/acme/payments", 200, r#"{"full_name":"acme/payments","visibility":"private"}"#.to_string()),
            crate::connectors::test_support::Route::get(
                "/repos/acme/payments/environments/production/secrets",
                200,
                r#"{"secrets":[{"name":"DB_PASSWORD","created_at":"2025-01-01T00:00:00Z","updated_at":"2025-06-01T00:00:00Z"}]}"#.to_string(),
            ),
            crate::connectors::test_support::Route::get(
                "/repos/acme/payments/environments",
                200,
                r#"{"environments":[{"name":"production"}]}"#.to_string(),
            ),
            crate::connectors::test_support::Route::get(
                "/repos/acme/payments/actions/secrets",
                200,
                r#"{"secrets":[{"name":"DEPLOY_TOKEN","created_at":"2025-01-01T00:00:00Z","updated_at":"2025-06-01T00:00:00Z"}]}"#.to_string(),
            ),
            crate::connectors::test_support::Route::get(
                "/repos/acme/payments/actions/workflows",
                200,
                r#"{"workflows":[{"path":".github/workflows/deploy.yml"}]}"#.to_string(),
            ),
            crate::connectors::test_support::Route::get(
                "/repos/acme/payments/contents/.github/workflows/deploy.yml",
                200,
                workflow("jobs:\n  deploy:\n    environment: production\n    steps:\n      run: echo ${{ secrets.DEPLOY_TOKEN }} ${{ secrets.DB_PASSWORD }}\n"),
            ),
        ])
        .await;
        let connector = connector(&api);
        let identity = connector.authenticate().await.unwrap();
        assert!(identity.identity.as_deref().unwrap().contains("ci-bot"));

        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector.discover(&scan_context(detector)).await.unwrap();
        assert!(!discovery.partial, "{:?}", discovery.notes);
        let mut names: Vec<(String, String, CredentialType)> = discovery
            .occurrences
            .iter()
            .map(|occurrence| {
                (
                    occurrence.resource_id.clone(),
                    occurrence.field.clone().unwrap_or_default(),
                    occurrence
                        .credential_type
                        .unwrap_or(CredentialType::Unknown),
                )
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                (
                    "acme/payments".to_string(),
                    "DEPLOY_TOKEN".to_string(),
                    CredentialType::Token
                ),
                (
                    "acme/payments/environments/production".to_string(),
                    "DB_PASSWORD".to_string(),
                    CredentialType::Password
                ),
            ]
        );
        assert!(discovery
            .occurrences
            .iter()
            .all(|occurrence| occurrence.kind() == OccurrenceKind::Reference
                && occurrence.secret.is_none()));
        assert_eq!(
            discovery.occurrences[0].inferred_owner.as_deref(),
            Some("acme")
        );
        assert_eq!(
            discovery.links.len(),
            2,
            "both secrets are referenced by the production workflow"
        );
        assert!(discovery
            .links
            .iter()
            .all(|link| link.dependency.kind == "pipeline"));
        api.stop();
    }

    #[tokio::test]
    async fn organization_scope_reports_denied_access_as_partial() {
        let api = MockApi::start(vec![
            crate::connectors::test_support::Route::get(
                "/user",
                200,
                r#"{"login":"ci-bot"}"#.to_string(),
            ),
            crate::connectors::test_support::Route::get("/orgs/acme/repos", 200, "[]".to_string()),
            crate::connectors::test_support::Route::get(
                "/orgs/acme/actions/secrets",
                403,
                r#"{"message":"forbidden"}"#.to_string(),
            ),
        ])
        .await;
        let connector = GithubConnector::new(&source(
            "gh",
            "github",
            &[
                ("owner", json!("acme")),
                ("all_repos", json!(true)),
                ("api_url", json!(api.base_url)),
                ("token_env", json!("SSI_TEST_GITHUB_TOKEN")),
            ],
        ));
        std::env::set_var("SSI_TEST_GITHUB_TOKEN", "ghp_test_token");
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector.discover(&scan_context(detector)).await.unwrap();
        assert!(discovery.partial);
        assert!(discovery.occurrences.is_empty());
        assert!(
            discovery.notes[0].contains("orgs/acme"),
            "{:?}",
            discovery.notes
        );
        api.stop();
    }

    #[tokio::test]
    async fn missing_token_is_a_configuration_error() {
        std::env::remove_var("SSI_TEST_MISSING_TOKEN");
        let connector = GithubConnector::new(&source(
            "gh",
            "github",
            &[
                ("owner", json!("acme")),
                ("token_env", json!("SSI_TEST_MISSING_TOKEN")),
            ],
        ));
        let error = connector.authenticate().await.unwrap_err().to_string();
        assert!(error.contains("SSI_TEST_MISSING_TOKEN"), "{error}");
    }
}
