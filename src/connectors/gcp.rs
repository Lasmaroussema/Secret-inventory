use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::Value;

use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::connectors::common::{decode_base64, flexible_date, tags_of};
use crate::connectors::http_util::{
    bearer, build_client, describe_status, get_json, status_error, token_from_env, trim_slash,
    validate_endpoint,
};
use crate::core::detection::{classify_blob, Classified};
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::GCP_SECRET_MANAGER;
use crate::models::common::{Confidence, CredentialType, OccurrenceKind};
use crate::models::{Evidence, RawOccurrence, Source};

const DEFAULT_API_URL: &str = "https://secretmanager.googleapis.com";

pub struct GcpSecretManagerConnector {
    source: Source,
}

impl GcpSecretManagerConnector {
    pub const PROVIDER: &'static str = "gcp";

    pub fn new(source: &Source) -> Self {
        GcpSecretManagerConnector {
            source: source.clone(),
        }
    }

    fn project(&self) -> Result<String> {
        self.source
            .opt_str("project")
            .filter(|project| !project.trim().is_empty())
            .ok_or_else(|| {
                Error::InvalidInput("GCP Secret Manager sources need `project`".to_string())
            })
    }

    fn api_url(&self) -> Result<String> {
        let url = self
            .source
            .opt_str("api_url")
            .map(|url| trim_slash(&url).to_string())
            .unwrap_or_else(|| DEFAULT_API_URL.to_string());
        validate_endpoint(&url, "GCP Secret Manager")?;
        Ok(url)
    }

    fn token(&self) -> Result<String> {
        token_from_env(
            &self
                .source
                .opt_str("token_env")
                .unwrap_or_else(|| "GCP_ACCESS_TOKEN".to_string()),
        )
    }

    fn ca_cert(&self) -> Option<PathBuf> {
        self.source.opt_str("ca_cert").map(PathBuf::from)
    }
}

fn period_days(text: &str) -> Option<u32> {
    let seconds: f64 = text.trim().strip_suffix('s')?.parse().ok()?;
    let days = (seconds / 86_400.0).floor() as u32;
    (days > 0).then_some(days)
}

fn secret_id_from_name(name: &str) -> &str {
    name.trim_end_matches('/').rsplit('/').next().unwrap_or(name)
}

#[allow(clippy::too_many_arguments)]
fn occurrence(
    resource_id: &str,
    location: &str,
    project: &str,
    classified: Option<&Classified>,
    credential_type: CredentialType,
    tags: BTreeMap<String, String>,
    metadata: BTreeMap<String, String>,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    rotation_interval_days: Option<u32>,
    read_values: bool,
    ctx: &ScanContext,
) -> RawOccurrence {
    RawOccurrence {
        provider: GcpSecretManagerConnector::PROVIDER.to_string(),
        storage_kind: GCP_SECRET_MANAGER.to_string(),
        kind: Some(if classified.is_some() {
            OccurrenceKind::Value
        } else {
            OccurrenceKind::Reference
        }),
        resource_type: "secret_manager_secret".to_string(),
        resource_id: resource_id.to_string(),
        location: location.to_string(),
        field: classified
            .map(|classified| classified.field.trim_start_matches('/').to_string())
            .filter(|field| !field.is_empty()),
        secret: classified.map(|classified| classified.secret.clone()),
        credential_type: Some(credential_type),
        is_placeholder: classified.is_some_and(|classified| classified.is_placeholder),
        tags,
        account: Some(project.to_string()),
        created_at,
        expires_at,
        rotation_interval_days,
        metadata,
        evidence: vec![
            Evidence::new(
                "identity",
                "gcp",
                Confidence::High,
                if read_values {
                    "gcp-sm:value"
                } else {
                    "gcp-sm:metadata"
                },
                ctx.now,
            )
            .limited(if read_values {
                "Secret payload read from GCP Secret Manager solely to compute its fingerprint."
            } else {
                "Secret values were not read (read_values = false); correlation with other copies is unknown."
            }),
            Evidence::new(
                "location",
                "gcp",
                Confidence::High,
                "gcp-sm:metadata",
                ctx.now,
            ),
        ],
        ..Default::default()
    }
}

#[async_trait]
impl Connector for GcpSecretManagerConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        let project = self.project()?;
        let api_url = self.api_url()?;
        let token = self.token()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(30))?;
        let url = format!("{api_url}/v1/projects/{project}/secrets?pageSize=1");
        let (status, _) = get_json(&client, &url, &bearer(&token)).await?;
        if !status.is_success() {
            return Err(status_error("GCP Secret Manager listing", status));
        }
        Ok(AuthInfo {
            identity: Some(format!("GCP project {project}")),
            notes: Vec::new(),
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let project = self.project()?;
        let api_url = self.api_url()?;
        let token = self.token()?;
        let read_values = self.source.opt_bool("read_values", false);
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(60))?;
        let headers = bearer(&token);
        let mut discovery = Discovery::default();

        let mut secrets: Vec<Value> = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut url = format!("{api_url}/v1/projects/{project}/secrets?pageSize=100");
            if let Some(ref token) = page_token {
                url.push_str("&pageToken=");
                url.push_str(token);
            }
            let (status, body) = get_json(&client, &url, &headers).await?;
            if status.as_u16() == 403 {
                discovery.partial = true;
                discovery.note(
                    "listing secrets denied (HTTP 403); grant `secretmanager.secrets.list`"
                        .to_string(),
                );
                discovery.event(
                    format!("GET /v1/projects/{project}/secrets"),
                    "denied",
                    None,
                );
                break;
            }
            if !status.is_success() {
                return Err(status_error("GCP Secret Manager list secrets", status));
            }
            let page = body
                .get("secrets")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            discovery.event(
                format!("GET /v1/projects/{project}/secrets"),
                "ok",
                Some(format!("{} secrets", page.len())),
            );
            for item in page {
                if secrets.len() >= ctx.max_resources {
                    discovery.partial = true;
                    discovery.note(format!(
                        "stopped at {} secrets (resource limit)",
                        ctx.max_resources
                    ));
                    break;
                }
                secrets.push(item);
            }
            if secrets.len() >= ctx.max_resources {
                break;
            }
            page_token = body
                .get("nextPageToken")
                .and_then(Value::as_str)
                .filter(|token| !token.is_empty())
                .map(str::to_string);
            if page_token.is_none() {
                break;
            }
        }

        for item in &secrets {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let secret_id = secret_id_from_name(name);
            let location = format!("projects/{project}/secrets/{secret_id}");
            let tags = tags_of(item.get("labels"));
            let created_at = item
                .get("createTime")
                .and_then(Value::as_str)
                .and_then(flexible_date);
            let expires_at = item
                .get("expireTime")
                .and_then(Value::as_str)
                .and_then(flexible_date);
            let rotation_interval_days = item
                .pointer("/rotation/rotationPeriod")
                .and_then(Value::as_str)
                .and_then(period_days);

            let mut metadata = BTreeMap::new();
            metadata.insert("project".to_string(), project.clone());
            if item.pointer("/replication/automatic").is_some() {
                metadata.insert("replication".to_string(), "automatic".to_string());
            } else if item.pointer("/replication/userManaged").is_some() {
                metadata.insert("replication".to_string(), "user_managed".to_string());
            }
            if let Some(next_rotation) = item
                .pointer("/rotation/nextRotationTime")
                .and_then(Value::as_str)
            {
                metadata.insert("next_rotation_time".to_string(), next_rotation.to_string());
            }

            let mut occurrences: Vec<RawOccurrence> = Vec::new();
            if read_values {
                let access_url = format!("{api_url}/v1/{location}/versions/latest:access");
                let (status, body) = get_json(&client, &access_url, &headers).await?;
                if status.is_success() {
                    if let Some(encoded) = body.pointer("/payload/data").and_then(Value::as_str) {
                        if let Some(secret_buf) = decode_base64(encoded) {
                            for classified in
                                classify_blob(secret_id, &secret_buf, ctx.detector, true)
                            {
                                let mut raw = occurrence(
                                    name,
                                    &location,
                                    &project,
                                    Some(&classified),
                                    classified.credential_type,
                                    tags.clone(),
                                    metadata.clone(),
                                    created_at,
                                    expires_at,
                                    rotation_interval_days,
                                    read_values,
                                    ctx,
                                );
                                raw.identity_hint = classified.identity_hint.clone();
                                raw.metadata.extend(classified.metadata.clone());
                                occurrences.push(raw);
                            }
                        }
                    }
                } else {
                    discovery.note(format!(
                        "{location}: latest payload not readable ({})",
                        describe_status(status)
                    ));
                }
            }
            if occurrences.is_empty() {
                occurrences.push(occurrence(
                    name,
                    &location,
                    &project,
                    None,
                    CredentialType::GenericSecret,
                    tags,
                    metadata,
                    created_at,
                    expires_at,
                    rotation_interval_days,
                    read_values,
                    ctx,
                ));
            }
            discovery.occurrences.extend(occurrences);
        }

        if !read_values {
            discovery.note(
                "metadata-only discovery: secret values were not read, so these secrets cannot be \
                 correlated with copies elsewhere (set `read_values: true` to enable correlation)"
                    .to_string(),
            );
        }
        discovery.event(
            "scan",
            "ok",
            Some(format!(
                "{} secrets, {} occurrences, {} ms",
                secrets.len(),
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
    use base64::Engine as _;
    use serde_json::json;

    fn connector(api: &MockApi, read_values: bool) -> GcpSecretManagerConnector {
        std::env::set_var("SSI_TEST_GCP_TOKEN", "ya29.test-gcp-token");
        let mut options = vec![
            ("project", json!("my-project")),
            ("api_url", json!(api.base_url)),
            ("token_env", json!("SSI_TEST_GCP_TOKEN")),
        ];
        if read_values {
            options.push(("read_values", json!(true)));
        }
        GcpSecretManagerConnector::new(&source("gcp", "gcp", &options))
    }

    #[tokio::test]
    async fn lists_secrets_with_pagination_in_metadata_mode() {
        let routes = vec![
            Route::get(
                "/v1/projects/my-project/secrets?pageSize=100&pageToken=next",
                200,
                r#"{"secrets":[{"name":"projects/12345/secrets/api-token","createTime":"2025-02-01T00:00:00Z","labels":{},"replication":{"userManaged":{}}}]}"#,
            ),
            Route::get(
                "/v1/projects/my-project/secrets?pageSize=100",
                200,
                r#"{"secrets":[{"name":"projects/12345/secrets/db-pass","createTime":"2025-01-01T00:00:00Z","expireTime":"2027-01-01T00:00:00Z","labels":{"owner":"payments","environment":"production"},"rotation":{"rotationPeriod":"2592000s","nextRotationTime":"2026-02-01T00:00:00Z"},"replication":{"automatic":{}}}],"nextPageToken":"next"}"#,
            ),
        ];
        let api = MockApi::start(routes).await;
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector(&api, false)
            .discover(&scan_context(detector))
            .await
            .unwrap();
        assert!(!discovery.partial, "{:?}", discovery.notes);
        assert_eq!(discovery.occurrences.len(), 2);
        let db = discovery
            .occurrences
            .iter()
            .find(|occ| occ.location == "projects/my-project/secrets/db-pass")
            .unwrap();
        assert_eq!(db.storage_kind, GCP_SECRET_MANAGER);
        assert_eq!(db.kind(), OccurrenceKind::Reference);
        assert_eq!(db.account.as_deref(), Some("my-project"));
        assert_eq!(db.rotation_interval_days, Some(30));
        assert!(db.expires_at.is_some());
        assert_eq!(
            db.metadata.get("replication").map(String::as_str),
            Some("automatic")
        );
        api.stop();
    }

    #[tokio::test]
    async fn reads_latest_payload_when_enabled() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("gcp-s3cr3t-value");
        let routes = vec![
            Route::get(
                "/v1/projects/my-project/secrets?pageSize=100",
                200,
                r#"{"secrets":[{"name":"projects/12345/secrets/db-pass","createTime":"2025-01-01T00:00:00Z","labels":{}}]}"#,
            ),
            Route::get(
                "/v1/projects/my-project/secrets/db-pass/versions/latest:access",
                200,
                format!(r#"{{"name":"projects/12345/secrets/db-pass/versions/1","payload":{{"data":"{encoded}"}}}}"#),
            ),
        ];
        let api = MockApi::start(routes).await;
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector(&api, true)
            .discover(&scan_context(detector))
            .await
            .unwrap();
        assert_eq!(discovery.occurrences.len(), 1);
        let db = &discovery.occurrences[0];
        assert_eq!(db.kind(), OccurrenceKind::Value);
        assert_eq!(db.secret.as_ref().unwrap().as_str(), "gcp-s3cr3t-value");
        api.stop();
    }

    #[test]
    fn parses_rotation_periods() {
        assert_eq!(period_days("2592000s"), Some(30));
        assert_eq!(period_days("86400s"), Some(1));
        assert_eq!(period_days("3600s"), None);
        assert_eq!(period_days("invalid"), None);
    }
}
