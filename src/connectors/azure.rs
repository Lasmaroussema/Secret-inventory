use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::Value;

use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::connectors::common::tags_of;
use crate::connectors::http_util::{
    bearer, build_client, describe_status, get_json, status_error, token_from_env, trim_slash,
    validate_endpoint,
};
use crate::core::detection::{classify_blob, Classified};
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::AZURE_KEY_VAULT;
use crate::models::common::{epoch_to_utc, Confidence, CredentialType, OccurrenceKind};
use crate::models::{Evidence, RawOccurrence, Source};

const DEFAULT_API_VERSION: &str = "7.4";

pub struct AzureKeyVaultConnector {
    source: Source,
}

impl AzureKeyVaultConnector {
    pub const PROVIDER: &'static str = "azure";

    pub fn new(source: &Source) -> Self {
        AzureKeyVaultConnector {
            source: source.clone(),
        }
    }

    fn vault_url(&self) -> Result<String> {
        let url = self
            .source
            .opt_str("vault_url")
            .map(|url| trim_slash(&url).to_string())
            .ok_or_else(|| {
                Error::InvalidInput("Azure Key Vault sources need `vault_url`".to_string())
            })?;
        validate_endpoint(&url, "Azure Key Vault")?;
        Ok(url)
    }

    fn token(&self) -> Result<String> {
        token_from_env(
            &self
                .source
                .opt_str("token_env")
                .unwrap_or_else(|| "AZURE_ACCESS_TOKEN".to_string()),
        )
    }

    fn api_version(&self) -> String {
        self.source
            .opt_str("api_version")
            .unwrap_or_else(|| DEFAULT_API_VERSION.to_string())
    }

    fn ca_cert(&self) -> Option<PathBuf> {
        self.source.opt_str("ca_cert").map(PathBuf::from)
    }
}

fn secret_name_from_id(id: &str) -> &str {
    id.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(id)
}

#[allow(clippy::too_many_arguments)]
fn occurrence(
    resource_id: &str,
    location: &str,
    classified: Option<&Classified>,
    credential_type: CredentialType,
    tags: BTreeMap<String, String>,
    metadata: BTreeMap<String, String>,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    modified_at: Option<chrono::DateTime<chrono::Utc>>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    read_values: bool,
    ctx: &ScanContext,
) -> RawOccurrence {
    RawOccurrence {
        provider: AzureKeyVaultConnector::PROVIDER.to_string(),
        storage_kind: AZURE_KEY_VAULT.to_string(),
        kind: Some(if classified.is_some() {
            OccurrenceKind::Value
        } else {
            OccurrenceKind::Reference
        }),
        resource_type: "key_vault_secret".to_string(),
        resource_id: resource_id.to_string(),
        location: location.to_string(),
        field: classified
            .map(|classified| classified.field.trim_start_matches('/').to_string())
            .filter(|field| !field.is_empty()),
        secret: classified.map(|classified| classified.secret.clone()),
        credential_type: Some(credential_type),
        is_placeholder: classified.is_some_and(|classified| classified.is_placeholder),
        tags,
        created_at,
        modified_at,
        expires_at,
        metadata,
        evidence: vec![
            Evidence::new(
                "identity",
                "azure",
                Confidence::High,
                if read_values {
                    "azure-kv:value"
                } else {
                    "azure-kv:metadata"
                },
                ctx.now,
            )
            .limited(if read_values {
                "Secret value read from Azure Key Vault solely to compute its fingerprint."
            } else {
                "Secret values were not read (read_values = false); correlation with other copies is unknown."
            }),
            Evidence::new(
                "location",
                "azure",
                Confidence::High,
                "azure-kv:metadata",
                ctx.now,
            ),
        ],
        ..Default::default()
    }
}

#[async_trait]
impl Connector for AzureKeyVaultConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        let vault_url = self.vault_url()?;
        let token = self.token()?;
        let api_version = self.api_version();
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(30))?;
        let url = format!("{vault_url}/secrets?api-version={api_version}&maxresults=1");
        let (status, _) = get_json(&client, &url, &bearer(&token)).await?;
        if !status.is_success() {
            return Err(status_error("Azure Key Vault secret listing", status));
        }
        Ok(AuthInfo {
            identity: Some(format!("Azure Key Vault {vault_url}")),
            notes: Vec::new(),
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let vault_url = self.vault_url()?;
        let token = self.token()?;
        let api_version = self.api_version();
        let read_values = self.source.opt_bool("read_values", false);
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(60))?;
        let headers = bearer(&token);
        let mut discovery = Discovery::default();

        let mut items: Vec<Value> = Vec::new();
        let mut next_url = Some(format!("{vault_url}/secrets?api-version={api_version}"));
        while let Some(url) = next_url.take() {
            validate_endpoint(&url, "Azure Key Vault")?;
            let (status, body) = get_json(&client, &url, &headers).await?;
            if status.as_u16() == 403 {
                discovery.partial = true;
                discovery.note(
                    "listing secrets denied (HTTP 403); grant `secrets/list` on the vault"
                        .to_string(),
                );
                discovery.event("GET /secrets", "denied", None);
                break;
            }
            if !status.is_success() {
                return Err(status_error("Azure Key Vault list secrets", status));
            }
            let page = body
                .get("value")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            discovery.event(
                "GET /secrets",
                "ok",
                Some(format!("{} secrets", page.len())),
            );
            for item in page {
                if items.len() >= ctx.max_resources {
                    discovery.partial = true;
                    discovery.note(format!(
                        "stopped at {} secrets (resource limit)",
                        ctx.max_resources
                    ));
                    break;
                }
                items.push(item);
            }
            if items.len() >= ctx.max_resources {
                break;
            }
            next_url = body
                .get("nextLink")
                .and_then(Value::as_str)
                .filter(|link| !link.is_empty())
                .map(str::to_string);
        }

        for item in &items {
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                continue;
            };
            let name = secret_name_from_id(id);
            let location = format!("secrets/{name}");
            let mut tags = tags_of(item.get("tags"));
            let attrs = item.get("attributes").unwrap_or(&Value::Null);
            let enabled = attrs.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            if !enabled {
                tags.insert("enabled".to_string(), "false".to_string());
            }
            let created_at = attrs.get("created").and_then(Value::as_i64).and_then(epoch_to_utc);
            let modified_at = attrs.get("updated").and_then(Value::as_i64).and_then(epoch_to_utc);
            let expires_at = attrs.get("exp").and_then(Value::as_i64).and_then(epoch_to_utc);

            let mut metadata = BTreeMap::new();
            metadata.insert("vault_url".to_string(), vault_url.clone());
            metadata.insert("enabled".to_string(), enabled.to_string());
            if let Some(content_type) = item.get("contentType").and_then(Value::as_str) {
                if !content_type.is_empty() {
                    metadata.insert("content_type".to_string(), content_type.to_string());
                }
            }
            if let Some(nbf) = attrs.get("nbf").and_then(Value::as_i64).and_then(epoch_to_utc) {
                metadata.insert("not_before".to_string(), crate::models::common::ts(&nbf));
            }

            let mut occurrences: Vec<RawOccurrence> = Vec::new();
            if read_values && enabled {
                let value_url = format!("{id}?api-version={api_version}");
                let (status, body) = get_json(&client, &value_url, &headers).await?;
                if status.is_success() {
                    if let Some(secret_text) = body.get("value").and_then(Value::as_str) {
                        let secret_buf = zeroize::Zeroizing::new(secret_text.to_string());
                        for classified in classify_blob(name, &secret_buf, ctx.detector, true) {
                            let mut raw = occurrence(
                                id,
                                &location,
                                Some(&classified),
                                classified.credential_type,
                                tags.clone(),
                                metadata.clone(),
                                created_at,
                                modified_at,
                                expires_at,
                                read_values,
                                ctx,
                            );
                            raw.identity_hint = classified.identity_hint.clone();
                            raw.metadata.extend(classified.metadata.clone());
                            occurrences.push(raw);
                        }
                    }
                } else {
                    discovery.note(format!(
                        "{location}: value not readable ({})",
                        describe_status(status)
                    ));
                }
            }
            if occurrences.is_empty() {
                occurrences.push(occurrence(
                    id,
                    &location,
                    None,
                    CredentialType::GenericSecret,
                    tags,
                    metadata,
                    created_at,
                    modified_at,
                    expires_at,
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
                items.len(),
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
    use crate::connectors::test_support::{scan_context, source};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn start_azure_mock(
        build_response: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let base_clone = base.clone();
        let build = std::sync::Arc::new(build_response);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let base_clone = base_clone.clone();
                let build = build.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let read = socket.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..read]);
                    let target = head.split_whitespace().nth(1).unwrap_or("/");
                    let (status, body) = build(&base_clone, target);
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (base, task)
    }

    fn connector(base_url: &str, read_values: bool) -> AzureKeyVaultConnector {
        std::env::set_var("SSI_TEST_AZURE_TOKEN", "eyJ-test-azure-token");
        let mut options = vec![
            ("vault_url", json!(base_url)),
            ("token_env", json!("SSI_TEST_AZURE_TOKEN")),
        ];
        if read_values {
            options.push(("read_values", json!(true)));
        }
        AzureKeyVaultConnector::new(&source("azure", "azure", &options))
    }

    #[tokio::test]
    async fn lists_secrets_with_pagination_in_metadata_mode() {
        let (base, task) = start_azure_mock(|base, target| match target {
            "/secrets?api-version=7.4" => (
                200,
                format!(
                    r#"{{"value":[{{"id":"{base}/secrets/db-password","contentType":"text/plain","attributes":{{"enabled":true,"created":1735689600,"updated":1735776000,"exp":1767225600}},"tags":{{"owner":"payments","environment":"production"}}}}],"nextLink":"{base}/secrets?api-version=7.4&page=2"}}"#
                ),
            ),
            "/secrets?api-version=7.4&page=2" => (
                200,
                format!(
                    r#"{{"value":[{{"id":"{base}/secrets/old-key","attributes":{{"enabled":false,"created":1704067200,"updated":1704067200}},"tags":{{}}}}]}}"#
                ),
            ),
            _ => (404, r#"{"error":"not found"}"#.to_string()),
        })
        .await;
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector(&base, false)
            .discover(&scan_context(detector))
            .await
            .unwrap();
        assert!(!discovery.partial, "{:?}", discovery.notes);
        assert_eq!(discovery.occurrences.len(), 2);
        let db = discovery
            .occurrences
            .iter()
            .find(|occ| occ.location == "secrets/db-password")
            .unwrap();
        assert_eq!(db.storage_kind, AZURE_KEY_VAULT);
        assert_eq!(db.kind(), OccurrenceKind::Reference);
        assert!(db.secret.is_none());
        assert_eq!(db.tags.get("owner").map(String::as_str), Some("payments"));
        assert!(db.expires_at.is_some());
        let old = discovery
            .occurrences
            .iter()
            .find(|occ| occ.location == "secrets/old-key")
            .unwrap();
        assert_eq!(old.tags.get("enabled").map(String::as_str), Some("false"));
        task.abort();
    }

    #[tokio::test]
    async fn reads_enabled_values_and_skips_disabled() {
        let (base, task) = start_azure_mock(|base, target| match target {
            "/secrets?api-version=7.4" => (
                200,
                format!(
                    r#"{{"value":[{{"id":"{base}/secrets/db-password","attributes":{{"enabled":true}}}},{{"id":"{base}/secrets/disabled-key","attributes":{{"enabled":false}}}}]}}"#
                ),
            ),
            "/secrets/db-password?api-version=7.4" => (
                200,
                r#"{"value":"s3cr3t-azure-val"}"#.to_string(),
            ),
            _ => (404, r#"{"error":"not found"}"#.to_string()),
        })
        .await;
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector(&base, true)
            .discover(&scan_context(detector))
            .await
            .unwrap();
        let db = discovery
            .occurrences
            .iter()
            .find(|occ| occ.location == "secrets/db-password")
            .unwrap();
        assert_eq!(db.kind(), OccurrenceKind::Value);
        assert_eq!(db.secret.as_ref().unwrap().as_str(), "s3cr3t-azure-val");
        let disabled = discovery
            .occurrences
            .iter()
            .find(|occ| occ.location == "secrets/disabled-key")
            .unwrap();
        assert_eq!(disabled.kind(), OccurrenceKind::Reference);
        assert!(disabled.secret.is_none());
        task.abort();
    }
}
