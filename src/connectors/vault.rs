//! HashiCorp Vault connector (KV v2).
//!
//! Secrets are listed recursively through the metadata endpoints. Metadata
//! discovery reads creation time, version state and custom metadata; values are
//! only read with `read_values: true`. Every request is a `LIST` or `GET`.
//!
//! Required policy (read-only): `list` on `<mount>/metadata/*`,
//! `read` on `<mount>/metadata/*` and `auth/token/lookup-self`; add `read` on
//! `<mount>/data/*` to read values.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::Value;

use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::connectors::common::{flexible_date, tags_of};
use crate::connectors::http_util::{
    build_client, describe_status, get_json, request_json, status_error, token_from_env,
    trim_slash, validate_endpoint,
};
use crate::core::detection::{walk_json, Classified};
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::HASHICORP_VAULT;
use crate::models::common::{Confidence, CredentialType, OccurrenceKind};
use crate::models::{Evidence, RawOccurrence, Source};

/// Maximum directory nesting traversed.
const MAX_DEPTH: usize = 32;

pub struct VaultConnector {
    source: Source,
}

impl VaultConnector {
    pub const PROVIDER: &'static str = "vault";

    pub fn new(source: &Source) -> Self {
        VaultConnector {
            source: source.clone(),
        }
    }

    fn base(&self) -> Result<String> {
        let url = self
            .source
            .opt_str("url")
            .or_else(|| std::env::var("VAULT_ADDR").ok())
            .map(|url| trim_slash(&url).to_string())
            .ok_or_else(|| {
                Error::InvalidInput(
                    "Vault sources need `url` (or the VAULT_ADDR environment variable)".to_string(),
                )
            })?;
        validate_endpoint(&url, "Vault")?;
        Ok(url)
    }

    fn token(&self) -> Result<String> {
        token_from_env(
            &self
                .source
                .opt_str("token_env")
                .unwrap_or_else(|| "VAULT_TOKEN".to_string()),
        )
    }

    fn ca_cert(&self) -> Option<PathBuf> {
        self.source.opt_str("ca_cert").map(PathBuf::from)
    }

    fn headers(&self, token: &str) -> Vec<(&'static str, String)> {
        let mut headers = vec![("X-Vault-Token", token.to_string())];
        if let Some(namespace) = self.source.opt_str("namespace") {
            headers.push(("X-Vault-Namespace", namespace));
        }
        headers
    }

    fn mount(&self) -> String {
        self.source
            .opt_str("mount")
            .unwrap_or_else(|| "secret".to_string())
    }

    fn prefix(&self) -> String {
        let prefix = self.source.opt_str("path").unwrap_or_default();
        let prefix = prefix.trim_matches('/');
        if prefix.is_empty() {
            String::new()
        } else {
            format!("{prefix}/")
        }
    }

    /// Depth-first listing of every secret path under `path`.
    fn walk<'a>(
        &'a self,
        client: &'a reqwest::Client,
        headers: &'a [(&'static str, String)],
        base: &'a str,
        mount: &'a str,
        path: String,
        depth: usize,
        out: &'a mut Vec<String>,
        limit: usize,
        discovery: &'a mut Discovery,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if depth > MAX_DEPTH {
                discovery.partial = true;
                discovery.note(format!(
                    "{path}: nested deeper than {MAX_DEPTH} levels; not traversed"
                ));
                return Ok(());
            }
            let url = format!("{base}/v1/{mount}/metadata/{path}?list=true");
            let (status, body) = request_json(client, "LIST", &url, headers).await?;
            match status.as_u16() {
                404 => return Ok(()),
                403 => {
                    discovery.partial = true;
                    discovery.note(format!(
                        "{path}: list denied (HTTP 403); the token needs `list` on {mount}/metadata/*"
                    ));
                    discovery.event(format!("LIST {mount}/metadata/{path}"), "denied", None);
                    return Ok(());
                }
                status if !(200..300).contains(&status) => {
                    return Err(status_error(
                        &format!("list {mount}/metadata/{path}"),
                        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    ))
                }
                _ => {}
            }
            let keys: Vec<String> = body
                .pointer("/data/keys")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            discovery.event(
                format!("LIST {mount}/metadata/{path}"),
                "ok",
                Some(format!("{} keys", keys.len())),
            );
            for key in keys {
                if out.len() >= limit {
                    discovery.partial = true;
                    discovery.note(format!("stopped at {limit} secrets (resource limit)"));
                    return Ok(());
                }
                if key.ends_with('/') {
                    let child = format!("{path}{key}");
                    self.walk(
                        client,
                        headers,
                        base,
                        mount,
                        child,
                        depth + 1,
                        out,
                        limit,
                        discovery,
                    )
                    .await?;
                } else {
                    out.push(format!("{path}{key}"));
                }
            }
            Ok(())
        })
    }
}

/// Maximum age implied by a Vault duration such as `720h`, in whole days.
fn duration_days(text: &str) -> Option<u32> {
    let mut hours = 0.0f64;
    let mut number = String::new();
    let mut unit = String::new();
    // The sentinel flushes the last component.
    for character in format!("{}#", text.trim()).chars() {
        if character.is_ascii_digit() || character == '.' {
            if !unit.is_empty() {
                hours += component(&number, &unit);
                number.clear();
                unit.clear();
            }
            number.push(character);
        } else if character == '#' {
            hours += component(&number, &unit);
        } else {
            unit.push(character);
        }
    }
    let days = (hours / 24.0).floor() as u32;
    (days > 0).then_some(days)
}

fn component(number: &str, unit: &str) -> f64 {
    let value: f64 = number.parse().unwrap_or(0.0);
    match unit {
        "h" => value,
        "m" => value / 60.0,
        "s" => value / 3600.0,
        _ => 0.0,
    }
}

fn occurrence(
    resource_id: &str,
    location: &str,
    classified: Option<&Classified>,
    credential_type: CredentialType,
    tags: BTreeMap<String, String>,
    metadata: BTreeMap<String, String>,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    rotation_interval_days: Option<u32>,
    read_values: bool,
    ctx: &ScanContext,
) -> RawOccurrence {
    RawOccurrence {
        provider: VaultConnector::PROVIDER.to_string(),
        storage_kind: HASHICORP_VAULT.to_string(),
        kind: Some(if classified.is_some() {
            OccurrenceKind::Value
        } else {
            OccurrenceKind::Reference
        }),
        resource_type: "kv_v2_secret".to_string(),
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
        rotation_interval_days,
        metadata,
        evidence: vec![
            Evidence::new(
                "identity",
                "vault",
                Confidence::High,
                if read_values { "vault-api:value" } else { "vault-api:metadata" },
                ctx.now,
            )
            .limited(if read_values {
                "Secret value read from Vault solely to compute its fingerprint."
            } else {
                "Secret values were not read (read_values = false); correlation with other copies is unknown."
            }),
            Evidence::new("location", "vault", Confidence::High, "vault-api:metadata", ctx.now),
        ],
        ..Default::default()
    }
}

#[async_trait]
impl Connector for VaultConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        let base = self.base()?;
        let token = self.token()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(30))?;
        let (status, body) = get_json(
            &client,
            &format!("{base}/v1/auth/token/lookup-self"),
            &self.headers(&token),
        )
        .await?;
        if !status.is_success() {
            return Err(status_error("Vault token lookup", status));
        }
        let name = body
            .pointer("/data/display_name")
            .and_then(Value::as_str)
            .unwrap_or("(unknown)");
        Ok(AuthInfo {
            identity: Some(format!("Vault token {name} at {base}")),
            notes: Vec::new(),
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let base = self.base()?;
        let mount = self.mount();
        let token = self.token()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(60))?;
        let headers = self.headers(&token);
        let read_values = self.source.opt_bool("read_values", false);
        let mut discovery = Discovery::default();

        let mut paths = Vec::new();
        let prefix = self.prefix();
        self.walk(
            &client,
            &headers,
            &base,
            &mount,
            prefix,
            0,
            &mut paths,
            ctx.max_resources,
            &mut discovery,
        )
        .await?;

        for path in &paths {
            let resource_id = format!("{mount}/{path}");
            let location = format!("{mount}/metadata/{path}");
            let (status, body) =
                get_json(&client, &format!("{base}/v1/{location}"), &headers).await?;
            if !status.is_success() {
                discovery.partial = true;
                discovery.note(format!(
                    "{location}: metadata unavailable ({})",
                    describe_status(status)
                ));
                continue;
            }
            let data = body.get("data").cloned().unwrap_or(Value::Null);
            let mut tags = tags_of(data.get("custom_metadata"));
            let created_at = data
                .get("created_time")
                .and_then(Value::as_str)
                .and_then(flexible_date);
            let current_version = data.get("current_version").and_then(Value::as_i64);
            let destroyed = current_version
                .and_then(|version| {
                    data.pointer(&format!("/versions/{version}/destroyed"))
                        .and_then(Value::as_bool)
                })
                .unwrap_or(false);
            if destroyed {
                tags.insert("destroyed".to_string(), "true".to_string());
            }
            let rotation_interval_days = data
                .get("delete_version_after")
                .and_then(Value::as_str)
                .and_then(duration_days);
            let mut metadata = BTreeMap::new();
            for key in ["current_version", "max_versions", "oldest_version"] {
                if let Some(value) = data.get(key).and_then(Value::as_i64) {
                    metadata.insert(key.to_string(), value.to_string());
                }
            }
            if let Some(value) = data.get("delete_version_after").and_then(Value::as_str) {
                metadata.insert("delete_version_after".to_string(), value.to_string());
            }

            let mut occurrences: Vec<RawOccurrence> = Vec::new();
            if read_values && !destroyed {
                let (status, body) =
                    get_json(&client, &format!("{base}/v1/{mount}/data/{path}"), &headers).await?;
                if status.is_success() {
                    if let Some(secret_data) = body.pointer("/data/data") {
                        for classified in walk_json("", secret_data, ctx.detector, false) {
                            let mut raw = occurrence(
                                &resource_id,
                                &location,
                                Some(&classified),
                                classified.credential_type,
                                tags.clone(),
                                metadata.clone(),
                                created_at,
                                rotation_interval_days,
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
                    &resource_id,
                    &location,
                    None,
                    CredentialType::GenericSecret,
                    tags,
                    metadata,
                    created_at,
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
                paths.len(),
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

    /// Metadata-mode routes: listing (LIST) and metadata (GET).
    fn metadata_routes() -> Vec<Route> {
        vec![
            Route::get(
                "/v1/auth/token/lookup-self",
                200,
                r#"{"data":{"display_name":"ssi-reader"}}"#,
            ),
            Route::get(
                "/v1/secret/metadata/prod/",
                200,
                r#"{"data":{"keys":["db"]}}"#,
            )
            .method("LIST"),
            Route::get(
                "/v1/secret/metadata/",
                200,
                r#"{"data":{"keys":["prod/","shared/config"]}}"#,
            )
            .method("LIST"),
            Route::get(
                "/v1/secret/metadata/prod/db",
                200,
                r#"{"data":{"created_time":"2025-01-01T00:00:00Z","current_version":2,"custom_metadata":{"owner":"payments","environment":"production"},"delete_version_after":"720h","max_versions":5,"versions":{"1":{"created_time":"2024-01-01T00:00:00Z"},"2":{"created_time":"2025-01-01T00:00:00Z","destroyed":false}}}}"#,
            ),
            Route::get(
                "/v1/secret/metadata/shared/config",
                200,
                r#"{"data":{"created_time":"2025-02-01T00:00:00Z","current_version":1,"custom_metadata":{},"delete_version_after":"0s","versions":{"1":{"created_time":"2025-02-01T00:00:00Z","destroyed":true}}}}"#,
            ),
        ]
    }

    fn connector(api: &MockApi, read_values: bool) -> VaultConnector {
        std::env::set_var("SSI_TEST_VAULT_TOKEN", "hvs.test-token");
        let mut options = vec![
            ("url", json!(api.base_url)),
            ("token_env", json!("SSI_TEST_VAULT_TOKEN")),
        ];
        if read_values {
            options.push(("read_values", json!(true)));
        }
        VaultConnector::new(&source("vault", "vault", &options))
    }

    #[tokio::test]
    async fn lists_secrets_recursively_in_metadata_mode() {
        let api = MockApi::start(metadata_routes()).await;
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector(&api, false)
            .discover(&scan_context(detector))
            .await
            .unwrap();
        assert!(!discovery.partial, "{:?}", discovery.notes);
        let mut ids: Vec<&str> = discovery
            .occurrences
            .iter()
            .map(|occurrence| occurrence.resource_id.as_str())
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["secret/prod/db", "secret/shared/config"]);
        let db = discovery
            .occurrences
            .iter()
            .find(|occurrence| occurrence.resource_id == "secret/prod/db")
            .unwrap();
        assert_eq!(db.kind(), OccurrenceKind::Reference);
        assert!(db.secret.is_none());
        assert_eq!(db.tags.get("owner").map(String::as_str), Some("payments"));
        assert_eq!(db.rotation_interval_days, Some(30));
        let config = discovery
            .occurrences
            .iter()
            .find(|occurrence| occurrence.resource_id == "secret/shared/config")
            .unwrap();
        assert_eq!(
            config.tags.get("destroyed").map(String::as_str),
            Some("true")
        );
        api.stop();
    }

    #[tokio::test]
    async fn reads_values_when_enabled() {
        let mut routes = metadata_routes();
        routes.push(Route::get(
            "/v1/secret/data/prod/db",
            200,
            r#"{"data":{"data":{"password":"p@ss-word-1","host":"db.example.com"},"metadata":{"version":2}}}"#,
        ));
        let api = MockApi::start(routes).await;
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector(&api, true)
            .discover(&scan_context(detector))
            .await
            .unwrap();
        let db: Vec<&RawOccurrence> = discovery
            .occurrences
            .iter()
            .filter(|occurrence| occurrence.resource_id == "secret/prod/db")
            .collect();
        assert_eq!(db.len(), 1, "only the password field is a credential");
        assert_eq!(db[0].kind(), OccurrenceKind::Value);
        assert_eq!(db[0].field.as_deref(), Some("password"));
        assert_eq!(db[0].secret.as_ref().unwrap().as_str(), "p@ss-word-1");
        api.stop();
    }

    #[test]
    fn parses_vault_durations() {
        assert_eq!(duration_days("720h"), Some(30));
        assert_eq!(duration_days("8760h"), Some(365));
        assert_eq!(duration_days("0s"), None);
        assert_eq!(duration_days("30m"), None);
    }
}
