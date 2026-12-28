use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use serde_json::Value;

use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::connectors::http_util::{
    bearer, build_client, get_json, status_error, token_from_env, trim_slash, validate_endpoint,
};
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::JENKINS_CREDENTIAL;
use crate::models::common::{Confidence, CredentialType, OccurrenceKind};
use crate::models::{Evidence, RawOccurrence, Source};

pub struct JenkinsConnector {
    source: Source,
}

impl JenkinsConnector {
    pub const PROVIDER: &'static str = "jenkins";

    pub fn new(source: &Source) -> Self {
        JenkinsConnector {
            source: source.clone(),
        }
    }

    fn base_url(&self) -> Result<String> {
        let url = self
            .source
            .opt_str("url")
            .map(|url| trim_slash(&url).to_string())
            .ok_or_else(|| Error::InvalidInput("Jenkins sources need `url`".to_string()))?;
        validate_endpoint(&url, "Jenkins")?;
        Ok(url)
    }

    fn store(&self) -> String {
        self.source
            .opt_str("store")
            .unwrap_or_else(|| "system".to_string())
    }

    fn domain(&self) -> String {
        self.source
            .opt_str("domain")
            .unwrap_or_else(|| "_".to_string())
    }

    fn ca_cert(&self) -> Option<PathBuf> {
        self.source.opt_str("ca_cert").map(PathBuf::from)
    }

    fn auth_headers(&self) -> Result<Vec<(&'static str, String)>> {
        let token = token_from_env(
            &self
                .source
                .opt_str("token_env")
                .unwrap_or_else(|| "JENKINS_TOKEN".to_string()),
        )?;
        if let Some(user) = self.source.opt_str("user") {
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(format!("{user}:{token}").as_bytes());
            Ok(vec![(
                reqwest::header::AUTHORIZATION.as_str(),
                format!("Basic {encoded}"),
            )])
        } else {
            Ok(bearer(&token))
        }
    }
}

fn credential_type_for(type_name: &str) -> CredentialType {
    let lower = type_name.to_ascii_lowercase();
    if lower.contains("ssh") || lower.contains("private key") {
        CredentialType::PrivateKey
    } else if lower.contains("password") {
        CredentialType::Password
    } else if lower.contains("token") {
        CredentialType::Token
    } else if lower.contains("secret text") || lower.contains("api key") {
        CredentialType::ApiKey
    } else {
        CredentialType::GenericSecret
    }
}

#[async_trait]
impl Connector for JenkinsConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        let base_url = self.base_url()?;
        let headers = self.auth_headers()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(30))?;
        let url = format!("{base_url}/whoAmI/api/json");
        let (status, body) = get_json(&client, &url, &headers).await?;
        if !status.is_success() {
            return Err(status_error("Jenkins authentication check", status));
        }
        let authenticated = body
            .get("authenticated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !authenticated {
            return Err(Error::Connector(
                "Jenkins returned unauthenticated session; check `user` and token".to_string(),
            ));
        }
        let name = body
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("(unknown)");
        Ok(AuthInfo {
            identity: Some(format!("Jenkins user {name} at {base_url}")),
            notes: Vec::new(),
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let base_url = self.base_url()?;
        let store = self.store();
        let domain = self.domain();
        let headers = self.auth_headers()?;
        let client = build_client(self.ca_cert().as_deref(), Duration::from_secs(60))?;
        let mut discovery = Discovery::default();

        let tree = "credentials[id,typeName,displayName,description,scope,fingerprint]";
        let url =
            format!("{base_url}/credentials/store/{store}/domain/{domain}/api/json?tree={tree}");
        let (status, body) = get_json(&client, &url, &headers).await?;
        if status.as_u16() == 403 {
            discovery.partial = true;
            discovery.note(
                "listing Jenkins credentials denied (HTTP 403); grant `Credentials/View`"
                    .to_string(),
            );
            discovery.event(
                format!("GET /credentials/store/{store}/domain/{domain}/api/json"),
                "denied",
                None,
            );
            return Ok(discovery);
        }
        if !status.is_success() {
            return Err(status_error("Jenkins list credentials", status));
        }

        let items = body
            .get("credentials")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        discovery.event(
            format!("GET /credentials/store/{store}/domain/{domain}/api/json"),
            "ok",
            Some(format!("{} credentials", items.len())),
        );

        let mut count = 0usize;
        for item in &items {
            if count >= ctx.max_resources {
                discovery.partial = true;
                discovery.note(format!(
                    "stopped at {} credentials (resource limit)",
                    ctx.max_resources
                ));
                break;
            }
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                continue;
            };
            count += 1;
            let type_name = item
                .get("typeName")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let resource_id = format!("{store}/{domain}/{id}");
            let location = format!("credentials/store/{store}/domain/{domain}/{id}");

            let mut metadata = BTreeMap::new();
            metadata.insert("jenkins_url".to_string(), base_url.clone());
            metadata.insert("store".to_string(), store.clone());
            metadata.insert("domain".to_string(), domain.clone());
            metadata.insert("type_name".to_string(), type_name.to_string());
            for key in ["displayName", "description", "scope"] {
                if let Some(value) = item.get(key).and_then(Value::as_str) {
                    if !value.is_empty() {
                        metadata.insert(key.to_ascii_lowercase(), value.to_string());
                    }
                }
            }

            discovery.occurrences.push(RawOccurrence {
                provider: JenkinsConnector::PROVIDER.to_string(),
                storage_kind: JENKINS_CREDENTIAL.to_string(),
                kind: Some(OccurrenceKind::Reference),
                resource_type: "jenkins_credential".to_string(),
                resource_id,
                location,
                credential_type: Some(credential_type_for(type_name)),
                metadata,
                evidence: vec![
                    Evidence::new(
                        "identity",
                        "jenkins",
                        Confidence::High,
                        "jenkins-api:metadata",
                        ctx.now,
                    )
                    .limited(
                        "Jenkins never exposes credential values through its API; correlation with other copies is unavailable.",
                    ),
                    Evidence::new(
                        "location",
                        "jenkins",
                        Confidence::High,
                        "jenkins-api:metadata",
                        ctx.now,
                    ),
                ],
                ..Default::default()
            });
        }

        discovery.note(
            "metadata-only discovery: Jenkins does not expose credential values via its REST API"
                .to_string(),
        );
        discovery.event(
            "scan",
            "ok",
            Some(format!(
                "{} credentials, {} ms",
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

    fn connector(api: &MockApi) -> JenkinsConnector {
        std::env::set_var("SSI_TEST_JENKINS_TOKEN", "jenkins-api-token");
        JenkinsConnector::new(&source(
            "jenkins",
            "jenkins",
            &[
                ("url", json!(api.base_url)),
                ("user", json!("ci-reader")),
                ("token_env", json!("SSI_TEST_JENKINS_TOKEN")),
            ],
        ))
    }

    #[tokio::test]
    async fn authenticates_and_lists_credential_metadata() {
        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"ci-reader:jenkins-api-token")
        );
        let routes = vec![
            Route::get(
                "/whoAmI/api/json",
                200,
                r#"{"authenticated":true,"name":"ci-reader"}"#,
            )
            .when_header("authorization", &expected_auth),
            Route::get(
                "/credentials/store/system/domain/_/api/json",
                200,
                r#"{"credentials":[
                    {"id":"deploy-ssh","typeName":"SSH Username with private key","displayName":"deploy (SSH)","description":"Prod deploy key","scope":"GLOBAL"},
                    {"id":"db-creds","typeName":"Username with password","displayName":"db-user","scope":"GLOBAL"},
                    {"id":"slack-hook","typeName":"Secret text","displayName":"slack-hook","scope":"SYSTEM"}
                ]}"#,
            )
            .when_header("authorization", &expected_auth),
        ];
        let api = MockApi::start(routes).await;
        let conn = connector(&api);
        let auth = conn.authenticate().await.unwrap();
        assert!(auth.identity.unwrap().contains("ci-reader"));

        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = conn.discover(&scan_context(detector)).await.unwrap();
        assert!(!discovery.partial, "{:?}", discovery.notes);
        assert_eq!(discovery.occurrences.len(), 3);

        let ssh = discovery
            .occurrences
            .iter()
            .find(|occ| occ.resource_id == "system/_/deploy-ssh")
            .unwrap();
        assert_eq!(ssh.storage_kind, JENKINS_CREDENTIAL);
        assert_eq!(ssh.kind(), OccurrenceKind::Reference);
        assert!(ssh.secret.is_none());
        assert_eq!(ssh.credential_type, Some(CredentialType::PrivateKey));

        let db = discovery
            .occurrences
            .iter()
            .find(|occ| occ.resource_id == "system/_/db-creds")
            .unwrap();
        assert_eq!(db.credential_type, Some(CredentialType::Password));

        let slack = discovery
            .occurrences
            .iter()
            .find(|occ| occ.resource_id == "system/_/slack-hook")
            .unwrap();
        assert_eq!(slack.credential_type, Some(CredentialType::ApiKey));
        api.stop();
    }

    #[tokio::test]
    async fn handles_forbidden_store_as_partial() {
        let api = MockApi::start(vec![Route::get(
            "/credentials/store/system/domain/_/api/json",
            403,
            r#"{"message":"forbidden"}"#,
        )])
        .await;
        let detector = Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()));
        let discovery = connector(&api)
            .discover(&scan_context(detector))
            .await
            .unwrap();
        assert!(discovery.partial);
        assert!(discovery.occurrences.is_empty());
        api.stop();
    }
}
