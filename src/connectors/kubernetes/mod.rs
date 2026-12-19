//! Kubernetes connector.
//!
//! Lists Secrets through the Kubernetes API and, on request, reads their values
//! to fingerprint them. Only `list` and `get` requests are issued. Secrets are
//! linked to the workloads that reference them (pods and their controllers),
//! which also lets SSI report Secrets that no discovered workload uses.
//!
//! Required RBAC (read-only): `list` on Secrets in the selected namespaces and,
//! for dependency mapping, `list` on Pods.

pub mod kubeconfig;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::Value;

use self::kubeconfig::{Auth, ClusterConnection};
use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::connectors::common::{decode_base64, expiry_hint, flexible_date};
use crate::connectors::filesystem::manifest::{kubernetes_tags, type_for_secret_type};
use crate::connectors::http_util;
use crate::core::detection::classifier::type_for_key;
use crate::core::detection::classify_blob;
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::KUBERNETES_SECRET;
use crate::models::common::{Confidence, CredentialType, OccurrenceKind};
use crate::models::{Dependency, Evidence, Link, LinkTarget, RawOccurrence, Source};

const MAX_PAGES: usize = 200;
const PAGE_LIMIT: usize = 500;

pub struct KubernetesConnector {
    source: Source,
    /// Client and resolved credentials, set by `authenticate`.
    state: Mutex<Option<(reqwest::Client, ClusterConnection)>>,
}

impl KubernetesConnector {
    pub const PROVIDER: &'static str = "kubernetes";

    pub fn new(source: &Source) -> Self {
        KubernetesConnector {
            source: source.clone(),
            state: Mutex::new(None),
        }
    }

    /// Resolve the kubeconfig context and build an API client. Credentials stay
    /// in memory for the duration of the scan only.
    async fn connect(&self) -> Result<(reqwest::Client, ClusterConnection)> {
        let kubeconfig = self
            .source
            .opt_str("kubeconfig")
            .map(std::path::PathBuf::from);
        let context = self.source.opt_str("context");
        let allow_exec = self.source.opt_bool("allow_exec", true);
        let connection =
            kubeconfig::load(kubeconfig.as_deref(), context.as_deref(), allow_exec).await?;

        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(format!("ssi/{}", crate::VERSION))
            .danger_accept_invalid_certs(connection.insecure_skip_tls_verify);
        if let Some(ca) = &connection.ca_pem {
            let certificate = reqwest::Certificate::from_pem(ca).map_err(|_| {
                Error::Config("kubeconfig holds an invalid cluster CA certificate".to_string())
            })?;
            builder = builder.add_root_certificate(certificate);
        }
        if let Auth::ClientCertificate { cert_pem, key_pem } = &connection.auth {
            let mut pem = cert_pem.clone();
            pem.extend_from_slice(key_pem);
            let identity = reqwest::Identity::from_pem(&pem).map_err(|_| {
                Error::Config("kubeconfig holds an invalid client certificate or key".to_string())
            })?;
            builder = builder.identity(identity);
        }
        Ok((builder.build()?, connection))
    }

    fn token(connection: &ClusterConnection) -> Option<&str> {
        match &connection.auth {
            Auth::Token(token) => Some(token.as_str()),
            Auth::ClientCertificate { .. } => None,
        }
    }

    /// HTTP status embedded in a connector error, if any.
    fn status_of(error: &Error) -> Option<u16> {
        match error {
            Error::Connector(message) => match message.split("HTTP ").nth(1) {
                Some(rest) => rest.split_whitespace().next()?.parse().ok(),
                None => None,
            },
            _ => None,
        }
    }
}

fn field<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// List every item of a collection, following `continue` tokens with a bound.
async fn list_all(
    client: &reqwest::Client,
    connection: &ClusterConnection,
    path: &str,
    what: &str,
) -> Result<Vec<Value>> {
    let token = KubernetesConnector::token(connection);
    let mut items = Vec::new();
    let mut continuation: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let url = format!("{}{path}", connection.server);
        let mut request = client.get(&url).query(&[("limit", PAGE_LIMIT.to_string())]);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(continuation) = &continuation {
            request = request.query(&[("continue", continuation.as_str())]);
        }
        let response = request.send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(http_util::status_error(what, status));
        }
        let body: Value = response.json().await.unwrap_or(Value::Null);
        items.extend(
            body.pointer("/items")
                .and_then(Value::as_array)
                .map(|entries| entries.iter().cloned())
                .unwrap_or_default(),
        );
        continuation = body
            .pointer("/metadata/continue")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_string);
        if continuation.is_none() {
            return Ok(items);
        }
    }
    Err(Error::Connector(format!(
        "{what}: pagination exceeded {MAX_PAGES} pages; narrow the scope of the source"
    )))
}

/// Convert a Secret into occurrences: one per classified value, or a single
/// metadata-only occurrence when values are not read or not recognizable.
fn secret_occurrences(
    secret: &Value,
    connection: &ClusterConnection,
    ctx: &ScanContext,
    read_values: bool,
    references: usize,
    pods_complete: bool,
    unreadable: &mut usize,
) -> Vec<RawOccurrence> {
    let name = field(secret, "/metadata/name").unwrap_or("");
    let namespace = field(secret, "/metadata/namespace").unwrap_or("default");
    let secret_type = field(secret, "/type").unwrap_or("Opaque");
    let resource_id = format!("{namespace}/{name}");
    let mut tags = kubernetes_tags(
        secret.pointer("/metadata/labels"),
        secret.pointer("/metadata/annotations"),
    );
    // The last-applied annotation embeds the full manifest, values included.
    tags.retain(|key, _| key != "kubectl.kubernetes.io/last-applied-configuration");
    let expires_at = expiry_hint(&tags);
    let created_at = field(secret, "/metadata/creationTimestamp").and_then(flexible_date);
    let data_keys: Vec<String> = secret
        .get("data")
        .and_then(Value::as_object)
        .map(|entries| entries.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default();

    let base = |kind: OccurrenceKind, method: &str, limitation: &str| RawOccurrence {
        provider: KubernetesConnector::PROVIDER.to_string(),
        storage_kind: KUBERNETES_SECRET.to_string(),
        kind: Some(kind),
        resource_type: secret_type.to_string(),
        resource_id: resource_id.clone(),
        location: format!("api/v1/namespaces/{namespace}/secrets/{name}"),
        tags: tags.clone(),
        namespace: Some(namespace.to_string()),
        cluster: Some(connection.cluster.clone()),
        created_at,
        expires_at,
        evidence: vec![
            Evidence::new("identity", "kubernetes", Confidence::High, method, ctx.now)
                .limited(limitation),
            Evidence::new(
                "location",
                "kubernetes",
                Confidence::High,
                "kubernetes-api:secrets",
                ctx.now,
            ),
        ],
        ..Default::default()
    };

    let mut occurrences = Vec::new();
    if read_values {
        if let Some(entries) = secret.get("data").and_then(Value::as_object) {
            for (key, value) in entries {
                let Some(encoded) = value.as_str() else {
                    continue;
                };
                let Some(content) = decode_base64(encoded) else {
                    *unreadable += 1;
                    continue;
                };
                for classified in classify_blob(key, &content, ctx.detector, false) {
                    let mut raw = base(
                        OccurrenceKind::Value,
                        "kubernetes-api:value",
                        "Secret value read from the Kubernetes API solely to compute its fingerprint.",
                    );
                    raw.field = Some(classified.field.clone());
                    raw.secret = Some(classified.secret);
                    raw.credential_type = Some(classified.credential_type);
                    raw.identity_hint = classified.identity_hint;
                    raw.is_placeholder = classified.is_placeholder;
                    raw.metadata.extend(classified.metadata.clone());
                    occurrences.push(raw);
                }
            }
        }
    }

    if occurrences.is_empty() {
        let credential_type = match type_for_secret_type(secret_type) {
            CredentialType::Unknown => data_keys
                .iter()
                .map(|key| type_for_key(key))
                .max_by_key(|credential_type| credential_type.specificity())
                .unwrap_or(CredentialType::GenericSecret),
            other => other,
        };
        let mut raw = base(
            OccurrenceKind::Reference,
            "kubernetes-api:metadata",
            if read_values {
                "No value of this Secret matched a known credential key or format; only metadata was recorded."
            } else {
                "Secret values were not read (read_values = false); correlation with other copies is unknown."
            },
        );
        raw.credential_type = Some(credential_type);
        occurrences.push(raw);
    }

    for occurrence in &mut occurrences {
        occurrence
            .metadata
            .insert("secret_type".to_string(), secret_type.to_string());
        occurrence
            .metadata
            .insert("data_keys".to_string(), data_keys.join(","));
        if let Some(uid) = field(secret, "/metadata/uid") {
            occurrence
                .metadata
                .insert("uid".to_string(), uid.to_string());
        }
        occurrence
            .tags
            .insert("workload_references".to_string(), references.to_string());
        occurrence
            .metadata
            .insert("pod_scan_complete".to_string(), pods_complete.to_string());
    }
    occurrences
}

/// Workload behind a pod: its controller, with ReplicaSets mapped to Deployments.
fn workload_of(pod: &Value) -> (String, Confidence) {
    let owners = pod
        .pointer("/metadata/ownerReferences")
        .and_then(Value::as_array);
    let owner = owners
        .and_then(|owners| {
            owners
                .iter()
                .find(|owner| owner.get("controller").and_then(Value::as_bool) == Some(true))
        })
        .or_else(|| owners.and_then(|owners| owners.first()));
    let kind = owner
        .and_then(|owner| owner.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let name = owner
        .and_then(|owner| owner.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match (kind, name) {
        ("ReplicaSet", name) => {
            let deployment = name
                .rsplit_once('-')
                .map(|(prefix, _)| prefix)
                .unwrap_or(name);
            (format!("Deployment/{deployment}"), Confidence::Medium)
        }
        (kind, name) if !kind.is_empty() => (format!("{kind}/{name}"), Confidence::High),
        _ => (
            format!("Pod/{}", field(pod, "/metadata/name").unwrap_or("")),
            Confidence::High,
        ),
    }
}

/// Secrets a pod consumes, with the mechanism that links them.
fn pod_references(pod: &Value) -> BTreeSet<(String, Option<String>, String)> {
    let mut references = BTreeSet::new();
    let Some(spec) = pod.get("spec") else {
        return references;
    };
    let mut containers: Vec<&Value> = Vec::new();
    for list in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(items) = spec.get(list).and_then(Value::as_array) {
            containers.extend(items.iter());
        }
    }
    for container in containers {
        for variable in container
            .get("env")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(reference) = variable.pointer("/valueFrom/secretKeyRef") {
                if let (Some(name), Some(key)) = (
                    reference.get("name").and_then(Value::as_str),
                    reference.get("key").and_then(Value::as_str),
                ) {
                    let variable_name = variable.get("name").and_then(Value::as_str).unwrap_or(key);
                    references.insert((
                        name.to_string(),
                        Some(key.to_string()),
                        format!("env {variable_name} (secretKeyRef {name}/{key})"),
                    ));
                }
            }
        }
        for source in container
            .get("envFrom")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = source.pointer("/secretRef/name").and_then(Value::as_str) {
                references.insert((
                    name.to_string(),
                    None,
                    format!("envFrom (secretRef {name})"),
                ));
            }
        }
    }
    // Pod-level field, not a container one.
    for secret in spec
        .get("imagePullSecrets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = secret.get("name").and_then(Value::as_str) {
            references.insert((name.to_string(), None, format!("imagePullSecrets {name}")));
        }
    }
    for volume in spec
        .get("volumes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = volume.pointer("/secret/secretName").and_then(Value::as_str) {
            references.insert((name.to_string(), None, format!("volume (secret {name})")));
        }
        for source in volume
            .pointer("/projected/sources")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = source.pointer("/secret/name").and_then(Value::as_str) {
                references.insert((
                    name.to_string(),
                    None,
                    format!("projected volume (secret {name})"),
                ));
            }
        }
    }
    references
}

#[async_trait]
impl Connector for KubernetesConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        let (client, connection) = self.connect().await?;
        // `/version` is readable by every authenticated identity.
        let url = format!("{}/version", connection.server);
        let response = client.get(&url).bearer_token(&connection).send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(http_util::status_error("Kubernetes API /version", status));
        }
        let identity = format!("context {} at {}", connection.context, connection.server);
        // The context's default namespace does not narrow the scan: every
        // namespace the identity can list is inspected.
        let notes = connection
            .namespace
            .as_ref()
            .map(|namespace| vec![format!("the context defaults to namespace `{namespace}`; all accessible namespaces are inspected")])
            .unwrap_or_default();
        *self.state.lock().expect("kubernetes state mutex") = Some((client, connection));
        Ok(AuthInfo {
            identity: Some(identity),
            notes,
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let (client, connection) = self
            .state
            .lock()
            .expect("kubernetes state mutex")
            .clone()
            .ok_or_else(|| {
                Error::Other("Kubernetes connector used before authentication".to_string())
            })?;

        let namespaces: Vec<String> = self.source.opt_list("namespaces");
        let read_values = self.source.opt_bool("read_values", false);
        let mut discovery = Discovery::default();
        let mut unreadable = 0usize;

        // ---- Secrets ----
        let mut secrets: Vec<Value> = Vec::new();
        if namespaces.is_empty() {
            match list_all(
                &client,
                &connection,
                "/api/v1/secrets",
                "list secrets in all namespaces",
            )
            .await
            {
                Ok(items) => secrets.extend(items),
                Err(error) if KubernetesConnector::status_of(&error) == Some(403) => {
                    // No cluster-wide Secret list permission: enumerate namespaces instead.
                    discovery.event("list secrets (all namespaces)", "forbidden", None);
                    let namespace_list = list_all(
                        &client,
                        &connection,
                        "/api/v1/namespaces",
                        "list namespaces",
                    )
                    .await;
                    let namespace_list = match namespace_list {
                        Ok(list) => list,
                        Err(_) => {
                            return Err(Error::Connector(format!(
                                "{error}; grant cluster-wide `list` on Secrets or restrict the source with `namespaces`"
                            )))
                        }
                    };
                    for namespace in namespace_list {
                        let name = field(&namespace, "/metadata/name").unwrap_or("");
                        if name.is_empty() {
                            continue;
                        }
                        let path = format!("/api/v1/namespaces/{name}/secrets");
                        match list_all(
                            &client,
                            &connection,
                            &path,
                            &format!("list secrets in namespace {name}"),
                        )
                        .await
                        {
                            Ok(items) => secrets.extend(items),
                            Err(error) if KubernetesConnector::status_of(&error) == Some(403) => {
                                discovery.partial = true;
                                discovery.note(format!(
                                    "namespace {name}: Secrets not listed (forbidden)"
                                ));
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        } else {
            for namespace in &namespaces {
                let path = format!("/api/v1/namespaces/{namespace}/secrets");
                match list_all(
                    &client,
                    &connection,
                    &path,
                    &format!("list secrets in namespace {namespace}"),
                )
                .await
                {
                    Ok(items) => secrets.extend(items),
                    Err(error) if KubernetesConnector::status_of(&error) == Some(403) => {
                        discovery.partial = true;
                        discovery.note(format!(
                            "namespace {namespace}: Secrets not listed (forbidden)"
                        ));
                        discovery.event(
                            format!("list secrets (namespace {namespace})"),
                            "forbidden",
                            None,
                        );
                    }
                    Err(error) if KubernetesConnector::status_of(&error) == Some(404) => {
                        discovery.partial = true;
                        discovery.note(format!("namespace {namespace}: not found"));
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        discovery.event(
            "list secrets",
            "ok",
            Some(format!("{} Secrets", secrets.len())),
        );
        if secrets.len() >= ctx.max_resources {
            discovery.partial = true;
            discovery.note(format!(
                "stopped at {} Secrets (resource limit); narrow the source",
                ctx.max_resources
            ));
            secrets.truncate(ctx.max_resources);
        }

        // ---- Pods: which workloads use which Secrets ----
        let namespaces_with_secrets: BTreeSet<String> = secrets
            .iter()
            .filter_map(|secret| field(secret, "/metadata/namespace").map(str::to_string))
            .collect();
        let mut references: BTreeMap<String, usize> = BTreeMap::new();
        let mut pods_complete: BTreeSet<String> = BTreeSet::new();
        let mut links: Vec<Link> = Vec::new();
        let mut seen_links: BTreeSet<(String, Option<String>, String, String)> = BTreeSet::new();
        for namespace in &namespaces_with_secrets {
            let path = format!("/api/v1/namespaces/{namespace}/pods");
            match list_all(
                &client,
                &connection,
                &path,
                &format!("list pods in namespace {namespace}"),
            )
            .await
            {
                Ok(pods) => {
                    pods_complete.insert(namespace.clone());
                    for pod in pods {
                        let pod_namespace = field(&pod, "/metadata/namespace").unwrap_or(namespace);
                        let (workload, confidence) = workload_of(&pod);
                        for (secret, key, detail) in pod_references(&pod) {
                            let resource_id = format!("{pod_namespace}/{secret}");
                            *references.entry(resource_id.clone()).or_insert(0) += 1;
                            if seen_links.insert((
                                resource_id.clone(),
                                key.clone(),
                                workload.clone(),
                                detail.clone(),
                            )) {
                                links.push(Link {
                                    target: LinkTarget::Resource {
                                        provider: Self::PROVIDER.to_string(),
                                        resource_id,
                                        field: key,
                                    },
                                    dependency: Dependency {
                                        kind: "workload".to_string(),
                                        name: workload.clone(),
                                        namespace: Some(pod_namespace.to_string()),
                                        detail: Some(detail),
                                        confidence,
                                        evidence: format!(
                                            "pod {} ({pod_namespace})",
                                            field(&pod, "/metadata/name").unwrap_or("")
                                        ),
                                    },
                                });
                            }
                        }
                    }
                }
                Err(error) if KubernetesConnector::status_of(&error) == Some(403) => {
                    discovery.note(format!(
                        "namespace {namespace}: pods not listed (forbidden); workload references are unknown there"
                    ));
                    discovery.event(
                        format!("list pods (namespace {namespace})"),
                        "forbidden",
                        None,
                    );
                }
                Err(error) => return Err(error),
            }
        }

        // ---- Occurrences ----
        let mut occurrences = Vec::new();
        for secret in &secrets {
            let namespace = field(secret, "/metadata/namespace").unwrap_or("default");
            let name = field(secret, "/metadata/name").unwrap_or("");
            let resource_id = format!("{namespace}/{name}");
            occurrences.extend(secret_occurrences(
                secret,
                &connection,
                ctx,
                read_values,
                references.get(&resource_id).copied().unwrap_or(0),
                pods_complete.contains(namespace),
                &mut unreadable,
            ));
        }
        if unreadable > 0 {
            discovery.note(format!(
                "{unreadable} Secret values were not valid base64 and were skipped"
            ));
        }
        if !read_values {
            discovery.note(format!(
                "metadata-only discovery: Secret values were not read, so these {} Secrets cannot be \
                 correlated with copies elsewhere (set `read_values: true` to enable correlation)",
                secrets.len()
            ));
        }
        discovery.occurrences = occurrences;
        discovery.links = links;
        discovery.event(
            "scan",
            "ok",
            Some(format!(
                "{} Secrets, {} namespaces with pods listed, {} ms",
                secrets.len(),
                pods_complete.len(),
                started.elapsed().as_millis()
            )),
        );
        Ok(discovery)
    }
}

/// Convenience wrapper so call sites do not repeat the token/bearer logic.
trait BearerRequest {
    fn bearer_token(self, connection: &ClusterConnection) -> Self;
}

impl BearerRequest for reqwest::RequestBuilder {
    fn bearer_token(self, connection: &ClusterConnection) -> Self {
        match KubernetesConnector::token(connection) {
            Some(token) => self.bearer_auth(token),
            None => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::detection::Detector;
    use base64::Engine as _;

    fn secret(values: &[(&str, &str)]) -> Value {
        let data: serde_json::Map<String, Value> = values
            .iter()
            .map(|(key, value)| {
                (
                    key.to_string(),
                    Value::String(base64::engine::general_purpose::STANDARD.encode(value)),
                )
            })
            .collect();
        serde_json::json!({
            "metadata": {"name": "db", "namespace": "prod", "labels": {"team": "payments", "environment": "production"},
                         "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{\"password\":\"leak\"}"}},
            "type": "Opaque",
            "data": data
        })
    }

    fn ctx(detector: &Detector) -> ScanContext<'_> {
        ScanContext {
            detector,
            now: chrono::Utc::now(),
            max_resources: 100,
        }
    }

    fn connection() -> ClusterConnection {
        ClusterConnection {
            server: "https://x".into(),
            cluster: "x".into(),
            context: "c".into(),
            ca_pem: None,
            insecure_skip_tls_verify: false,
            namespace: None,
            auth: Auth::Token("t".into()),
        }
    }

    #[test]
    fn metadata_only_discovery_records_the_secret_without_values() {
        let detector = Detector::new().unwrap();
        let mut unreadable = 0;
        let occurrences = secret_occurrences(
            &secret(&[("password", "p@ss-word-1")]),
            &connection(),
            &ctx(&detector),
            false,
            0,
            true,
            &mut unreadable,
        );
        assert_eq!(occurrences.len(), 1);
        assert_eq!(occurrences[0].kind(), OccurrenceKind::Reference);
        assert!(occurrences[0].secret.is_none());
        assert_eq!(
            occurrences[0].credential_type,
            Some(CredentialType::Password)
        );
        assert_eq!(
            occurrences[0]
                .tags
                .get("workload_references")
                .map(String::as_str),
            Some("0")
        );
        // The last-applied annotation can embed secret values and is dropped.
        assert!(!occurrences[0]
            .tags
            .contains_key("kubectl.kubernetes.io/last-applied-configuration"));
        assert!(occurrences[0].evidence[0].limitations[0].contains("were not read"));
    }

    #[test]
    fn value_discovery_classifies_each_key() {
        let detector = Detector::new().unwrap();
        let mut unreadable = 0;
        let occurrences = secret_occurrences(
            &secret(&[
                ("password", "p@ss-word-1"),
                (
                    "ca.crt",
                    "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                ),
            ]),
            &connection(),
            &ctx(&detector),
            true,
            2,
            true,
            &mut unreadable,
        );
        assert_eq!(occurrences.len(), 1);
        assert_eq!(occurrences[0].kind(), OccurrenceKind::Value);
        assert_eq!(occurrences[0].field.as_deref(), Some("password"));
        assert_eq!(
            occurrences[0]
                .tags
                .get("workload_references")
                .map(String::as_str),
            Some("2")
        );
    }

    #[test]
    fn replica_sets_map_to_deployments() {
        let pod = serde_json::json!({"metadata": {"name": "api-7d9f8b6c5-x2v4k", "ownerReferences": [
            {"kind": "ReplicaSet", "name": "api-7d9f8b6c5", "controller": true}
        ]}, "spec": {}});
        assert_eq!(
            workload_of(&pod),
            ("Deployment/api".to_string(), Confidence::Medium)
        );
        let bare = serde_json::json!({"metadata": {"name": "job-1"}, "spec": {}});
        assert_eq!(
            workload_of(&bare),
            ("Pod/job-1".to_string(), Confidence::High)
        );
    }

    #[test]
    fn pod_references_cover_env_envfrom_pull_secrets_and_volumes() {
        let pod = serde_json::json!({"spec": {
            "containers": [{"name": "app", "env": [{"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "password"}}}],
                            "envFrom": [{"secretRef": {"name": "extra"}}]}],
            "imagePullSecrets": [{"name": "regcred"}],
            "volumes": [{"name": "tls", "secret": {"secretName": "api-tls"}}]
        }});
        let references = pod_references(&pod);
        let names: BTreeSet<String> = references.iter().map(|(name, _, _)| name.clone()).collect();
        let expected: BTreeSet<String> = ["api-tls", "db", "extra", "regcred"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        assert_eq!(names, expected);
    }

    #[test]
    fn status_codes_are_extracted_from_connector_errors() {
        let error = http_util::status_error("x", reqwest::StatusCode::FORBIDDEN);
        assert_eq!(KubernetesConnector::status_of(&error), Some(403));
        assert_eq!(
            KubernetesConnector::status_of(&Error::Other("nope".into())),
            None
        );
    }
}
