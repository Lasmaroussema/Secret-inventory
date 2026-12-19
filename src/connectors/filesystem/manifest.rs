//! Kubernetes manifests and Docker Compose files found on disk.
//!
//! Kubernetes `Secret` manifests are a sprawl location in their own right: a
//! `stringData` block committed to a repository is a plaintext copy. Workload
//! manifests and Compose files only provide *relationships*: they tell SSI which
//! workload consumes which secret.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

use super::FileContext;
use crate::connectors::base::ScanContext;
use crate::connectors::common::{decode_base64, expiry_hint, tags_of};
use crate::core::detection::classify_blob;
use crate::models::common::storage_kinds::KUBERNETES_MANIFEST;
use crate::models::common::{Confidence, CredentialType};
use crate::models::{Dependency, Evidence, Link, LinkTarget, RawOccurrence};
use crate::util::{join_normalized, to_forward_slashes};

const WORKLOAD_KINDS: &[&str] = &[
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "Job",
    "CronJob",
    "Pod",
];

fn is_compose(name: &str) -> bool {
    name.starts_with("docker-compose")
        || name.starts_with("compose.")
        || name.starts_with("compose-")
}

fn string<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// Classify the values of a `kind: Secret` document. `data` and `binaryData` are
/// base64 in YAML; `stringData` is plaintext.
pub(crate) fn secret_document(
    document: &Value,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
    notes: &mut Vec<String>,
) {
    let name = string(document, "/metadata/name").unwrap_or("");
    let namespace = string(document, "/metadata/namespace").unwrap_or("default");
    let secret_type = string(document, "/type").unwrap_or("Opaque");
    let mut tags = tags_of(document.pointer("/metadata/labels"));
    tags.extend(tags_of(document.pointer("/metadata/annotations")));
    let expires_at = expiry_hint(&tags);
    let resource_id = format!("{namespace}/{name}");
    let mut found = 0;

    for (section, encoded) in [("stringData", false), ("data", true), ("binaryData", true)] {
        let Some(entries) = document.get(section).and_then(Value::as_object) else {
            continue;
        };
        for (key, value) in entries {
            let Some(text) = value.as_str() else { continue };
            let content = if encoded {
                match decode_base64(text) {
                    Some(content) => content,
                    None => continue,
                }
            } else {
                zeroize::Zeroizing::new(text.to_string())
            };
            for classified in classify_blob(key, &content, ctx.detector, false) {
                let mut raw =
                    file.raw(classified, KUBERNETES_MANIFEST, "k8s_secret_manifest", None);
                raw.resource_id = resource_id.clone();
                raw.location = format!("{}#{resource_id}", file.relative);
                raw.namespace = Some(namespace.to_string());
                raw.tags.extend(tags.clone());
                raw.expires_at = expires_at;
                raw.metadata
                    .insert("secret_type".to_string(), secret_type.to_string());
                raw.metadata
                    .insert("section".to_string(), section.to_string());
                raw.evidence.push(
                    Evidence::new(
                        "location",
                        "filesystem",
                        Confidence::High,
                        "k8s-manifest:secret",
                        ctx.now,
                    )
                    .limited("Manifest on disk; it may not match what is deployed in the cluster."),
                );
                out.push(raw);
                found += 1;
            }
        }
    }
    if found == 0 {
        notes.push(format!(
            "{}: Secret {resource_id} has no recognizable credential values",
            file.relative
        ));
    }
}

/// Relationships declared by a document: workload-to-secret references and
/// Compose service-to-file references.
pub(crate) fn document_links(document: &Value, file: &FileContext, links: &mut Vec<Link>) {
    if document.get("services").is_some_and(Value::is_object) && is_compose(file.name) {
        compose_links(document, file, links);
    }
    if let Some(kind) = string(document, "/kind") {
        if WORKLOAD_KINDS.contains(&kind) {
            workload_links(document, kind, file, links);
        }
    }
}

fn pod_spec<'a>(kind: &str, document: &'a Value) -> Option<&'a Value> {
    match kind {
        "Pod" => document.get("spec"),
        "CronJob" => document.pointer("/spec/jobTemplate/spec/template/spec"),
        _ => document.pointer("/spec/template/spec"),
    }
}

/// Every `secretKeyRef`, `secretRef`, `imagePullSecret` and secret volume of a workload.
fn secret_references(spec: &Value) -> BTreeSet<(String, Option<String>, String)> {
    let mut references = BTreeSet::new();
    let mut containers: Vec<&Value> = Vec::new();
    for list in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(items) = spec.get(list).and_then(Value::as_array) {
            containers.extend(items.iter());
        }
    }
    for container in containers {
        if let Some(variables) = container.get("env").and_then(Value::as_array) {
            for variable in variables {
                let reference = variable.pointer("/valueFrom/secretKeyRef");
                if let Some(reference) = reference {
                    if let (Some(name), Some(key)) = (
                        reference.get("name").and_then(Value::as_str),
                        reference.get("key").and_then(Value::as_str),
                    ) {
                        let variable_name =
                            variable.get("name").and_then(Value::as_str).unwrap_or(key);
                        references.insert((
                            name.to_string(),
                            Some(key.to_string()),
                            format!("env {variable_name} (secretKeyRef {name}/{key})"),
                        ));
                    }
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

fn workload_links(document: &Value, kind: &str, file: &FileContext, links: &mut Vec<Link>) {
    let Some(spec) = pod_spec(kind, document) else {
        return;
    };
    let name = string(document, "/metadata/name").unwrap_or("");
    let namespace = string(document, "/metadata/namespace").unwrap_or("default");
    let workload = format!("{kind}/{name}");
    let evidence = format!("{}#/metadata.name ({workload})", file.relative);
    for (secret, field, detail) in secret_references(spec) {
        // The same secret may be discovered live by the Kubernetes connector or as a
        // manifest on disk; the resolver keeps whichever exists in the scan.
        for provider in ["kubernetes", "filesystem"] {
            links.push(Link {
                target: LinkTarget::Resource {
                    provider: provider.to_string(),
                    resource_id: format!("{namespace}/{secret}"),
                    field: field.clone(),
                },
                dependency: Dependency {
                    kind: "workload".to_string(),
                    name: workload.clone(),
                    namespace: Some(namespace.to_string()),
                    detail: Some(detail.clone()),
                    confidence: Confidence::High,
                    evidence: evidence.clone(),
                },
            });
        }
    }
}

fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

/// Path of `entry` relative to the scan root, or `None` when it escapes the root.
fn resolve(file: &FileContext, entry: &str) -> Option<String> {
    let directory = Path::new(file.relative).parent().unwrap_or(Path::new(""));
    let resolved = join_normalized(directory, Path::new(entry));
    let resolved = to_forward_slashes(&resolved);
    if resolved.starts_with("../") || resolved == ".." {
        return None;
    }
    Some(resolved)
}

fn compose_links(document: &Value, file: &FileContext, links: &mut Vec<Link>) {
    let Some(services) = document.get("services").and_then(Value::as_object) else {
        return;
    };
    let service_dependency = |service: &str, detail: String, pointer: &str| Dependency {
        kind: "container_service".to_string(),
        name: service.to_string(),
        namespace: None,
        detail: Some(detail),
        confidence: Confidence::High,
        evidence: format!("{}#{pointer}", file.relative),
    };
    for (service, spec) in services {
        for entry in strings(spec.get("env_file")) {
            if let Some(path) = resolve(file, &entry) {
                links.push(Link {
                    target: LinkTarget::File {
                        resource_id: path,
                        field: None,
                    },
                    dependency: service_dependency(
                        service,
                        format!("env_file {entry}"),
                        &format!("/services/{service}/env_file"),
                    ),
                });
            }
        }
        let environment = spec.get("environment");
        let mut variables: Vec<String> = Vec::new();
        match environment {
            Some(Value::Object(map)) => variables.extend(map.keys().cloned()),
            Some(Value::Array(items)) => {
                variables.extend(
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .filter_map(|item| item.split('=').next().map(str::to_string)),
                );
            }
            _ => {}
        }
        for variable in variables {
            links.push(Link {
                target: LinkTarget::File {
                    resource_id: file.relative.to_string(),
                    field: Some(format!("/services/{service}/environment/{variable}")),
                },
                dependency: service_dependency(
                    service,
                    format!("environment {variable}"),
                    &format!("/services/{service}/environment/{variable}"),
                ),
            });
        }
        for secret in spec
            .get("secrets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let source = secret
                .get("source")
                .and_then(Value::as_str)
                .or_else(|| secret.as_str())
                .unwrap_or("");
            let Some(path) = document
                .pointer(&format!("/secrets/{source}/file"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if let Some(path) = resolve(file, path) {
                links.push(Link {
                    target: LinkTarget::File {
                        resource_id: path,
                        field: None,
                    },
                    dependency: service_dependency(
                        service,
                        format!("secret {source}"),
                        &format!("/services/{service}/secrets"),
                    ),
                });
            }
        }
    }
}

/// Credential type suggested by a Kubernetes Secret type.
pub fn type_for_secret_type(secret_type: &str) -> CredentialType {
    match secret_type {
        "kubernetes.io/service-account-token" | "bootstrap.kubernetes.io/token" => {
            CredentialType::ServiceAccountToken
        }
        "kubernetes.io/tls" | "kubernetes.io/ssh-auth" => CredentialType::PrivateKey,
        "kubernetes.io/dockerconfigjson"
        | "kubernetes.io/dockerconfig"
        | "kubernetes.io/basic-auth" => CredentialType::Password,
        _ => CredentialType::Unknown,
    }
}

/// Build the tags of a Kubernetes object from labels and annotations.
pub fn kubernetes_tags(
    labels: Option<&Value>,
    annotations: Option<&Value>,
) -> BTreeMap<String, String> {
    let mut tags = tags_of(labels);
    tags.extend(tags_of(annotations));
    tags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::detection::Detector;
    use base64::Engine as _;

    fn file<'a>(relative: &'a str, name: &'a str) -> FileContext<'a> {
        FileContext {
            relative,
            name,
            in_git: false,
            template: false,
            now: chrono::Utc::now(),
        }
    }

    #[test]
    fn secret_manifest_values_are_decoded_and_classified() {
        let detector = Detector::new().unwrap();
        let file = file("k8s/secret.yaml", "secret.yaml");
        let ctx = ScanContext {
            detector: &detector,
            now: chrono::Utc::now(),
            max_resources: 100,
        };
        let encoded = base64::engine::general_purpose::STANDARD.encode("p@ss-word-1");
        let document = serde_json::json!({
            "kind": "Secret",
            "metadata": {"name": "db", "namespace": "payments", "labels": {"team": "payments"}},
            "type": "Opaque",
            "data": {"password": encoded},
            "stringData": {"config.yaml": "db:\n  password: other-pass-2\n"}
        });
        let mut out = Vec::new();
        let mut notes = Vec::new();
        secret_document(&document, &file, &ctx, &mut out, &mut notes);
        let mut fields: Vec<String> = out
            .iter()
            .map(|occurrence| occurrence.field.clone().unwrap_or_default())
            .collect();
        fields.sort();
        assert_eq!(fields, vec!["config.yaml/db/password", "password"]);
        assert_eq!(out[0].resource_id, "payments/db");
        assert_eq!(out[0].namespace.as_deref(), Some("payments"));
        assert!(out[0].tags.contains_key("team"));
    }

    #[test]
    fn workload_references_become_links() {
        let file = file("k8s/deploy.yaml", "deploy.yaml");
        let document = serde_json::json!({
            "kind": "Deployment",
            "metadata": {"name": "api", "namespace": "payments"},
            "spec": {"template": {"spec": {
                "containers": [{"name": "api", "image": "x", "envFrom": [{"secretRef": {"name": "db"}}],
                                "env": [{"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "password"}}}]}],
                "imagePullSecrets": [{"name": "regcred"}],
                "volumes": [{"name": "tls", "secret": {"secretName": "api-tls"}}]
            }}}
        });
        let mut links = Vec::new();
        document_links(&document, &file, &mut links);
        let secrets: BTreeSet<String> = links
            .iter()
            .map(|link| match &link.target {
                LinkTarget::Resource { resource_id, .. } => resource_id.clone(),
                LinkTarget::File { .. } => String::new(),
            })
            .collect();
        let expected: BTreeSet<String> = ["payments/api-tls", "payments/db", "payments/regcred"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        assert_eq!(secrets, expected);
        assert!(links
            .iter()
            .all(|link| link.dependency.name == "Deployment/api"));
    }

    #[test]
    fn compose_services_link_to_env_files_and_inline_variables() {
        let file = file("dev/docker-compose.yml", "docker-compose.yml");
        let document = serde_json::json!({
            "services": {
                "db": {"env_file": ".env", "environment": {"POSTGRES_PASSWORD": "p@ss-word-1"}},
                "api": {"env_file": ["./api.env", "../../outside.env"]}
            }
        });
        let mut links = Vec::new();
        document_links(&document, &file, &mut links);
        let targets: Vec<String> = links
            .iter()
            .map(|link| match &link.target {
                LinkTarget::File { resource_id, field } => {
                    format!("{resource_id}#{}", field.clone().unwrap_or_default())
                }
                LinkTarget::Resource { resource_id, .. } => resource_id.clone(),
            })
            .collect();
        assert!(targets.contains(&"dev/.env#".to_string()));
        assert!(targets.contains(&"dev/api.env#".to_string()));
        assert!(targets.contains(
            &"dev/docker-compose.yml#/services/db/environment/POSTGRES_PASSWORD".to_string()
        ));
        assert!(!targets.iter().any(|target| target.contains("outside")));
    }
}
