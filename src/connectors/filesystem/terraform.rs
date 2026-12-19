//! Terraform state parser.
//!
//! State files frequently hold secret values in plaintext: `secret_string`,
//! SecureString values, `random_password` results, IAM secret keys and
//! Kubernetes Secret data. That makes them a prime sprawl location. The parser
//! also links IAM access keys to the policy documents found in the same state,
//! which is the only permission information SSI can read without calling a cloud API.

use std::collections::BTreeMap;

use serde_json::Value;
use zeroize::Zeroizing;

use super::FileContext;
use crate::connectors::base::ScanContext;
use crate::connectors::common::{decode_base64, flexible_date, tags_of};
use crate::core::detection::classifier::key_is_secret_like;
use crate::core::detection::{classify_blob, classify_leaf, walk_json, Classified};
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::TERRAFORM_STATE;
use crate::models::common::{Confidence, CredentialType};
use crate::models::{Evidence, PermissionStatement, Permissions, RawOccurrence};

#[derive(Clone)]
struct ParentSecret {
    tags: BTreeMap<String, String>,
    rotation_enabled: Option<bool>,
    kms_key_id: Option<String>,
}

pub(crate) fn parse(
    text: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
    notes: &mut Vec<String>,
) -> Result<()> {
    let state: Value = serde_json::from_str(text)
        .map_err(|_| Error::Other("invalid Terraform state JSON".to_string()))?;
    let resources: Vec<&Value> = state
        .get("resources")
        .and_then(Value::as_array)
        .map(|items| items.iter().collect())
        .unwrap_or_default();

    // ---- pass 1: IAM policy documents and parent Secrets Manager metadata ----
    let mut managed: BTreeMap<String, Vec<PermissionStatement>> = BTreeMap::new();
    let mut attached: BTreeMap<String, Vec<PermissionStatement>> = BTreeMap::new();
    let mut pending: Vec<(String, String)> = Vec::new();
    let mut parents: BTreeMap<String, ParentSecret> = BTreeMap::new();
    let mut values_free = 0usize;

    for resource in &resources {
        let kind = text_of(resource, "type");
        let Some(attrs) = first_attributes(resource) else {
            continue;
        };
        let principal_kind = match kind {
            "aws_iam_user_policy" | "aws_iam_user_policy_attachment" => Some("user"),
            "aws_iam_role_policy" | "aws_iam_role_policy_attachment" => Some("role"),
            "aws_iam_group_policy" | "aws_iam_group_policy_attachment" => Some("group"),
            _ => None,
        };
        match kind {
            "aws_iam_policy" => {
                if let (Some(arn), Some(statements)) = (
                    attrs_text(attrs, "arn"),
                    policy_document(attrs.get("policy")),
                ) {
                    managed.insert(arn.to_string(), statements);
                }
            }
            "aws_iam_user_policy" | "aws_iam_role_policy" | "aws_iam_group_policy" => {
                let kind = principal_kind.unwrap_or("user");
                if let (Some(name), Some(statements)) = (
                    attrs_text(attrs, kind),
                    policy_document(attrs.get("policy")),
                ) {
                    attached
                        .entry(format!("{kind}:{name}"))
                        .or_default()
                        .extend(statements);
                }
            }
            "aws_iam_user_policy_attachment"
            | "aws_iam_role_policy_attachment"
            | "aws_iam_group_policy_attachment" => {
                let kind = principal_kind.unwrap_or("user");
                if let (Some(name), Some(arn)) =
                    (attrs_text(attrs, kind), attrs_text(attrs, "policy_arn"))
                {
                    pending.push((format!("{kind}:{name}"), arn.to_string()));
                }
            }
            "aws_iam_policy_attachment" => {
                for (list, kind) in [("users", "user"), ("roles", "role"), ("groups", "group")] {
                    let names = attrs
                        .get(list)
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str);
                    for name in names {
                        if let Some(arn) = attrs_text(attrs, "policy_arn") {
                            pending.push((format!("{kind}:{name}"), arn.to_string()));
                        }
                    }
                }
            }
            "aws_secretsmanager_secret" => {
                let parent = ParentSecret {
                    tags: tags_of(attrs.get("tags")),
                    rotation_enabled: attrs.get("rotation_enabled").and_then(Value::as_bool),
                    kms_key_id: attrs_text(attrs, "kms_key_id").map(str::to_string),
                };
                for key in ["name", "arn"] {
                    if let Some(value) = attrs_text(attrs, key) {
                        parents.insert(value.to_string(), parent.clone());
                    }
                }
            }
            _ => {}
        }
    }
    for (principal, arn) in pending {
        if let Some(statements) = managed.get(&arn) {
            attached
                .entry(principal)
                .or_default()
                .extend(statements.iter().cloned());
        }
    }

    // ---- pass 2: credentials ----
    for resource in &resources {
        let kind = text_of(resource, "type");
        let name = text_of(resource, "name");
        if kind == "aws_secretsmanager_secret" {
            continue;
        }
        let Some(instances) = resource.get("instances").and_then(Value::as_array) else {
            continue;
        };
        for instance in instances {
            let Some(attrs) = instance.get("attributes").filter(|value| value.is_object()) else {
                continue;
            };
            let address = match instance.get("index_key") {
                Some(Value::String(key)) => format!("{kind}.{name}[{key:?}]"),
                Some(Value::Number(key)) => format!("{kind}.{name}[{key}]"),
                _ => format!("{kind}.{name}"),
            };
            let base = kind.trim_end_matches("_v1");
            match base {
                "aws_secretsmanager_secret_version" => {
                    secret_version(attrs, &address, &parents, file, ctx, out, &mut values_free)
                }
                "aws_ssm_parameter" => ssm_parameter(attrs, &address, file, ctx, out),
                "kubernetes_secret" => {
                    kubernetes_secret(attrs, &address, kind, file, ctx, out, &mut values_free)
                }
                "kubernetes_config_map" => config_map(attrs, &address, kind, file, ctx, out),
                "random_password" => random_password(attrs, &address, file, ctx, out),
                "aws_iam_access_key" => access_key(attrs, &address, file, ctx, out, &attached),
                "azure_key_vault_secret" => azure_secret(attrs, &address, file, ctx, out),
                "google_secret_manager_secret_version" => {
                    google_secret_version(attrs, &address, file, ctx, out)
                }
                "google_service_account_key" => leaf(
                    attrs,
                    "private_key",
                    "private_key",
                    CredentialType::PrivateKey,
                    kind,
                    &address,
                    file,
                    ctx,
                    out,
                ),
                "vault_generic_secret" => vault_secret(attrs, &address, file, ctx, out),
                "aws_api_gateway_api_key" => leaf(
                    attrs,
                    "value",
                    "api_key",
                    CredentialType::ApiKey,
                    kind,
                    &address,
                    file,
                    ctx,
                    out,
                ),
                _ => generic(attrs, kind, &address, file, ctx, out),
            }
        }
    }

    if values_free > 0 {
        notes.push(format!(
            "{}: {values_free} secret resource(s) in state carry no readable value (write-only attributes or metadata only) and were not inventoried",
            file.relative
        ));
    }
    Ok(())
}

fn text_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn attrs_text<'a>(attrs: &'a Value, key: &str) -> Option<&'a str> {
    attrs
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

fn first_attributes(resource: &Value) -> Option<&Value> {
    resource
        .pointer("/instances/0/attributes")
        .or_else(|| resource.get("attributes"))
        .filter(|value| value.is_object())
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

/// Statements of an IAM policy document (a JSON string in state).
fn policy_document(value: Option<&Value>) -> Option<Vec<PermissionStatement>> {
    let value = match value? {
        Value::String(text) => serde_json::from_str::<Value>(text).ok()?,
        Value::Object(_) => value?.clone(),
        _ => return None,
    };
    let statements = match value.get("Statement") {
        Some(Value::Array(items)) => items.clone(),
        Some(single @ Value::Object(_)) => vec![single.clone()],
        _ => return Some(Vec::new()),
    };
    Some(
        statements
            .iter()
            .map(|statement| PermissionStatement {
                effect: statement
                    .get("Effect")
                    .and_then(Value::as_str)
                    .unwrap_or("Allow")
                    .to_string(),
                actions: strings(statement.get("Action")),
                resources: strings(statement.get("Resource")),
            })
            .collect(),
    )
}

fn occurrence(
    file: &FileContext,
    ctx: &ScanContext,
    classified: Classified,
    resource_type: &str,
    address: &str,
) -> RawOccurrence {
    let mut raw = file.raw(classified, TERRAFORM_STATE, resource_type, None);
    raw.resource_id = address.to_string();
    raw.evidence.push(
        Evidence::new(
            "location",
            "terraform-state",
            Confidence::High,
            "terraform-state:attribute",
            ctx.now,
        )
        .limited(
            "Value read from a Terraform state file on disk; it may not match the live resource.",
        ),
    );
    raw
}

fn emit(out: &mut Vec<RawOccurrence>, raw: RawOccurrence) {
    out.push(raw);
}

fn secret_version(
    attrs: &Value,
    address: &str,
    parents: &BTreeMap<String, ParentSecret>,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
    values_free: &mut usize,
) {
    let secret_id = attrs_text(attrs, "secret_id").unwrap_or("");
    let parent = parents.get(secret_id);
    let mut found = false;
    for attribute in ["secret_string", "secret_binary"] {
        let Some(text) = attrs_text(attrs, attribute) else {
            continue;
        };
        let content = if attribute == "secret_binary" {
            match decode_base64(text) {
                Some(content) => content,
                None => continue,
            }
        } else {
            Zeroizing::new(text.to_string())
        };
        for classified in classify_blob(attribute, &content, ctx.detector, true) {
            let mut raw = occurrence(
                file,
                ctx,
                classified,
                "aws_secretsmanager_secret_version",
                address,
            );
            if let Some(parent) = parent {
                raw.tags.extend(parent.tags.clone());
                if let Some(enabled) = parent.rotation_enabled {
                    raw.metadata
                        .insert("rotation_enabled".to_string(), enabled.to_string());
                }
                if let Some(kms_key_id) = &parent.kms_key_id {
                    raw.metadata
                        .insert("kms_key_id".to_string(), kms_key_id.clone());
                }
            }
            raw.metadata
                .insert("secret_name".to_string(), secret_id.to_string());
            emit(out, raw);
            found = true;
        }
    }
    if !found {
        *values_free += 1;
    }
}

fn ssm_parameter(
    attrs: &Value,
    address: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
) {
    let parameter_type = attrs_text(attrs, "type").unwrap_or("");
    let Some(value) = attrs_text(attrs, "value") else {
        return;
    };
    let name = attrs_text(attrs, "name").unwrap_or("");
    let secret_like = key_is_secret_like(name.rsplit('/').next().unwrap_or(""));
    let (allowed, plaintext) = match parameter_type {
        "SecureString" => (true, false),
        _ => (secret_like, true),
    };
    if !allowed {
        return;
    }
    for classified in classify_blob("value", value, ctx.detector, true) {
        let mut raw = occurrence(file, ctx, classified, "aws_ssm_parameter", address);
        raw.tags.extend(tags_of(attrs.get("tags")));
        raw.metadata
            .insert("parameter_type".to_string(), parameter_type.to_string());
        if plaintext {
            raw.tags
                .insert("plaintext_parameter".to_string(), "true".to_string());
        }
        emit(out, raw);
    }
}

fn kubernetes_secret(
    attrs: &Value,
    address: &str,
    kind: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
    values_free: &mut usize,
) {
    let metadata = attrs.get("metadata");
    let name = metadata
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let namespace = metadata
        .and_then(|value| value.get("namespace"))
        .and_then(Value::as_str)
        .unwrap_or("default");
    let mut tags = tags_of(metadata.and_then(|value| value.get("labels")));
    tags.extend(tags_of(metadata.and_then(|value| value.get("annotations"))));
    let created_at = metadata
        .and_then(|value| value.get("creation_timestamp"))
        .and_then(Value::as_str)
        .and_then(flexible_date);
    let mut found = false;
    for (section, encoded) in [
        ("string_data", false),
        ("data", true),
        ("binary_data", true),
    ] {
        let Some(entries) = attrs.get(section).and_then(Value::as_object) else {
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
                Zeroizing::new(text.to_string())
            };
            for classified in classify_blob(key, &content, ctx.detector, false) {
                let mut raw = occurrence(file, ctx, classified, kind, address);
                raw.namespace = Some(namespace.to_string());
                raw.tags.extend(tags.clone());
                raw.created_at = created_at;
                raw.metadata
                    .insert("secret_resource".to_string(), format!("{namespace}/{name}"));
                emit(out, raw);
                found = true;
            }
        }
    }
    if !found {
        *values_free += 1;
    }
}

fn config_map(
    attrs: &Value,
    address: &str,
    kind: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
) {
    let Some(entries) = attrs.get("data").and_then(Value::as_object) else {
        return;
    };
    for (key, value) in entries {
        let Some(text) = value.as_str() else { continue };
        for classified in classify_blob(key, text, ctx.detector, false) {
            let raw = occurrence(file, ctx, classified, kind, address);
            emit(out, raw);
        }
    }
}

fn random_password(
    attrs: &Value,
    address: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
) {
    let Some(result) = attrs_text(attrs, "result") else {
        return;
    };
    for classified in classify_leaf("result", "password", result, ctx.detector, true) {
        let mut raw = occurrence(file, ctx, classified, "random_password", address);
        for key in ["length", "special", "override_special"] {
            if let Some(value) = attrs_text(attrs, key) {
                raw.metadata
                    .insert(format!("password_{key}"), value.to_string());
            }
        }
        emit(out, raw);
    }
}

fn access_key(
    attrs: &Value,
    address: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
    attached: &BTreeMap<String, Vec<PermissionStatement>>,
) {
    let user = attrs_text(attrs, "user").unwrap_or("");
    let key_id = attrs_text(attrs, "id");
    let created_at = attrs_text(attrs, "create_date").and_then(flexible_date);
    let status = attrs_text(attrs, "status").unwrap_or("");
    if let Some(secret) = attrs_text(attrs, "secret") {
        for classified in classify_leaf("secret", "secret", secret, ctx.detector, true) {
            let mut raw = occurrence(file, ctx, classified, "aws_iam_access_key", address);
            raw.credential_type = Some(CredentialType::AwsAccessKey);
            raw.identity_hint = key_id.map(str::to_string);
            raw.created_at = created_at;
            raw.metadata
                .insert("iam_user".to_string(), user.to_string());
            raw.metadata
                .insert("key_status".to_string(), status.to_string());
            raw.permissions = Some(match attached.get(&format!("user:{user}")) {
                Some(statements) => {
                    Permissions::from_statements("terraform_state:iam_policies", statements.clone())
                }
                None => Permissions::not_evaluated(
                    "IAM policies for this key were not found in the scanned Terraform state",
                ),
            });
            raw.evidence.push(Evidence::new(
                "permissions",
                "terraform-state",
                Confidence::Medium,
                "terraform-state:iam_policies",
                ctx.now,
            ));
            emit(out, raw);
        }
    }
    if let Some(smtp) = attrs_text(attrs, "ses_smtp_password_v4") {
        for classified in
            classify_leaf("ses_smtp_password_v4", "password", smtp, ctx.detector, true)
        {
            let mut raw = occurrence(file, ctx, classified, "aws_iam_access_key", address);
            raw.identity_hint = key_id.map(str::to_string);
            raw.metadata
                .insert("iam_user".to_string(), user.to_string());
            emit(out, raw);
        }
    }
}

fn azure_secret(
    attrs: &Value,
    address: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
) {
    let Some(value) = attrs_text(attrs, "value") else {
        return;
    };
    let expires_at = attrs_text(attrs, "expires_at").and_then(flexible_date);
    for classified in classify_blob("value", value, ctx.detector, true) {
        let mut raw = occurrence(file, ctx, classified, "azure_key_vault_secret", address);
        raw.expires_at = expires_at;
        if let Some(name) = attrs_text(attrs, "name") {
            raw.metadata
                .insert("secret_name".to_string(), name.to_string());
        }
        emit(out, raw);
    }
}

fn google_secret_version(
    attrs: &Value,
    address: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
) {
    let Some(value) = attrs_text(attrs, "secret_data") else {
        return;
    };
    let content = decode_base64(value).unwrap_or_else(|| Zeroizing::new(value.to_string()));
    for classified in classify_blob("secret_data", &content, ctx.detector, true) {
        let raw = occurrence(
            file,
            ctx,
            classified,
            "google_secret_manager_secret_version",
            address,
        );
        emit(out, raw);
    }
}

fn vault_secret(
    attrs: &Value,
    address: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
) {
    let Some(text) = attrs_text(attrs, "data_json") else {
        return;
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    for classified in walk_json("data_json", &value, ctx.detector, false) {
        let raw = occurrence(file, ctx, classified, "vault_generic_secret", address);
        emit(out, raw);
    }
}

fn leaf(
    attrs: &Value,
    attribute: &str,
    key: &str,
    credential_type: CredentialType,
    kind: &str,
    address: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
) {
    let Some(text) = attrs_text(attrs, attribute) else {
        return;
    };
    for classified in classify_leaf(attribute, key, text, ctx.detector, false) {
        let mut raw = occurrence(file, ctx, classified, kind, address);
        raw.credential_type = Some(credential_type);
        emit(out, raw);
    }
}

/// Any other managed resource: classify leaves by key name and known formats.
fn generic(
    attrs: &Value,
    kind: &str,
    address: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
) {
    for classified in walk_json("", attrs, ctx.detector, false) {
        let raw = occurrence(file, ctx, classified, kind, address);
        emit(out, raw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::detection::Detector;
    use chrono::Utc;

    fn fixture() -> String {
        serde_json::json!({
            "version": 4,
            "terraform_version": "1.9.0",
            "resources": [
                {"mode": "managed", "type": "aws_iam_policy", "name": "admin", "instances": [{"attributes": {
                    "arn": "arn:aws:iam::123456789012:policy/admin",
                    "policy": "{\"Version\":\"2012-10-17\",\"Statement\":{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}}"
                }}]},
                {"mode": "managed", "type": "aws_iam_user_policy_attachment", "name": "ci", "instances": [{"attributes": {
                    "user": "ci-bot", "policy_arn": "arn:aws:iam::123456789012:policy/admin"
                }}]},
                {"mode": "managed", "type": "aws_iam_access_key", "name": "ci", "instances": [{"attributes": {
                    "id": "AKIAIOSFODNN7EXAMPLE", "secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "status": "Active",
                    "user": "ci-bot", "create_date": "2024-01-01T00:00:00Z"
                }}]},
                {"mode": "managed", "type": "aws_secretsmanager_secret", "name": "db", "instances": [{"attributes": {
                    "name": "prod/db", "arn": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db", "tags": {"environment": "production", "owner": "payments"}
                }}]},
                {"mode": "managed", "type": "aws_secretsmanager_secret_version", "name": "db", "instances": [{"attributes": {
                    "secret_id": "prod/db", "secret_string": "{\"username\":\"app\",\"password\":\"p@ss-word-1\"}"
                }}]},
                {"mode": "managed", "type": "aws_ssm_parameter", "name": "db_password", "instances": [{"attributes": {
                    "name": "/prod/app/db_password", "type": "SecureString", "value": "p@ss-word-1", "tags": {"environment": "production"}
                }}]},
                {"mode": "managed", "type": "aws_ssm_parameter", "name": "plain", "instances": [{"attributes": {
                    "name": "/app/github_token", "type": "String", "value": "ghp_0123456789abcdefghijklmnopqrstuvwxAB"
                }}]},
                {"mode": "managed", "type": "aws_ssm_parameter", "name": "size", "instances": [{"attributes": {
                    "name": "/app/instance_size", "type": "String", "value": "t3.medium"
                }}]},
                {"mode": "managed", "type": "kubernetes_secret", "name": "db", "instances": [{"attributes": {
                    "metadata": {"name": "db", "namespace": "prod", "creation_timestamp": "2024-05-05T00:00:00Z"},
                    "data": {"password": "cEBzcy13b3JkLTE="}
                }}]},
                {"mode": "managed", "type": "random_password", "name": "db", "instances": [{"attributes": {
                    "result": "R4ndom-Passw0rd!", "length": 16
                }}]},
                {"mode": "managed", "type": "aws_db_instance", "name": "db", "instances": [{"attributes": {
                    "identifier": "db", "password": null, "engine": "postgres"
                }}]}
            ]
        })
        .to_string()
    }

    #[test]
    fn parses_state_values_and_links_iam_policies() {
        let detector = Detector::new().unwrap();
        let file = FileContext {
            relative: "prod/terraform.tfstate",
            name: "terraform.tfstate",
            in_git: false,
            template: false,
            now: Utc::now(),
        };
        let ctx = ScanContext {
            detector: &detector,
            now: Utc::now(),
            max_resources: 100,
        };
        let mut out = Vec::new();
        let mut notes = Vec::new();
        parse(&fixture(), &file, &ctx, &mut out, &mut notes).unwrap();

        let by_address = |address: &str| {
            out.iter()
                .filter(|o| o.resource_id == address)
                .collect::<Vec<_>>()
        };
        let key = by_address("aws_iam_access_key.ci");
        assert_eq!(key.len(), 1);
        assert_eq!(key[0].credential_type, Some(CredentialType::AwsAccessKey));
        let permissions = key[0].permissions.as_ref().unwrap();
        assert_eq!(permissions.granted[0].actions, vec!["*"]);
        assert!(key[0].identity_hint.as_deref().unwrap().starts_with("AKIA"));

        assert_eq!(by_address("aws_secretsmanager_secret_version.db").len(), 1);
        assert_eq!(
            by_address("aws_secretsmanager_secret_version.db")[0]
                .field
                .as_deref(),
            Some("secret_string/password")
        );
        assert_eq!(by_address("aws_ssm_parameter.db_password").len(), 1);
        assert_eq!(by_address("aws_ssm_parameter.plain").len(), 1);
        assert!(
            by_address("aws_ssm_parameter.size").is_empty(),
            "non-secret String parameters are skipped"
        );
        assert_eq!(by_address("kubernetes_secret.db").len(), 1);
        assert_eq!(by_address("random_password.db").len(), 1);
        assert!(
            by_address("aws_db_instance.db").is_empty(),
            "null sensitive values are skipped"
        );

        // The same value in three resources.
        let addresses = [
            "aws_secretsmanager_secret_version.db",
            "aws_ssm_parameter.db_password",
            "kubernetes_secret.db",
        ];
        let secrets: Vec<&str> = addresses
            .iter()
            .map(|address| by_address(address)[0].secret.as_ref().unwrap().as_str())
            .collect();
        assert_eq!(secrets, vec!["p@ss-word-1", "p@ss-word-1", "p@ss-word-1"]);
        assert!(by_address("aws_ssm_parameter.plain")[0]
            .tags
            .contains_key("plaintext_parameter"));
    }
}
