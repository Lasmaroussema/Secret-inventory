//! Machine-readable exports: JSON (with fingerprint redaction), CSV, SARIF 2.1.0
//! and graph representations. Inventory metadata is sensitive: by default
//! fingerprints are truncated; identifiers were redacted upstream.

use serde_json::{json, Value};

use crate::governance::risk_engine;
use crate::models::{CredentialDependency, CredentialView, Finding, Occurrence};

/// Replace full fingerprints with truncated ones throughout a JSON document.
pub fn redact_fingerprints(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                if key == "fingerprint" {
                    if let Value::String(fingerprint) = item {
                        *fingerprint = crate::util::short_fingerprint(fingerprint, 12);
                    }
                } else {
                    redact_fingerprints(item);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_fingerprints),
        _ => {}
    }
}

fn dependencies_of<'a>(
    dependencies: &'a [CredentialDependency],
    credential_id: &str,
) -> Vec<&'a CredentialDependency> {
    dependencies
        .iter()
        .filter(|dependency| dependency.credential_id == credential_id)
        .collect()
}

fn occurrence_of<'a>(views: &'a [CredentialView], finding: &Finding) -> Option<&'a Occurrence> {
    views
        .iter()
        .find(|view| view.credential.id == finding.credential_id)
        .and_then(|view| {
            view.occurrences
                .iter()
                .find(|occurrence| Some(&occurrence.occ_key) == finding.occ_key.as_ref())
        })
}

fn timestamp(value: Option<chrono::DateTime<chrono::Utc>>) -> String {
    value
        .map(|value| crate::models::common::ts(&value))
        .unwrap_or_default()
}

/// Inventory of a snapshot as JSON.
pub fn inventory_json(
    views: &[CredentialView],
    dependencies: &[CredentialDependency],
    unredacted: bool,
) -> Value {
    let credentials: Vec<Value> = views
        .iter()
        .map(|view| {
            let mut value = serde_json::to_value(view).unwrap_or(Value::Null);
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "dependencies".to_string(),
                    json!(dependencies_of(dependencies, &view.credential.id)),
                );
            }
            value
        })
        .collect();
    let mut document = json!({
        "schema": "ssi.inventory/v1",
        "generated_at": crate::models::common::ts(&chrono::Utc::now()),
        "summary": {
            "credentials": views.len(),
            "occurrences": views.iter().map(|view| view.occurrence_count).sum::<usize>(),
            "duplicates": views.iter().filter(|view| view.is_duplicate()).count(),
        },
        "credentials": credentials,
    });
    if !unredacted {
        redact_fingerprints(&mut document);
    }
    document
}

/// Findings of an audit as JSON.
pub fn findings_json(findings: &[Finding], audit: Option<&crate::models::Audit>) -> Value {
    json!({
        "schema": "ssi.findings/v1",
        "audit": audit,
        "findings": findings,
    })
}

/// Dependencies of a snapshot as an edge list.
pub fn dependencies_json(dependencies: &[CredentialDependency]) -> Value {
    json!({
        "schema": "ssi.dependencies/v1",
        "dependencies": dependencies,
    })
}

fn csv_string(writer: csv::Writer<Vec<u8>>) -> String {
    let bytes = writer.into_inner().unwrap_or_default();
    String::from_utf8(bytes).unwrap_or_default()
}

/// Flatten the inventory to CSV, one row per occurrence.
pub fn inventory_csv(
    views: &[CredentialView],
    dependencies: &[CredentialDependency],
    unredacted: bool,
) -> String {
    let mut writer = csv::Writer::from_writer(Vec::new());
    let _ = writer.write_record([
        "credential_id",
        "credential_type",
        "identity_basis",
        "fingerprint",
        "identity_hint",
        "risk_level",
        "risk_score",
        "provider",
        "source",
        "storage_kind",
        "resource_type",
        "resource_id",
        "location",
        "field",
        "kind",
        "environment",
        "environment_source",
        "owner",
        "owner_status",
        "tags",
        "validity",
        "validity_basis",
        "expires_at",
        "rotation_status",
        "rotation_due_at",
        "is_placeholder",
        "dependencies",
    ]);
    for view in views {
        for occurrence in &view.occurrences {
            let consumers: Vec<String> = dependencies
                .iter()
                .filter(|dependency| dependency.occ_key == occurrence.occ_key)
                .map(|dependency| dependency.dependency.name.clone())
                .collect();
            let tags: Vec<String> = occurrence
                .tags
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            let fingerprint = if unredacted {
                view.credential.fingerprint.clone()
            } else {
                view.fingerprint_short.clone()
            };
            let _ = writer.write_record([
                view.credential.id.as_str(),
                occurrence.credential_type.as_str(),
                occurrence.identity_basis.as_str(),
                fingerprint.as_str(),
                occurrence.identity_hint.as_deref().unwrap_or(""),
                view.risk.level.as_str(),
                view.risk.score.to_string().as_str(),
                occurrence.provider.as_str(),
                occurrence.source.as_str(),
                occurrence.storage_kind.as_str(),
                occurrence.resource_type.as_str(),
                occurrence.resource_id.as_str(),
                occurrence.location.as_str(),
                occurrence.field.as_deref().unwrap_or(""),
                occurrence.kind.as_str(),
                occurrence.environment.as_str(),
                occurrence.environment_source.as_str(),
                occurrence.owner.as_deref().unwrap_or(""),
                occurrence.owner_status.as_str(),
                tags.join(";").as_str(),
                occurrence.validity.as_str(),
                occurrence.validity_basis.as_str(),
                timestamp(occurrence.expires_at).as_str(),
                occurrence.rotation_status.as_str(),
                timestamp(occurrence.rotation_due_at).as_str(),
                occurrence.is_placeholder.to_string().as_str(),
                consumers.join(";").as_str(),
            ]);
        }
    }
    let _ = writer.flush();
    csv_string(writer)
}

/// Findings as CSV.
pub fn findings_csv(findings: &[Finding], views: &[CredentialView]) -> String {
    let mut writer = csv::Writer::from_writer(Vec::new());
    let _ = writer.write_record([
        "id",
        "rule_id",
        "rule_name",
        "severity",
        "environment",
        "credential_id",
        "occurrence_key",
        "confidence",
        "explanation",
        "recommendation",
        "location",
    ]);
    for finding in findings {
        let location = occurrence_of(views, finding)
            .map(|occurrence| occurrence.describe())
            .unwrap_or_default();
        let _ = writer.write_record([
            finding.id.as_str(),
            finding.rule_id.as_str(),
            finding.rule_name.as_str(),
            finding.severity.as_str(),
            finding.environment.as_str(),
            finding.credential_id.as_str(),
            finding.occ_key.as_deref().unwrap_or(""),
            finding.confidence.as_str(),
            finding.explanation.as_str(),
            finding.recommendation.as_str(),
            location.as_str(),
        ]);
    }
    let _ = writer.flush();
    csv_string(writer)
}

/// SARIF 2.1.0 for GitHub Advanced Security, SonarQube and similar consumers.
/// Filesystem paths are relative to each source's scan root.
pub fn sarif(findings: &[Finding], views: &[CredentialView]) -> Value {
    let rules: Vec<Value> = risk_engine::RULES
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.name,
                "shortDescription": { "text": rule.title },
                "fullDescription": { "text": rule.help },
                "defaultConfiguration": {
                    "level": risk_engine::default_severity(rule.name, crate::models::Environment::Unknown).sarif_level()
                },
                "properties": { "tags": ["security", "secrets", "inventory"] },
            })
        })
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let mut locations = Vec::new();
            if let Some(occurrence) = occurrence_of(views, finding) {
                let mut physical = json!({});
                if occurrence.provider == "filesystem" {
                    physical["artifactLocation"] = json!({ "uri": occurrence.resource_id });
                    if let Some(line) = occurrence.metadata.get("line").and_then(|line| line.parse::<u64>().ok()) {
                        physical["region"] = json!({ "startLine": line });
                    }
                }
                physical["logicalLocations"] = json!([{
                    "fullyQualifiedName": format!("{}:{}", occurrence.provider, occurrence.location),
                    "kind": occurrence.storage_kind,
                }]);
                locations.push(json!({ "physicalLocation": physical }));
            }
            json!({
                "ruleId": finding.rule_id,
                "ruleIndex": risk_engine::RULES.iter().position(|rule| rule.id == finding.rule_id).unwrap_or(0),
                "level": finding.severity.sarif_level(),
                "message": {
                    "text": format!("{}\nRecommendation: {}", finding.explanation, finding.recommendation)
                },
                "locations": locations,
                "partialFingerprints": {
                    "ssiCredential/v1": finding.credential_id,
                    "ssiOccurrence/v1": finding.occ_key.clone().unwrap_or_default(),
                },
                "properties": {
                    "credentialId": finding.credential_id,
                    "occurrenceKey": finding.occ_key,
                    "environment": finding.environment,
                    "confidence": finding.confidence,
                    "findingId": finding.id,
                },
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ssi",
                    "version": crate::VERSION,
                    "semanticVersion": crate::VERSION,
                    "rules": rules,
                }
            },
            "columnKind": "utf16CodeUnits",
            "results": results,
        }]
    })
}

/// Graph of credentials, their locations and the workloads that consume them.
pub fn graph_json(views: &[CredentialView], dependencies: &[CredentialDependency]) -> Value {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut consumers = std::collections::BTreeSet::new();
    for view in views {
        nodes.push(json!({
            "id": view.credential.id,
            "kind": "credential",
            "credentialType": view.credential.credential_type,
            "environment": view.primary_environment,
            "owner": view.owner,
            "risk": view.risk.level,
            "copies": view.occurrence_count,
        }));
        for occurrence in &view.occurrences {
            nodes.push(json!({
                "id": occurrence.occ_key,
                "kind": "occurrence",
                "provider": occurrence.provider,
                "storageKind": occurrence.storage_kind,
                "location": occurrence.describe(),
                "environment": occurrence.environment,
            }));
            edges.push(json!({ "from": view.credential.id, "to": occurrence.occ_key, "kind": "stored_at" }));
        }
    }
    for dependency in dependencies {
        let consumer = consumer_id(dependency);
        if consumers.insert(consumer.clone()) {
            nodes.push(json!({
                "id": consumer,
                "kind": dependency.dependency.kind,
                "name": dependency.dependency.name,
                "namespace": dependency.dependency.namespace,
            }));
        }
        edges.push(json!({
            "from": dependency.occ_key,
            "to": consumer,
            "kind": "consumed_by",
            "detail": dependency.dependency.detail,
        }));
    }
    json!({ "schema": "ssi.graph/v1", "nodes": nodes, "edges": edges })
}

fn consumer_id(dependency: &CredentialDependency) -> String {
    format!(
        "{}:{}",
        dependency.dependency.kind, dependency.dependency.name
    )
}

/// Escape a string for a Graphviz quoted identifier or label.
fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Graphviz DOT.
pub fn graph_dot(views: &[CredentialView], dependencies: &[CredentialDependency]) -> String {
    let mut lines = vec![
        "digraph ssi {".to_string(),
        "  rankdir=LR;".to_string(),
        "  node [fontname=\"Helvetica\", fontsize=10];".to_string(),
        "  edge [fontname=\"Helvetica\", fontsize=9];".to_string(),
    ];
    let mut consumers = std::collections::BTreeSet::new();
    for view in views {
        let color = match view.risk.level {
            crate::models::RiskLevel::Critical | crate::models::RiskLevel::High => "red",
            crate::models::RiskLevel::Medium => "orange",
            crate::models::RiskLevel::Low => "blue",
            crate::models::RiskLevel::None => "gray",
        };
        let copies = if view.occurrence_count == 1 {
            "copy"
        } else {
            "copies"
        };
        let label = format!(
            "{}\\n{} · {} · {} {copies}",
            escape(view.credential.id.as_str()),
            escape(view.credential.credential_type.as_str()),
            escape(view.primary_environment.as_str()),
            view.occurrence_count
        );
        lines.push(format!(
            "  \"{}\" [label=\"{label}\", color={color}, shape=box, style=rounded];",
            escape(&view.credential.id)
        ));
        for occurrence in &view.occurrences {
            let label = format!(
                "{}\\n{}",
                escape(&occurrence.location),
                escape(&occurrence.provider)
            );
            lines.push(format!(
                "  \"{}\" [label=\"{label}\", shape=ellipse];",
                escape(&occurrence.occ_key)
            ));
            lines.push(format!(
                "  \"{}\" -> \"{}\";",
                escape(&view.credential.id),
                escape(&occurrence.occ_key)
            ));
        }
    }
    for dependency in dependencies {
        let consumer = consumer_id(dependency);
        if consumers.insert(consumer.clone()) {
            let label = format!(
                "{}\\n{}",
                escape(&dependency.dependency.name),
                escape(&dependency.dependency.kind)
            );
            lines.push(format!(
                "  \"{}\" [label=\"{label}\", shape=folder, style=rounded];",
                escape(&consumer)
            ));
        }
        let label = escape(dependency.dependency.detail.as_deref().unwrap_or(""));
        lines.push(format!(
            "  \"{}\" -> \"{}\" [label=\"{label}\", style=dashed];",
            escape(&dependency.occ_key),
            escape(&consumer)
        ));
    }
    lines.push("}".to_string());
    lines.join("\n")
}
