use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::common::*;
use super::inventory::Evidence;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Source {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub name: String,
    pub provider: String,
    #[serde(default)]
    pub options: BTreeMap<String, serde_json::Value>,
    pub enabled: bool,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl Source {
    pub fn opt_str(&self, key: &str) -> Option<String> {
        match self.options.get(key)? {
            serde_json::Value::String(value) => {
                if value.is_empty() {
                    None
                } else {
                    Some(value.clone())
                }
            }
            serde_json::Value::Number(value) => Some(value.to_string()),
            _ => None,
        }
    }

    pub fn require_str(&self, key: &str) -> crate::error::Result<String> {
        self.opt_str(key).ok_or_else(|| {
            crate::error::Error::InvalidInput(format!(
                "source `{}` ({}) requires the `{}` option",
                self.name, self.provider, key
            ))
        })
    }

    pub fn opt_bool(&self, key: &str, default: bool) -> bool {
        match self.options.get(key) {
            Some(serde_json::Value::Bool(value)) => *value,
            Some(serde_json::Value::String(value)) if value == "true" => true,
            Some(serde_json::Value::String(value)) if value == "false" => false,
            _ => default,
        }
    }

    pub fn opt_u64(&self, key: &str) -> Option<u64> {
        match self.options.get(key)? {
            serde_json::Value::Number(value) => value.as_u64(),
            serde_json::Value::String(value) => value.parse().ok(),
            _ => None,
        }
    }

    pub fn opt_list(&self, key: &str) -> Vec<String> {
        match self.options.get(key) {
            Some(serde_json::Value::Array(values)) => values
                .iter()
                .filter_map(|value| match value {
                    serde_json::Value::String(value) => Some(value.clone()),
                    serde_json::Value::Number(value) => Some(value.to_string()),
                    _ => None,
                })
                .collect(),
            Some(serde_json::Value::String(value)) if !value.is_empty() => {
                vec![value.clone()]
            }
            _ => Vec::new(),
        }
    }
}

str_enum!(
    ScanStatus {
        Running => "running",
        Completed => "completed",
        Partial => "partial",
        Failed => "failed",
    }
);

str_enum!(
    SourceRunStatus {
        Success => "success",
        Error => "error",
        AuthRequired => "auth_required",
        Unsupported => "unsupported",
    }
);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Scan {
    pub id: i64,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub status: ScanStatus,
    pub fingerprint_key_id: String,
    pub sources: Vec<String>,
    pub occurrence_count: usize,
    pub credential_count: usize,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceRun {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub scan_id: i64,
    pub source_name: String,
    pub provider: String,
    pub status: SourceRunStatus,
    pub occurrences: usize,
    pub dependencies: usize,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub identity: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialDependency {
    pub scan_id: i64,
    pub credential_id: String,
    pub occ_key: String,
    #[serde(flatten)]
    pub dependency: super::inventory::Dependency,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Audit {
    pub id: i64,
    pub scan_id: i64,
    pub policy_path: String,
    pub policy_sha256: String,
    pub created_at: DateTime<Utc>,
    pub occurrences_evaluated: usize,
    pub credentials_evaluated: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl Audit {
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.info
    }

    pub fn count(&self, severity: Severity) -> usize {
        match severity {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low => self.low,
            Severity::Info => self.info,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub audit_id: i64,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occ_key: Option<String>,
    pub environment: Environment,
    pub confidence: Confidence,
    pub explanation: String,
    pub recommendation: String,
    pub evidence: Vec<Evidence>,
}

impl Finding {
    pub fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}",
            self.rule_id,
            self.credential_id,
            self.occ_key.as_deref().unwrap_or("-")
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub ts: DateTime<Utc>,
    pub scan_id: Option<i64>,
    pub category: String,
    pub action: String,
    pub outcome: String,
    pub detail: Option<String>,
}
