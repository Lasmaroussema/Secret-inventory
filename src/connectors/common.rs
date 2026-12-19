//! Helpers shared by connectors: tag extraction, timestamps and expiry hints.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde_json::Value;

/// Annotation and tag keys that record when a secret stops being valid.
const EXPIRY_KEYS: &[&str] = &[
    "expires",
    "expires-at",
    "expires_at",
    "expiry",
    "expiry-date",
    "expiration",
    "expiration-date",
    "valid-until",
    "ssi.io/expires-at",
    "ssi.io/expires",
];

/// Tags in either shape providers use: a map, or a list of key/value pairs.
pub fn tags_of(value: Option<&Value>) -> BTreeMap<String, String> {
    let mut tags = BTreeMap::new();
    match value {
        Some(Value::Object(map)) => {
            for (key, item) in map {
                if let Some(text) = scalar(item) {
                    tags.insert(key.clone(), text);
                }
            }
        }
        Some(Value::Array(items)) => {
            for item in items {
                let key = ["Key", "key", "Name", "name"]
                    .iter()
                    .find_map(|name| item.get(*name))
                    .and_then(scalar);
                let value = ["Value", "value"]
                    .iter()
                    .find_map(|name| item.get(*name))
                    .and_then(scalar);
                if let (Some(key), Some(value)) = (key, value) {
                    tags.insert(key, value);
                }
            }
        }
        _ => {}
    }
    truncate_tags(&mut tags);
    tags
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// Limit stored tag values; tags are metadata and should never carry payloads.
pub fn truncate_tags(tags: &mut BTreeMap<String, String>) {
    for value in tags.values_mut() {
        if value.chars().count() > 200 {
            *value = value.chars().take(200).collect();
        }
    }
}

/// Expiry recorded in tags or annotations, if any.
pub fn expiry_hint(tags: &BTreeMap<String, String>) -> Option<DateTime<Utc>> {
    for (key, value) in tags {
        let lower = key.to_ascii_lowercase();
        if EXPIRY_KEYS.contains(&lower.as_str()) {
            if let Some(stamp) = flexible_date(value) {
                return Some(stamp);
            }
        }
    }
    None
}

/// Parse RFC 3339, ISO 8601 or `YYYY-MM-DD` timestamps.
pub fn flexible_date(text: &str) -> Option<DateTime<Utc>> {
    let text = text.trim();
    if let Some(stamp) = crate::models::common::parse_ts(text) {
        return Some(stamp);
    }
    if let Ok(date) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return date.and_hms_opt(0, 0, 0).map(|time| time.and_utc());
    }
    // Python-style cloud timestamps without a zone are UTC.
    for format in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y/%m/%d %H:%M:%S",
    ] {
        if let Ok(time) = chrono::NaiveDateTime::parse_from_str(text, format) {
            return Some(time.and_utc());
        }
    }
    None
}

/// Decode a base64 value into transient plaintext.
pub fn decode_base64(text: &str) -> Option<zeroize::Zeroizing<String>> {
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()?;
    Some(zeroize::Zeroizing::new(String::from_utf8(decoded).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tags_accept_both_shapes() {
        let pairs = json!([{"Key": "Team", "Value": "payments"}, {"key": "env", "value": "prod"}]);
        assert_eq!(
            tags_of(Some(&pairs)),
            BTreeMap::from([
                ("Team".to_string(), "payments".to_string()),
                ("env".to_string(), "prod".to_string())
            ])
        );
        let map = json!({"owner": "platform"});
        assert_eq!(tags_of(Some(&map))["owner"], "platform");
        assert!(tags_of(None).is_empty());
    }

    #[test]
    fn expiry_hints_are_found_case_insensitively() {
        let tags = BTreeMap::from([("Expires-At".to_string(), "2027-01-31".to_string())]);
        assert_eq!(
            expiry_hint(&tags).map(|value| value.to_rfc3339()),
            Some("2027-01-31T00:00:00+00:00".to_string())
        );
        let none = BTreeMap::from([("owner".to_string(), "x".to_string())]);
        assert!(expiry_hint(&none).is_none());
        assert!(flexible_date("2026-06-01T12:30:00Z").is_some());
        assert!(flexible_date("2026-06-01 12:30:00.123456").is_some());
        assert!(flexible_date("not a date").is_none());
    }
}
