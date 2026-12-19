//! Parsers that turn structured configuration files into a generic JSON tree, so
//! one walker can classify YAML, JSON, TOMl and INI alike.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Map, Value};

/// Structured formats the filesystem connector parses natively.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    Yaml,
    Toml,
    Ini,
}

impl Format {
    pub fn for_extension(extension: &str) -> Option<Format> {
        match extension.to_ascii_lowercase().as_str() {
            "json" => Some(Format::Json),
            "yaml" | "yml" => Some(Format::Yaml),
            "toml" | "tfvars" => Some(Format::Toml),
            "ini" | "cfg" | "conf" | "cnf" | "properties" => Some(Format::Ini),
            _ => None,
        }
    }

    pub fn resource_type(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Yaml => "yaml",
            Format::Toml => "toml",
            Format::Ini => "ini",
        }
    }
}

/// Parse `text` into a JSON tree. The error is a generic message: parser errors can
/// quote the offending line, which may itself contain a secret.
pub fn parse_text(text: &str, format: Format) -> Result<Value, String> {
    match format {
        Format::Json => serde_json::from_str(text).map_err(|_| "invalid JSON".to_string()),
        Format::Yaml => parse_yaml_documents(text)
            .0
            .into_iter()
            .next()
            .ok_or_else(|| "invalid YAML".to_string()),
        Format::Toml => toml::from_str::<toml::Value>(text)
            .map(|value| toml_to_json(&value))
            .map_err(|_| "invalid TOML".to_string()),
        Format::Ini => Ok(parse_ini(text)),
    }
}

/// Parse every document of a (possibly multi-document) YAML text.
/// Returns the documents and the number of documents that failed to parse.
pub fn parse_yaml_documents(text: &str) -> (Vec<Value>, usize) {
    let mut documents = Vec::new();
    let mut failed = 0;
    for chunk in split_yaml_documents(text) {
        match serde_yaml::from_str::<serde_yaml::Value>(&chunk) {
            Ok(value) => {
                let value = yaml_to_json(&value);
                if !value.is_null() {
                    documents.push(value);
                }
            }
            Err(_) => failed += 1,
        }
    }
    (documents, failed)
}

/// Parse a single YAML document into JSON.
pub fn parse_yaml(text: &str) -> Option<Value> {
    let value = serde_yaml::from_str::<serde_yaml::Value>(text).ok()?;
    let value = yaml_to_json(&value);
    if value.is_null() {
        None
    } else {
        Some(value)
    }
}

fn split_yaml_documents(text: &str) -> Vec<String> {
    let mut documents = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        if line.trim_end() == "---" {
            if !current.trim().is_empty() {
                documents.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
            continue;
        }
        if line.trim_end() == "..." {
            if !current.trim().is_empty() {
                documents.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push_str(line);
        current.push('\n');
    }
    if !current.trim().is_empty() {
        documents.push(current);
    }
    documents
}

/// Convert a YAML value to JSON. Tagged values (`!Ref`, `!Sub`) are dropped: they
/// are references, not secret material.
pub fn yaml_to_json(value: &serde_yaml::Value) -> Value {
    match value {
        serde_yaml::Value::Null => Value::Null,
        serde_yaml::Value::Bool(boolean) => json!(boolean),
        serde_yaml::Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                json!(integer)
            } else if let Some(float) = number.as_f64() {
                json!(float)
            } else {
                Value::Null
            }
        }
        serde_yaml::Value::String(text) => json!(text),
        serde_yaml::Value::Sequence(items) => {
            Value::Array(items.iter().map(yaml_to_json).collect())
        }
        serde_yaml::Value::Mapping(mapping) => {
            let mut object = Map::new();
            for (key, item) in mapping {
                let key = match key {
                    serde_yaml::Value::String(text) => text.clone(),
                    other => match serde_yaml::to_string(other) {
                        Ok(text) => text.trim().to_string(),
                        Err(_) => continue,
                    },
                };
                object.insert(key, yaml_to_json(item));
            }
            Value::Object(object)
        }
        serde_yaml::Value::Tagged(_) => Value::Null,
    }
}

/// Convert a TOML value to JSON.
pub fn toml_to_json(value: &toml::Value) -> Value {
    match value {
        toml::Value::String(text) => json!(text),
        toml::Value::Integer(integer) => json!(integer),
        toml::Value::Float(float) => json!(float),
        toml::Value::Boolean(boolean) => json!(boolean),
        toml::Value::Datetime(datetime) => json!(datetime.to_string()),
        toml::Value::Array(items) => Value::Array(items.iter().map(toml_to_json).collect()),
        toml::Value::Table(table) => Value::Object(
            table
                .iter()
                .map(|(key, item)| (key.clone(), toml_to_json(item)))
                .collect(),
        ),
    }
}

/// Minimal INI / properties parser: `[section]` headers and `key = value` lines.
/// Keys keep their dots (`spring.datasource.password`), which carries the naming signal.
pub fn parse_ini(text: &str) -> Value {
    let mut root = Map::new();
    let mut section: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = Some(line[1..line.len() - 1].trim().to_string());
            continue;
        }
        let Some((key, value)) = split_key_value(line) else {
            continue;
        };
        let value = value
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        match &section {
            Some(name) => {
                let entry = root
                    .entry(name.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Value::Object(object) = entry {
                    object.insert(key, json!(value));
                }
            }
            None => {
                root.insert(key, json!(value));
            }
        }
    }
    Value::Object(root)
}

fn split_key_value(line: &str) -> Option<(String, String)> {
    let mut in_quotes: Option<char> = None;
    for (index, character) in line.char_indices() {
        match (character, in_quotes) {
            ('"' | '\'', None) => in_quotes = Some(character),
            (quote, Some(current)) if quote == current => in_quotes = None,
            ('=' | ':', None) if index > 0 => {
                let key = line[..index].trim();
                let value = line[index + 1..].trim();
                if key.is_empty() {
                    return None;
                }
                return Some((key.to_string(), value.to_string()));
            }
            _ => {}
        }
    }
    None
}

/// Heuristic: does this text look like a YAML mapping or list rather than prose?
/// It only gates a parse attempt, so false positives are harmless: the result is
/// used only when it parses to a mapping or a list.
pub fn looks_like_yaml(text: &str) -> bool {
    static KEY_LINE: OnceLock<Regex> = OnceLock::new();
    let key_line = KEY_LINE
        .get_or_init(|| Regex::new(r#"^[-A-Za-z0-9_."'()\[\]@]+:(\s|$)"#).expect("static regex"));
    let mut structure = 0;
    let mut other = 0;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if key_line.is_match(trimmed) || trimmed.starts_with("- ") {
            structure += 1;
        } else {
            other += 1;
        }
    }
    structure > 0 && structure >= other
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_document_yaml() {
        let text =
            "kind: Secret\nmetadata:\n  name: a\n---\nkind: ConfigMap\nmetadata:\n  name: b\n";
        let (documents, failed) = parse_yaml_documents(text);
        assert_eq!(failed, 0);
        assert_eq!(documents.len(), 2);
        assert_eq!(documents[1]["metadata"]["name"], "b");
    }

    #[test]
    fn yaml_numbers_and_tags_convert_to_json() {
        let value = parse_yaml("a: 1\nb: 1.5\nc: ~\nd: !Ref Something\n").unwrap();
        assert_eq!(value["a"], json!(1));
        assert_eq!(value["b"], json!(1.5));
        assert!(value["c"].is_null());
        assert!(value["d"].is_null());
    }

    #[test]
    fn ini_sections_nest_and_keep_dotted_keys() {
        let value = parse_ini("[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n; comment\n[spring.datasource]\npassword: hunter2\n");
        assert_eq!(
            value["default"]["aws_access_key_id"],
            "AKIAIOSFODNN7EXAMPLE"
        );
        assert_eq!(value["spring.datasource"]["password"], "hunter2");
    }

    #[test]
    fn toml_converts_to_json() {
        let value: toml::Value =
            toml::from_str("[db]\npassword = \"hunter2\"\nport = 5432\n").unwrap();
        let json = toml_to_json(&value);
        assert_eq!(json["db"]["password"], "hunter2");
        assert_eq!(json["db"]["port"], json!(5432));
    }

    #[test]
    fn yaml_detection_separates_structure_from_prose() {
        assert!(looks_like_yaml("apiVersion: v1\nkind: Secret\n"));
        assert!(looks_like_yaml("- name: a\n- name: b\n"));
        assert!(!looks_like_yaml(
            "This is a README.\nIt has paragraphs: yes, several lines here.\n"
        ));
    }
}
