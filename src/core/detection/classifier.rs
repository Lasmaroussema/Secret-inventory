//! Classification of key/value pairs and blobs into typed credentials.
//!
//! Two signals decide whether a value is a credential:
//!
//! 1. **Key name.** `DB_PASSWORD`, `aws_secret_access_key`, `client-key-data`:
//!    the whole value is the secret. This is the primary signal for dotenv and
//!    structured files and needs no entropy estimation.
//! 2. **Value format.** A GitHub token, a JWT, a PEM private key or a URL with an
//!    embedded password is recognized wherever it appears.
//!
//! Placeholders (`changeme`, `<your-key>`, documented example keys) and variable
//! references (`${VAR}`) are recognized and never treated as real secrets.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine as _;
use regex::Regex;
use serde_json::Value;
use zeroize::Zeroizing;

use super::dotenv;
use super::rules::Detector;
use super::structured;
use crate::models::common::{Confidence, CredentialType};

/// A value classified as a credential. `secret` is plaintext and zeroed on drop.
#[derive(Clone, Debug)]
pub struct Classified {
    /// Locator of the value inside its resource, for example `/services/db/environment/DB_PASSWORD`.
    pub field: String,
    pub secret: Zeroizing<String>,
    pub credential_type: CredentialType,
    /// Unredacted identifier such as a user name; callers redact it before storage.
    pub identity_hint: Option<String>,
    pub is_placeholder: bool,
    /// `key-name`, `pattern` or `docker-auth`.
    pub method: &'static str,
    pub confidence: Confidence,
    pub metadata: BTreeMap<String, String>,
}

/// Tokens that make a key name look like it holds a secret.
const SECRET_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "secrets",
    "token",
    "tokens",
    "credential",
    "credentials",
    "passphrase",
    "apikey",
    "privatekey",
    "accesskey",
    "dsn",
    "bearer",
    "jwt",
    "webhook",
    "authorization",
];

/// `key` and `auth` only count when combined with one of these.
const KEY_MODIFIERS: &[&str] = &[
    "api",
    "access",
    "private",
    "secret",
    "client",
    "signing",
    "encryption",
    "license",
    "ssh",
    "session",
    "master",
    "storage",
    "service",
    "account",
    "cert",
    "auth",
    "token",
    "admin",
    "aws",
    "gcp",
    "azure",
    "vault",
    "jwt",
    "pgp",
    "hmac",
    "tls",
    "ssl",
    "docker",
    "kube",
    "k8s",
    "pk",
    "priv",
    "registry",
    "sandbox",
    "prod",
    "keystore",
];

const AUTH_MODIFIERS: &[&str] = &[
    "basic", "bearer", "token", "key", "header", "client", "docker", "registry", "proxy",
];

/// Tokens that turn a secret-looking key into a reference: `secret_name`,
/// `password_file`, `token_url` hold locations and identifiers, not secrets.
const NEGATING_TOKENS: &[&str] = &[
    "name",
    "names",
    "path",
    "paths",
    "file",
    "files",
    "filename",
    "dir",
    "directory",
    "url",
    "uri",
    "endpoint",
    "arn",
    "length",
    "len",
    "size",
    "id",
    "ids",
    "ttl",
    "port",
    "host",
    "enabled",
    "version",
    "algorithm",
    "algo",
    "ref",
    "reference",
    "refs",
    "kms",
    "region",
    "role",
    "profile",
    "env",
    "type",
    "kind",
    "prefix",
    "pattern",
    "format",
    "encoding",
    "rotation",
    "policy",
    "rules",
    "interval",
    "schedule",
    "provider",
    "source",
    "selector",
    "label",
    "labels",
    "annotation",
    "annotations",
    "comment",
    "description",
    "desc",
    // `imagePullSecrets`, `secretStore`: lists of names and stores, never values.
    "pull",
    "store",
];

/// Exact values that are examples rather than real secrets.
const PLACEHOLDER_VALUES: &[&str] = &[
    "changeme",
    "change_me",
    "change-me",
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "placeholder",
    "example",
    "sample",
    "dummy",
    "todo",
    "fixme",
    "redacted",
    "hidden",
    "masked",
    "null",
    "none",
    "nil",
    "undefined",
    "unknown",
    "true",
    "false",
    "notreal",
    "not-a-real-secret",
    "not-a-secret",
    "no-secret",
    "n/a",
    "tbd",
    "removed",
    "deleted",
    "omitted",
    "supersecret",
    "topsecret",
    "my_password",
    "my-password",
    "mysecret",
    "my_secret",
    "my-secret",
    "mypassword",
    "my-password",
    "my_token",
    "mytoken",
    "my-api-key",
    "myapikey",
];

/// Values that start with one of these are templates, never secrets.
const PLACEHOLDER_PREFIXES: &[&str] = &[
    "<",
    "your_",
    "your-",
    "replace_",
    "replace-",
    "replace_me",
    "insert_",
    "insert-",
    "put_",
    "put-",
    "enter_",
    "enter-",
    "$(",
    "%(",
    "{{",
    "xxxx",
    "****",
];

/// Documented example credentials that look real to pattern matching.
const DOCUMENTED_EXAMPLES: &[&str] = &[
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
];

fn env_reference() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^(?:\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]*\}\}|<[<>A-Za-z0-9_ ./\-]+>|\$\([^)]*\)|\$\[[^\]]*\]|[A-Za-z_][A-Za-z0-9_.]*\("[^"]*"\))$"#,
        )
        .expect("static regex")
    })
}

/// Whether `value` is a template or example rather than a real secret. This is
/// broad on purpose: it gates generic pattern matches and structured-file values.
pub fn is_placeholder(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() || is_documented_example(value) {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    if PLACEHOLDER_VALUES.contains(&lower.as_str()) {
        return true;
    }
    if PLACEHOLDER_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    if is_fill(&lower) {
        return true;
    }
    let first = value.chars().next().unwrap_or(' ');
    value.len() >= 3 && value.chars().all(|character| character == first)
}

/// A redaction such as `****`, `xxxx`, `----` or `____`: nothing but fill characters.
/// PEM headers start with dashes too, so only whole-value fills count.
fn is_fill(value: &str) -> bool {
    value.len() >= 3
        && value
            .chars()
            .all(|character| matches!(character, '*' | 'x' | '-' | '_' | '.' | '<' | '>'))
}

/// Whether `value` is a credential published in provider documentation. These
/// look real to pattern matching but are known not to be secrets, so SSI keeps
/// them in the inventory flagged as placeholders instead of raising findings.
pub fn is_documented_example(value: &str) -> bool {
    let value = value.trim();
    DOCUMENTED_EXAMPLES.iter().any(|example| *example == value)
        || value.starts_with("AKIAIOSFODNN7EXAMPLE")
        || value == "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

/// Whether `value` is a reference to another variable (`${DB_PASSWORD}`, `%VAR%`,
/// `{{ secret }}`, `secretKeyRef("x")`) rather than a secret itself.
pub fn is_env_reference(value: &str) -> bool {
    env_reference().is_match(value.trim())
}

/// Tokens of a key name, splitting on punctuation and camelCase boundaries:
/// `secretKeyRef` -> `secret, key, ref`.
fn key_tokens(key: &str) -> Vec<String> {
    let mut normalized = String::with_capacity(key.len() + 8);
    let mut previous: Option<char> = None;
    for character in key.chars() {
        if let Some(before) = previous {
            let camel = before.is_lowercase() && character.is_uppercase();
            let digit = before.is_alphabetic() && character.is_ascii_digit();
            if camel || digit {
                normalized.push(' ');
            }
        }
        normalized.push(character);
        previous = Some(character);
    }
    crate::util::split_tokens(&normalized)
}

/// Whether a key name signals that its value is a secret.
pub fn key_is_secret_like(key: &str) -> bool {
    let tokens = key_tokens(key);
    if tokens.is_empty() {
        return false;
    }
    if tokens
        .iter()
        .any(|token| NEGATING_TOKENS.contains(&token.as_str()))
    {
        return false;
    }
    // Compound tokens such as `apikey` or `privatekey` already carry their modifier.
    let direct = tokens
        .iter()
        .any(|token| SECRET_TOKENS.contains(&token.as_str()));
    let modified = tokens.iter().enumerate().any(|(index, token)| {
        let modifiers: Vec<&String> = tokens
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, value)| value)
            .collect();
        (token == "key"
            && modifiers
                .iter()
                .any(|m| KEY_MODIFIERS.contains(&m.as_str())))
            || (token == "auth"
                && modifiers
                    .iter()
                    .any(|m| AUTH_MODIFIERS.contains(&m.as_str())))
    });
    direct || modified
}

/// Best guess of the credential type from a secret-looking key name.
pub fn type_for_key(key: &str) -> CredentialType {
    let joined = key_tokens(key).join("_");
    if joined.contains("aws") && joined.contains("secret") {
        return CredentialType::AwsSecretKey;
    }
    if joined.contains("private")
        || joined.contains("ssh")
        || joined.contains("rsa")
        || joined.contains("ed25519")
    {
        return CredentialType::PrivateKey;
    }
    if joined.contains("jwt") {
        return CredentialType::Jwt;
    }
    if joined.contains("api") {
        return CredentialType::ApiKey;
    }
    if joined.contains("token") || joined.contains("bearer") || joined.contains("authorization") {
        return CredentialType::Token;
    }
    if joined.contains("connection") || joined.contains("dsn") || joined.contains("conn") {
        return CredentialType::ConnectionString;
    }
    if joined.contains("pass") {
        return CredentialType::Password;
    }
    CredentialType::GenericSecret
}

/// Entropy gate for the generic assignment rule. Code contains many assignments
/// to secret-looking names whose values are identifiers, references or URLs.
pub fn looks_like_secret(value: &str) -> bool {
    if value.len() < 8 || value.len() > 256 {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    const REJECT_PREFIXES: &[&str] = &[
        "http://",
        "https://",
        "ftp://",
        "./",
        "/",
        "~/",
        "var.",
        "local.",
        "module.",
        "data.",
        "env.",
        "config.",
        "settings.",
        "self.",
        "this.",
        "os.environ",
        "process.env",
        "system.getenv",
        "getenv",
        "secret",
        "password",
        "token",
        "true",
        "false",
        "null",
        "none",
        "nil",
        "undefined",
        "changeme",
    ];
    if REJECT_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return false;
    }
    const REJECT_SUFFIXES: &[&str] = &[
        ".pem", ".key", ".crt", ".cer", ".pub", ".p12", ".json", ".yaml", ".yml", ".txt", ".env",
        ".tf", ".tfvars",
    ];
    if REJECT_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)) {
        return false;
    }
    let has_digit = value.chars().any(|character| character.is_ascii_digit());
    let has_symbol = value.chars().any(|character| {
        !character.is_ascii_alphanumeric() && character != '_' && character != '.'
    });
    if !has_digit && !has_symbol {
        return false;
    }
    shannon_entropy(value) >= 3.0
}

/// Shannon entropy in bits per character.
fn shannon_entropy(text: &str) -> f64 {
    let mut counts = [0usize; 256];
    for byte in text.as_bytes() {
        counts[*byte as usize] += 1;
    }
    let total = text.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

/// Metadata derived from a known credential format.
fn pattern_metadata(rule_id: &str, value: &str) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert("detected_by".to_string(), rule_id.to_string());
    match rule_id {
        "jwt" => {
            if let Some(claims) = jwt_claims(value) {
                metadata.extend(claims);
            }
        }
        "private-key" => {
            let header = value.lines().next().unwrap_or("");
            if header.contains("ENCRYPTED") {
                metadata.insert("passphrase_protected".to_string(), "true".to_string());
            }
            let algorithm = header
                .trim_start_matches("-----BEGIN ")
                .trim_end_matches(" PRIVATE KEY-----")
                .trim_end_matches(" PRIVATE KEY BLOCK-----")
                .replace("ENCRYPTED ", "");
            metadata.insert("key_algorithm".to_string(), algorithm.trim().to_string());
        }
        "stripe-key" => {
            metadata.insert(
                "test_mode".to_string(),
                value.starts_with("sk_test_").to_string(),
            );
        }
        "url-credentials" => {
            if let Some((scheme, _)) = value.split_once("://") {
                metadata.insert("scheme".to_string(), scheme.to_string());
            }
        }
        "aws-secret-key" => {
            metadata.insert("key_length".to_string(), value.len().to_string());
        }
        _ => {}
    }
    metadata
}

/// Expiry and issue time of a JWT, read from its payload without verifying the signature.
pub fn jwt_claims(token: &str) -> Option<BTreeMap<String, String>> {
    let payload = token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let claims: Value = serde_json::from_slice(&decoded).ok()?;
    let mut metadata = BTreeMap::new();
    for claim in ["exp", "iat", "nbf"] {
        let stamp = claims
            .get(claim)
            .and_then(Value::as_i64)
            .and_then(crate::models::common::epoch_to_utc)
            .map(|value| crate::models::common::ts(&value));
        if let Some(stamp) = stamp {
            metadata.insert(format!("jwt_{claim}"), stamp);
        }
    }
    Some(metadata)
}

/// `auth` values in Docker configuration carry base64(`user:password`).
fn docker_auth(field: &str, value: &str) -> Option<Classified> {
    let decoded = Zeroizing::new(String::from_utf8(BASE64.decode(value).ok()?).ok()?);
    let (user, password) = decoded.split_once(':')?;
    if password.is_empty() {
        return None;
    }
    Some(Classified {
        field: field.to_string(),
        secret: Zeroizing::new(password.to_string()),
        credential_type: CredentialType::Password,
        identity_hint: Some(user.to_string()),
        is_placeholder: is_documented_example(password),
        method: "docker-auth",
        confidence: Confidence::High,
        metadata: BTreeMap::new(),
    })
}

fn classified(
    field: &str,
    value: &str,
    credential_type: CredentialType,
    placeholder: bool,
    method: &'static str,
    mut metadata: BTreeMap<String, String>,
) -> Classified {
    metadata.insert("detection".to_string(), method.to_string());
    Classified {
        field: field.to_string(),
        secret: Zeroizing::new(value.to_string()),
        credential_type,
        identity_hint: None,
        is_placeholder: placeholder,
        method,
        confidence: Confidence::High,
        metadata,
    }
}

/// Classify a single key/value pair. Returns multiple results only when the value
/// is not a secret itself but contains well-known credential formats.
pub fn classify_leaf(
    field: &str,
    key: &str,
    value: &str,
    detector: &Detector,
    keep_placeholders: bool,
) -> Vec<Classified> {
    let value = value.trim();
    if value.is_empty() || is_env_reference(value) {
        return Vec::new();
    }
    // `is_placeholder` on the result means "documented example"; broad placeholder
    // words are either dropped (`!keep_placeholders`) or kept as real, if weak, values.
    if is_placeholder(value) && !keep_placeholders {
        return Vec::new();
    }
    let placeholder = is_documented_example(value);

    if key.eq_ignore_ascii_case("auth") {
        if let Some(found) = docker_auth(field, value) {
            return vec![found];
        }
    }

    let strong = detector.scan_strong(value);
    // A full-value match of a known credential format. An access key id is an
    // identifier rather than a secret, but it is inventoried too: it is half of
    // a key pair and the connector pairs it with its secret key.
    let whole = strong
        .iter()
        .find(|found| found.start == 0 && found.end == value.len());

    if key_is_secret_like(key) {
        let mut metadata = BTreeMap::new();
        if !key.is_empty() {
            metadata.insert("key".to_string(), key.to_string());
        }
        return match whole {
            // The whole value is a credential, typed by its format.
            Some(found) => {
                let mut metadata = pattern_metadata(found.rule_id, value);
                metadata.extend(metadata_key(key));
                vec![classified(
                    field,
                    value,
                    found.credential_type,
                    placeholder,
                    "pattern",
                    metadata,
                )]
            }
            None => vec![classified(
                field,
                value,
                type_for_key(key),
                placeholder,
                "key-name",
                metadata,
            )],
        };
    }

    // The key name is not secret-looking: only a complete well-known credential counts.
    if let Some(found) = whole {
        return vec![classified(
            field,
            value,
            found.credential_type,
            placeholder,
            "pattern",
            pattern_metadata(found.rule_id, value),
        )];
    }
    Vec::new()
}

fn metadata_key(key: &str) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    if !key.is_empty() {
        metadata.insert("key".to_string(), key.to_string());
    }
    metadata
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Key name of a JSON-pointer-like path: the last segment without its array index.
fn leaf_key(path: &str) -> String {
    let last = path.rsplit('/').next().unwrap_or("");
    match last.find('[') {
        Some(index) => last[..index].to_string(),
        None => last.to_string(),
    }
}

/// Classify every scalar of a JSON tree. `prefix` locates the tree inside its
/// resource; each result's `field` is a JSON-pointer-like path under it.
pub fn walk_json(
    prefix: &str,
    value: &Value,
    detector: &Detector,
    keep_placeholders: bool,
) -> Vec<Classified> {
    let mut out = Vec::new();
    walk(prefix, value, detector, keep_placeholders, &mut out);
    out
}

fn walk(
    prefix: &str,
    value: &Value,
    detector: &Detector,
    keep_placeholders: bool,
    out: &mut Vec<Classified>,
) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let path = format!("{prefix}/{key}");
                if item.is_object() || item.is_array() {
                    walk(&path, item, detector, keep_placeholders, out);
                } else if let Some(text) = scalar_text(item) {
                    out.extend(classify_leaf(
                        &path,
                        key,
                        &text,
                        detector,
                        keep_placeholders,
                    ));
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let path = format!("{prefix}[{index}]");
                if item.is_object() || item.is_array() {
                    walk(&path, item, detector, keep_placeholders, out);
                } else if let Some(text) = scalar_text(item) {
                    let key = leaf_key(prefix);
                    out.extend(classify_leaf(
                        &path,
                        &key,
                        &text,
                        detector,
                        keep_placeholders,
                    ));
                }
            }
        }
        scalar => {
            if let Some(text) = scalar_text(scalar) {
                let key = leaf_key(prefix);
                out.extend(classify_leaf(
                    prefix,
                    &key,
                    &text,
                    detector,
                    keep_placeholders,
                ));
            }
        }
    }
}

/// Classify a blob stored as one value: a JSON document, a YAML document, an
/// dotenv listing, a PEM key or a single secret. Used for Kubernetes Secret keys,
/// cloud secret payloads and Terraform state attributes.
///
/// `force` marks contexts where the container itself guarantees the value is
/// secret material (an AWS SecureString, a Secrets Manager payload): a bare
/// scalar that matches no key-name or format rule is then kept as a generic
/// secret instead of being dropped.
pub fn classify_blob(field: &str, blob: &str, detector: &Detector, force: bool) -> Vec<Classified> {
    let trimmed = blob.trim();
    if trimmed.is_empty() || is_env_reference(trimmed) {
        return Vec::new();
    }

    if (trimmed.starts_with('{') || trimmed.starts_with('[')) && !trimmed.contains("-----BEGIN") {
        if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
            if value.is_object() || value.is_array() {
                return walk_json(field, &value, detector, false);
            }
        }
    }
    if structured::looks_like_yaml(trimmed) && !trimmed.contains("-----BEGIN") {
        if let Some(value) = structured::parse_yaml(trimmed) {
            if value.is_object() || value.is_array() {
                return walk_json(field, &value, detector, false);
            }
        }
    }
    if dotenv::looks_like_dotenv(trimmed) {
        return dotenv::parse_dotenv(trimmed)
            .into_iter()
            .flat_map(|line| {
                classify_leaf(
                    &format!("{field}#{}", line.key),
                    &line.key,
                    &line.value,
                    detector,
                    false,
                )
            })
            .collect();
    }
    let key = field.rsplit(['/', '#', '.']).next().unwrap_or("");
    let mut found = classify_leaf(field, key, trimmed, detector, false);
    if found.is_empty() && force && !is_placeholder(trimmed) {
        let mut metadata = BTreeMap::new();
        metadata.insert("detection".to_string(), "container-value".to_string());
        metadata.insert("key".to_string(), key.to_string());
        found.push(Classified {
            field: field.to_string(),
            secret: Zeroizing::new(trimmed.to_string()),
            credential_type: CredentialType::GenericSecret,
            identity_hint: None,
            is_placeholder: false,
            method: "container-value",
            confidence: Confidence::High,
            metadata,
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detector() -> Detector {
        Detector::new().unwrap()
    }

    fn fields(text: &str) -> Vec<String> {
        let value = serde_json::from_str::<Value>(text).unwrap();
        walk_json("", &value, &detector(), false)
            .into_iter()
            .map(|found| found.field)
            .collect()
    }

    #[test]
    fn key_names_signal_secrets() {
        assert!(key_is_secret_like("DB_PASSWORD"));
        assert!(key_is_secret_like("aws_secret_access_key"));
        assert!(key_is_secret_like("X-API-KEY"));
        assert!(key_is_secret_like("client-key-data"));
        assert!(key_is_secret_like("Authorization"));
        assert!(!key_is_secret_like("aws_access_key_id"));
        assert!(!key_is_secret_like("secret_name"));
        assert!(!key_is_secret_like("secretKeyRef"));
        assert!(!key_is_secret_like("password_file"));
        assert!(!key_is_secret_like("sort_key"));
        assert!(!key_is_secret_like("DATABASE_URL"));
        assert!(!key_is_secret_like("username"));
        assert!(!key_is_secret_like("imagePullSecrets"));
    }

    #[test]
    fn types_follow_key_names() {
        assert_eq!(type_for_key("DB_PASSWORD"), CredentialType::Password);
        assert_eq!(
            type_for_key("AWS_SECRET_ACCESS_KEY"),
            CredentialType::AwsSecretKey
        );
        assert_eq!(type_for_key("GITHUB_TOKEN"), CredentialType::Token);
        assert_eq!(type_for_key("ssh_privatekey"), CredentialType::PrivateKey);
        assert_eq!(type_for_key("STRIPE_API_KEY"), CredentialType::ApiKey);
        assert_eq!(type_for_key("MY_SECRET"), CredentialType::GenericSecret);
    }

    #[test]
    fn placeholders_and_references_are_not_secrets() {
        for value in [
            "changeme",
            "<your-key>",
            "password",
            "AKIAIOSFODNN7EXAMPLE",
            "xxxxx",
            "${DB_PASSWORD}",
            "$PASSWORD",
            "%VAR%",
            "{{ secret.value }}",
        ] {
            let text = format!("password: {value}");
            assert!(
                fields(&format!("{{\"password\": \"{value}\"}}")).is_empty(),
                "{text}"
            );
        }
        assert!(is_env_reference("secretKeyRef(\"db\")"));
        assert!(!is_placeholder("hunter2"));
    }

    #[test]
    fn walker_finds_nested_and_array_values() {
        let text = r#"{
            "services": {"db": {"environment": {"DB_USER": "app", "DB_PASSWORD": "S3cret-Pass"}}},
            "users": [{"name": "a", "token": "abcdefghijklmnop"}],
            "host": "db.example.com",
            "replicas": 3
        }"#;
        assert_eq!(
            fields(text),
            vec!["/services/db/environment/DB_PASSWORD", "/users[0]/token"]
        );
    }

    #[test]
    fn well_known_formats_are_found_without_a_secret_key() {
        let found = classify_leaf(
            "/note",
            "note",
            "ghp_0123456789abcdefghijklmnopqrstuvwxAB",
            &detector(),
            false,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].credential_type, CredentialType::Token);
    }

    #[test]
    fn docker_auth_is_decoded() {
        let encoded = BASE64.encode("deploy:s3cret-pass");
        let found = classify_leaf(
            "/auths/registry.example.com/auth",
            "auth",
            &encoded,
            &detector(),
            false,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].identity_hint.as_deref(), Some("deploy"));
        assert_eq!(found[0].secret.as_str(), "s3cret-pass");
    }

    #[test]
    fn blob_classification_handles_json_yaml_and_dotenv() {
        let detector = detector();
        let json = classify_blob(
            "config.json",
            r#"{"database": {"password": "p@ss-word-1"}}"#,
            &detector,
            false,
        );
        assert_eq!(json.len(), 1);
        assert_eq!(json[0].field, "config.json/database/password");

        let yaml = classify_blob(
            "settings.yaml",
            "db:\n  password: p@ss-word-1\n",
            &detector,
            false,
        );
        assert_eq!(yaml.len(), 1);
        assert_eq!(yaml[0].field, "settings.yaml/db/password");

        let env = classify_blob(
            "env",
            "HOST=db\nDB_PASSWORD=p@ss-word-1\n",
            &detector,
            false,
        );
        assert_eq!(env.len(), 1);
        assert_eq!(env[0].field, "env#DB_PASSWORD");

        let pem = classify_blob(
            "tls.key",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----\n",
            &detector,
            false,
        );
        assert_eq!(pem.len(), 1);
        assert_eq!(pem[0].credential_type, CredentialType::PrivateKey);
    }

    #[test]
    fn jwt_claims_are_decoded() {
        // Header {"alg":"none"} and payload {"exp": 1900000000} encoded as base64url.
        let token = "eyJhbGciOiJub25lIn0.eyJleHAiOjE5MDAwMDAwMDB9.c2ln";
        let claims = jwt_claims(token).unwrap();
        assert_eq!(
            claims.get("jwt_exp").map(String::as_str),
            Some("2030-03-17T17:46:40Z")
        );
    }

    #[test]
    fn generic_values_need_structure() {
        assert!(looks_like_secret("Xk9!mQ2#vL7pR4zd"));
        assert!(!looks_like_secret("mySecretValue"));
        assert!(!looks_like_secret("db_password_value"));
        assert!(!looks_like_secret("https://example.com/x"));
        assert!(!looks_like_secret("adminadmin"));
    }
}
