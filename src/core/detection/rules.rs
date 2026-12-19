//! Built-in credential detection rules for free-text content.
//!
//! The rule set covers well-known credential formats (AWS keys, GitHub and GitLab
//! tokens, JWTs, private keys, and so on) plus one entropy-gated generic rule for
//! `password = "..."` style assignments in source code. Structured files (YAML,
//! JSON, TOML, INI, dotenv) are handled by the classifier instead, which uses
//! key names as the primary signal.

use regex::Regex;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::models::common::{Confidence, CredentialType};

use super::classifier;

pub struct Rule {
    pub id: &'static str,
    pub credential_type: CredentialType,
    pub confidence: Confidence,
    /// Generic rules additionally require a secret-looking key name and entropy.
    pub generic: bool,
    regex: Regex,
}

/// One credential found in a text. `secret` holds plaintext and is zeroed on drop.
#[derive(Clone, Debug)]
pub struct Detected {
    pub rule_id: &'static str,
    pub credential_type: CredentialType,
    pub confidence: Confidence,
    /// Found by the entropy-gated `generic-assignment` rule rather than a known format.
    pub generic: bool,
    pub start: usize,
    pub end: usize,
    /// Key name the value was assigned to, when known.
    pub key: Option<String>,
    pub secret: Zeroizing<String>,
}

/// `id`, credential type, confidence, is generic, pattern. Group 1 (when present)
/// holds the secret; otherwise the whole match is the secret. For the generic rule
/// group 1 is the key and group 2 the value.
const RULES: &[(&str, CredentialType, Confidence, bool, &str)] = &[
    (
        "aws-access-key-id",
        CredentialType::AwsAccessKey,
        Confidence::High,
        false,
        r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
    ),
    (
        "aws-secret-key",
        CredentialType::AwsSecretKey,
        Confidence::High,
        false,
        r"(?i)\baws.{0,20}?['\s=]{0,3}([0-9a-z+/=]{40})(?:[^0-9a-z+/=]|$)",
    ),
    (
        "github-token",
        CredentialType::Token,
        Confidence::High,
        false,
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
    ),
    (
        "gitlab-token",
        CredentialType::Token,
        Confidence::High,
        false,
        r"\bglpat-[0-9A-Za-z\-_]{20,}",
    ),
    (
        "slack-token",
        CredentialType::Token,
        Confidence::High,
        false,
        r"\bxox[baprse]-[0-9A-Za-z-]{10,250}",
    ),
    (
        "slack-webhook",
        CredentialType::GenericSecret,
        Confidence::High,
        false,
        r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9]+",
    ),
    (
        "stripe-key",
        CredentialType::ApiKey,
        Confidence::High,
        false,
        r"\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,247}\b",
    ),
    (
        "google-api-key",
        CredentialType::ApiKey,
        Confidence::High,
        false,
        r"\bAIza[0-9A-Za-z\-_]{35}",
    ),
    (
        "jwt",
        CredentialType::Jwt,
        Confidence::High,
        false,
        r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b",
    ),
    (
        "private-key",
        CredentialType::PrivateKey,
        Confidence::High,
        false,
        r"(?s)-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----",
    ),
    (
        "openai-key",
        CredentialType::ApiKey,
        Confidence::High,
        false,
        r"\b(?:sk-[A-Za-z0-9_-]{20}T3BlbkFJ[A-Za-z0-9_-]{20}|sk-proj-[A-Za-z0-9_-]{20,})(?:[^A-Za-z0-9_-]|$)",
    ),
    (
        "anthropic-key",
        CredentialType::ApiKey,
        Confidence::High,
        false,
        r"\bsk-ant-[A-Za-z0-9_\-]{24,}(?:[^A-Za-z0-9_\-]|$)",
    ),
    (
        "sendgrid-key",
        CredentialType::ApiKey,
        Confidence::High,
        false,
        r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?:[^A-Za-z0-9_\-.]|$)",
    ),
    (
        "twilio-key",
        CredentialType::ApiKey,
        Confidence::High,
        false,
        r"\bSK[0-9a-fA-F]{32}(?:[^0-9a-fA-F]|$)",
    ),
    (
        "npm-token",
        CredentialType::Token,
        Confidence::High,
        false,
        r"\bnpm_[A-Za-z0-9]{36}(?:[^A-Za-z0-9]|$)",
    ),
    (
        "vault-token",
        CredentialType::Token,
        Confidence::High,
        false,
        r"\bhv[bs]\.[A-Za-z0-9_\-]{20,}",
    ),
    (
        "azure-storage-key",
        CredentialType::GenericSecret,
        Confidence::High,
        false,
        r"AccountKey=([A-Za-z0-9+/=]{60,100})",
    ),
    (
        "url-credentials",
        CredentialType::ConnectionString,
        Confidence::High,
        false,
        r#"[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@"'<>]+:([^\s@"'<>]{3,})@[A-Za-z0-9.\-]+"#,
    ),
    (
        "generic-assignment",
        CredentialType::GenericSecret,
        Confidence::Low,
        true,
        r#"(?i)\b([A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|private[_-]?key|passphrase|bearer))\b\s*["']{0,3}(?:=>|:=|=|:)\s*["']?([^\s"'`,;(){}\[\]<>|\\$]{8,256})"#,
    ),
];

pub struct Detector {
    rules: Vec<Rule>,
    key_before: Regex,
}

impl Detector {
    pub fn new() -> Result<Self> {
        let mut rules = Vec::new();
        for (id, credential_type, confidence, generic, pattern) in RULES {
            rules.push(Rule {
                id,
                credential_type: *credential_type,
                confidence: *confidence,
                regex: Regex::new(pattern).map_err(|error| {
                    Error::Other(format!("built-in rule `{id}` does not compile: {error}"))
                })?,
                generic: *generic,
            });
        }
        let key_before = Regex::new(r#"([A-Za-z0-9_.\-/]+)\s*[:=]>?\s*["']?\s*$"#)?;
        Ok(Detector { rules, key_before })
    }

    /// Find every credential in `text`. Overlapping matches are resolved in favour
    /// of the more specific (non-generic, longer) rule.
    pub fn scan(&self, text: &str) -> Vec<Detected> {
        self.scan_inner(text, true)
    }

    /// Find only well-known credential formats, ignoring generic assignments.
    pub fn scan_strong(&self, text: &str) -> Vec<Detected> {
        self.scan_inner(text, false)
    }

    fn scan_inner(&self, text: &str, include_generic: bool) -> Vec<Detected> {
        let mut found: Vec<Detected> = Vec::new();
        for rule in &self.rules {
            if rule.generic && !include_generic {
                continue;
            }
            for captures in rule.regex.captures_iter(text) {
                let whole = captures.get(0).expect("match 0 always exists");
                let secret_range = captures.get(1).unwrap_or(whole);
                let secret = match rule.generic {
                    // Group 1 is the key for the generic rule, group 2 the value.
                    true => match captures.get(2) {
                        Some(value) => value,
                        None => continue,
                    },
                    false => secret_range,
                };
                let secret = Zeroizing::new(secret.as_str().to_string());
                let key = match rule.generic {
                    true => captures.get(1).map(|key| key.as_str().to_string()),
                    false => self.key_before(text, whole.start()),
                };
                if rule.generic {
                    let Some(key) = key.as_deref() else { continue };
                    let Some(value) = captures.get(2) else {
                        continue;
                    };
                    if !classifier::key_is_secret_like(key)
                        || classifier::is_placeholder(value.as_str())
                        || !classifier::looks_like_secret(value.as_str())
                    {
                        continue;
                    }
                }
                if rule.id == "aws-secret-key" && !plausible_aws_secret(&secret) {
                    continue;
                }
                found.push(Detected {
                    rule_id: rule.id,
                    credential_type: rule.credential_type,
                    confidence: rule.confidence,
                    generic: rule.generic,
                    start: whole.start(),
                    end: whole.end(),
                    key,
                    secret,
                });
            }
        }
        resolve_overlaps(found)
    }

    /// AWS access key ids present in `text`, used as identity hints for paired secrets.
    pub fn aws_key_ids(&self, text: &str) -> Vec<String> {
        self.rules
            .iter()
            .filter(|rule| rule.id == "aws-access-key-id")
            .flat_map(|rule| rule.regex.find_iter(text))
            .map(|found| found.as_str().to_string())
            .collect()
    }

    /// Key name assigned immediately before `start`, e.g. `PASSWORD` in `PASSWORD = "..."`.
    fn key_before(&self, text: &str, start: usize) -> Option<String> {
        let prefix = &text[..start];
        let tail = prefix
            .char_indices()
            .rev()
            .take(160)
            .last()
            .map(|(index, _)| index)?;
        let tail = &prefix[tail..];
        self.key_before
            .captures(tail)
            .and_then(|captures| captures.get(1))
            .map(|key| key.as_str().to_string())
    }
}

/// Overlapping detections: a known format beats a generic assignment that happens
/// to start earlier, then the more confident and longer match wins. The results
/// stay in text order and never overlap.
fn resolve_overlaps(mut found: Vec<Detected>) -> Vec<Detected> {
    found.sort_by(|a, b| {
        a.generic
            .cmp(&b.generic)
            .then(with_rank(&b.confidence).cmp(&with_rank(&a.confidence)))
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(a.start.cmp(&b.start))
    });
    let mut kept: Vec<Detected> = Vec::new();
    for detected in found {
        let overlaps = kept
            .iter()
            .any(|other| detected.start < other.end && other.start < detected.end);
        if !overlaps {
            kept.push(detected);
        }
    }
    kept.sort_by_key(|detected| detected.start);
    kept
}

fn with_rank(confidence: &Confidence) -> u8 {
    match confidence {
        Confidence::High => 2,
        Confidence::Medium => 1,
        Confidence::Low => 0,
    }
}

/// Real AWS secret access keys are 40 base64 characters with mixed case.
fn plausible_aws_secret(secret: &str) -> bool {
    secret.len() == 40
        && secret.chars().any(|c| c.is_ascii_uppercase())
        && secret.chars().any(|c| c.is_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detector() -> Detector {
        Detector::new().unwrap()
    }

    fn ids(text: &str) -> Vec<&'static str> {
        detector()
            .scan(text)
            .into_iter()
            .map(|d| d.rule_id)
            .collect()
    }

    #[test]
    fn detects_known_formats() {
        assert!(ids("key = AKIAIOSFODNN7EXAMPLE").contains(&"aws-access-key-id"));
        assert!(
            ids("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
                .contains(&"aws-secret-key")
        );
        assert!(ids("token: ghp_0123456789abcdefghijklmnopqrstuvwxAB").contains(&"github-token"));
        assert!(ids("- glpat-abcdefghijklmnopqrst").contains(&"gitlab-token"));
        assert!(
            ids("hooks https://hooks.slack.com/services/T123ABC/B456DEF/abcdef0123456789")
                .contains(&"slack-webhook")
        );
        assert!(ids("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
            .contains(&"jwt"));
        assert!(ids("postgres://admin:S3cret-Pass@db.example.com:5432/app")
            .contains(&"url-credentials"));
        assert!(ids("AccountKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==").contains(&"azure-storage-key"));
    }

    #[test]
    fn detects_private_key_blocks() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n";
        let found = detector().scan(pem);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].credential_type, CredentialType::PrivateKey);
        assert_eq!(found[0].secret.as_str(), pem.trim_end());
    }

    #[test]
    fn ignores_examples_and_ordinary_text() {
        let text =
            "The aws region is eu-west-1 and the account is 123456789012.\npassword = \"short\"\n";
        assert!(ids(text).is_empty());
    }

    #[test]
    fn generic_rule_needs_secret_like_key_and_entropy() {
        let found = detector().scan(r#"DB_PASSWORD="Xk9!mQ2#vL7pR4zd""#);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "generic-assignment");
        assert_eq!(found[0].key.as_deref(), Some("DB_PASSWORD"));
        // Identifiers, references and secret names are not credentials.
        assert!(ids("password = var.db_password").is_empty());
        assert!(ids("secret_name = \"payments-db\"").is_empty());
        assert!(ids("next_token = compute_next_token()").is_empty());
        assert!(ids("token_url = \"https://oauth2.googleapis.com/token\"").is_empty());
    }

    #[test]
    fn overlapping_matches_keep_the_stronger_rule() {
        let text = "DATABASE_URL=postgres://admin:S3cret-Pass@db.example.com/app";
        let found = detector().scan(text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "url-credentials");
    }

    #[test]
    fn key_is_extracted_before_the_match() {
        let found = detector().scan("GITHUB_TOKEN = ghp_0123456789abcdefghijklmnopqrstuvwxAB");
        assert_eq!(found[0].key.as_deref(), Some("GITHUB_TOKEN"));
    }
}
