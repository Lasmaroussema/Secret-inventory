//! Enumerations and small helpers shared by every layer of SSI.
//!
//! All enums serialize as snake_case strings so the same vocabulary is used in
//! SQLite, JSON, CSV and SARIF output.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

macro_rules! str_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $(#[doc = $text] $variant,)+
        }

        // `ALL`, `parse` and `names` exist for every enumeration; not every one of them is used.
        impl $name {
            #[allow(dead_code)]
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text,)+ }
            }

            #[allow(dead_code)]
            pub fn parse(text: &str) -> Option<$name> {
                let text = text.trim();
                match text { $($text => Some($name::$variant),)+ _ => None }
            }

            #[allow(dead_code)]
            pub fn names() -> Vec<&'static str> {
                Self::ALL.iter().map(|v| v.as_str()).collect()
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

pub(crate) use str_enum;

str_enum!(/// Environment a credential belongs to. `Unknown` is explicit, never guessed silently.
    Environment {
        Development => "development",
        Testing => "testing",
        Staging => "staging",
        Production => "production",
        Shared => "shared",
        Unknown => "unknown",
    }
);

impl Environment {
    /// Rank by blast radius. When one credential appears in several environments the
    /// highest-ranked one is treated as the primary environment.
    pub fn rank(self) -> u8 {
        match self {
            Environment::Production => 5,
            Environment::Staging => 4,
            Environment::Shared => 3,
            Environment::Testing => 2,
            Environment::Development => 1,
            Environment::Unknown => 0,
        }
    }

    /// Resolve an environment from free-form labels such as `prod`, `PRD`, `qa`.
    pub fn from_label(label: &str) -> Option<Environment> {
        let token = label.trim().to_ascii_lowercase();
        match token.as_str() {
            "production" | "prod" | "prd" | "live" | "prodction" => Some(Environment::Production),
            "staging" | "stage" | "stg" | "preprod" | "pre-prod" | "uat" => {
                Some(Environment::Staging)
            }
            "testing" | "test" | "tests" | "qa" | "qc" | "integration" => {
                Some(Environment::Testing)
            }
            "development" | "dev" | "develop" | "local" | "sandbox" | "demo" => {
                Some(Environment::Development)
            }
            "shared" | "common" | "global" | "core" | "platform" | "infra" | "infrastructure"
            | "management" | "tools" | "utility" => Some(Environment::Shared),
            "unknown" => Some(Environment::Unknown),
            _ => None,
        }
    }
}

str_enum!(/// Classification of a credential, used for reporting and rotation policy lookup.
    CredentialType {
        AwsAccessKey => "aws_access_key",
        AwsSecretKey => "aws_secret_key",
        ServiceAccountToken => "service_account_token",
        Jwt => "jwt",
        PrivateKey => "private_key",
        ApiKey => "api_key",
        Token => "token",
        ConnectionString => "connection_string",
        Password => "password",
        GenericSecret => "generic_secret",
        AnsibleVaultSecret => "ansible_vault_secret",
        Unknown => "unknown",
    }
);

impl CredentialType {
    /// Higher values win when occurrences of one credential disagree about the type.
    pub fn specificity(self) -> u8 {
        match self {
            CredentialType::AwsAccessKey | CredentialType::AwsSecretKey => 10,
            CredentialType::ServiceAccountToken => 9,
            CredentialType::Jwt | CredentialType::PrivateKey => 8,
            CredentialType::ApiKey | CredentialType::Token => 7,
            CredentialType::ConnectionString | CredentialType::Password => 6,
            CredentialType::GenericSecret => 3,
            CredentialType::AnsibleVaultSecret => 2,
            CredentialType::Unknown => 1,
        }
    }
}

str_enum!(/// Whether a credential is still usable.
    Validity {
        Valid => "valid",
        Invalid => "invalid",
        Expired => "expired",
        Unknown => "unknown",
        Unsupported => "unsupported",
    }
);

str_enum!(/// How validity was established. Metadata availability is never reported as verified validity.
    ValidityBasis {
        Verified => "verified",
        Metadata => "metadata",
        None => "none",
    }
);

str_enum!(/// Confidence carried by a piece of evidence.
    Confidence {
        High => "high",
        Medium => "medium",
        Low => "low",
    }
);

impl Default for Confidence {
    fn default() -> Self {
        Confidence::Medium
    }
}

str_enum!(/// Rotation state derived from `rotation_due_at`.
    RotationStatus {
        Current => "current",
        DueSoon => "due_soon",
        Overdue => "overdue",
        Unknown => "unknown",
        NotApplicable => "not_applicable",
    }
);

str_enum!(/// Severity of a policy finding.
    Severity {
        Critical => "critical",
        High => "high",
        Medium => "medium",
        Low => "low",
        Info => "info",
    }
);

impl Severity {
    /// Weight used to compute per-credential risk scores.
    pub fn weight(self) -> u32 {
        match self {
            Severity::Critical => 40,
            Severity::High => 25,
            Severity::Medium => 12,
            Severity::Low => 5,
            Severity::Info => 2,
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium | Severity::Low => "warning",
            Severity::Info => "note",
        }
    }
}

str_enum!(/// Aggregated risk of a credential.
    RiskLevel {
        Critical => "critical",
        High => "high",
        Medium => "medium",
        Low => "low",
        None => "none",
    }
);

impl Default for RiskLevel {
    fn default() -> Self {
        RiskLevel::None
    }
}

impl RiskLevel {
    pub fn from_score(score: u32) -> RiskLevel {
        match score {
            80.. => RiskLevel::Critical,
            45.. => RiskLevel::High,
            15.. => RiskLevel::Medium,
            1.. => RiskLevel::Low,
            _ => RiskLevel::None,
        }
    }
}

/// How the physical copy of a credential was observed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OccurrenceKind {
    /// The plaintext value was readable and fingerprinted.
    #[default]
    Value,
    /// Only metadata was observed (value not read, or not exposed by the provider).
    Reference,
    /// The value exists but is encrypted and cannot be fingerprinted.
    Encrypted,
}

impl OccurrenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OccurrenceKind::Value => "value",
            OccurrenceKind::Reference => "reference",
            OccurrenceKind::Encrypted => "encrypted",
        }
    }

    pub fn parse(text: &str) -> Option<OccurrenceKind> {
        match text.trim() {
            "value" => Some(OccurrenceKind::Value),
            "reference" => Some(OccurrenceKind::Reference),
            "encrypted" => Some(OccurrenceKind::Encrypted),
            _ => None,
        }
    }
}

impl std::fmt::Display for OccurrenceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the identity of a logical credential was established.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityBasis {
    /// Keyed HMAC fingerprint of the secret value: equal values correlate.
    #[default]
    Value,
    /// Hash of the resource locator: identifies the resource, cannot prove equality with other copies.
    Resource,
}

impl IdentityBasis {
    pub fn as_str(self) -> &'static str {
        match self {
            IdentityBasis::Value => "value",
            IdentityBasis::Resource => "resource",
        }
    }

    pub fn parse(text: &str) -> Option<IdentityBasis> {
        match text.trim() {
            "value" => Some(IdentityBasis::Value),
            "resource" => Some(IdentityBasis::Resource),
            _ => None,
        }
    }
}

impl std::fmt::Display for IdentityBasis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

str_enum!(/// Ownership state of a credential.
    OwnerStatus {
        Confirmed => "confirmed",
        Inferred => "inferred",
        Conflicting => "conflicting",
        None => "none",
    }
);

str_enum!(/// Whether permission information could be collected.
    PermissionStatus {
        Evaluated => "evaluated",
        Partial => "partial",
        Unsupported => "unsupported",
        NotEvaluated => "not_evaluated",
    }
);

/// Storage kinds understood by `approved_storage` policies.
pub mod storage_kinds {
    /// All storage kinds SSI can report, including those of planned connectors.
    pub const ALL: &[(&str, &str)] = &[
        ("dotenv_file", ".env style files on disk"),
        (
            "config_file",
            "YAML, JSON, TOML and INI configuration files",
        ),
        (
            "kubernetes_manifest",
            "Kubernetes Secret manifests checked into files",
        ),
        ("source_code", "Source code files"),
        ("document", "Documentation, logs and other free text files"),
        ("private_key_file", "PEM and raw private key files"),
        ("keystore_file", "Binary keystores (PKCS#12, JKS)"),
        ("ansible_vault", "Ansible Vault encrypted files"),
        ("terraform_state", "Terraform state files"),
        ("aws_secrets_manager", "AWS Secrets Manager"),
        (
            "aws_parameter_store",
            "AWS Systems Manager Parameter Store (SecureString)",
        ),
        ("kubernetes_secret", "Kubernetes Secrets"),
        ("hashicorp_vault", "HashiCorp Vault KV v2"),
        ("github_actions_secret", "GitHub Actions secrets"),
        ("gitlab_ci_variable", "GitLab CI/CD variables"),
        ("azure_key_vault", "Azure Key Vault (planned connector)"),
        (
            "gcp_secret_manager",
            "GCP Secret Manager (planned connector)",
        ),
        (
            "jenkins_credential",
            "Jenkins credentials (planned connector)",
        ),
    ];

    pub const DOTENV_FILE: &str = "dotenv_file";
    pub const CONFIG_FILE: &str = "config_file";
    pub const KUBERNETES_MANIFEST: &str = "kubernetes_manifest";
    pub const SOURCE_CODE: &str = "source_code";
    pub const DOCUMENT: &str = "document";
    pub const PRIVATE_KEY_FILE: &str = "private_key_file";
    pub const KEYSTORE_FILE: &str = "keystore_file";
    pub const ANSIBLE_VAULT: &str = "ansible_vault";
    pub const TERRAFORM_STATE: &str = "terraform_state";
    // Only the AWS connector and the tests name these two.
    #[cfg_attr(not(feature = "aws"), allow(dead_code))]
    pub const AWS_SECRETS_MANAGER: &str = "aws_secrets_manager";
    #[cfg_attr(not(feature = "aws"), allow(dead_code))]
    pub const AWS_PARAMETER_STORE: &str = "aws_parameter_store";
    pub const KUBERNETES_SECRET: &str = "kubernetes_secret";
    pub const HASHICORP_VAULT: &str = "hashicorp_vault";
    pub const GITHUB_ACTIONS_SECRET: &str = "github_actions_secret";
    pub const GITLAB_CI_VARIABLE: &str = "gitlab_ci_variable";

    /// All names that a policy may reference.
    pub fn names() -> Vec<&'static str> {
        ALL.iter().map(|(name, _)| *name).collect()
    }

    pub fn is_known(name: &str) -> bool {
        ALL.iter().any(|(candidate, _)| *candidate == name)
    }
}

/// Format a timestamp the way SSI stores it (RFC 3339, second precision, UTC).
pub fn ts(value: &DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Parse a timestamp stored by SSI. Accepts any RFC 3339 string.
pub fn parse_ts(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text.trim())
        .map(|value| value.with_timezone(&Utc))
        .ok()
}

/// Convert Unix seconds (as used by cloud APIs and JWT claims) to a UTC timestamp.
pub fn epoch_to_utc(seconds: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(seconds, 0)
}
