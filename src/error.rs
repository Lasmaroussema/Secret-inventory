//! Error type and process exit codes.

use thiserror::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Exit codes documented in the README. `scan` and `audit` return `VIOLATIONS`
/// when findings at or above the configured severity exist.
pub mod exit_code {
    pub const SUCCESS: u8 = 0;
    pub const VIOLATIONS: u8 = 1;
    pub const ERROR: u8 = 2;
    pub const PARTIAL: u8 = 3;
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("SSI is not initialized: {0}")]
    NotInitialized(String),

    #[error("policy error: {0}")]
    Policy(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("connector error: {0}")]
    Connector(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("{0}")]
    Other(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
}

impl Error {
    /// Advice printed after the error to help the user fix it.
    pub fn hint(&self) -> Option<String> {
        match self {
            Error::NotInitialized(_) => {
                Some("run `ssi init` to create the local database and fingerprint key.".into())
            }
            Error::Config(message) => {
                if message.contains("no sources") {
                    Some("register one with `ssi connect <provider> ...` or declare sources in ssi.yaml.".into())
                } else {
                    None
                }
            }
            Error::Connector(message) => {
                let message = message.to_lowercase();
                let unauthorized = [
                    "401",
                    "unauthorized",
                    "not authorized",
                    "accessdenied",
                    "invalid_client",
                    "bad credentials",
                ];
                let forbidden = ["403", "forbidden", "access denied"];
                if unauthorized.iter().any(|needle| message.contains(needle)) {
                    Some(
                        "check the credentials for this source; SSI only needs read-only access."
                            .into(),
                    )
                } else if forbidden.iter().any(|needle| message.contains(needle)) {
                    Some("the identity lacks read permission for this scope; narrow the source or grant read-only access.".into())
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

impl From<regex::Error> for Error {
    fn from(error: regex::Error) -> Self {
        Error::Other(format!("internal regex error: {error}"))
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Error::Other(format!("internal JSON error: {error}"))
    }
}

impl From<serde_yaml::Error> for Error {
    fn from(error: serde_yaml::Error) -> Self {
        // serde_yaml messages can quote the offending line; report only the location.
        Error::Other(format!("YAML error: {}", yaml_error_location(&error)))
    }
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        Error::Connector(format!("HTTP request failed: {}", error.without_url()))
    }
}

impl From<base64::DecodeError> for Error {
    fn from(error: base64::DecodeError) -> Self {
        Error::Other(format!("internal base64 error: {error}"))
    }
}

impl From<toml::de::Error> for Error {
    fn from(error: toml::de::Error) -> Self {
        // TOML messages include a source snippet; report only the span.
        Error::Other(format!("TOML parse error at {:?}", error.span()))
    }
}

/// A location-only description of a YAML error, safe to print even when the
/// offending document holds secrets.
pub fn yaml_error_location(error: &serde_yaml::Error) -> String {
    match error.location() {
        Some(location) => format!(
            "parse error at line {}, column {}",
            location.line(),
            location.column()
        ),
        None => "parse error".to_string(),
    }
}
