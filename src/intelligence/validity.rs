//! Validity.
//!
//! Validity checks are provider-specific, opt-in and non-destructive. SSI never
//! confuses the *availability* of metadata with actual validity: a future
//! expiry date does not make a credential `valid`, only a real check does, and
//! every validity value records its basis.

use chrono::{DateTime, Utc};

use crate::models::common::{OccurrenceKind, Validity, ValidityBasis};

/// Validity derived from metadata observed during discovery.
pub fn from_metadata(
    kind: OccurrenceKind,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> (Validity, ValidityBasis, Option<&'static str>) {
    if kind != OccurrenceKind::Value {
        return (Validity::Unknown, ValidityBasis::None, None);
    }
    match expires_at {
        Some(expires_at) if expires_at <= now => (
            Validity::Expired,
            ValidityBasis::Metadata,
            Some("expiry-metadata"),
        ),
        // A future expiry only bounds validity; it does not prove it.
        _ => (Validity::Unknown, ValidityBasis::None, None),
    }
}

/// Combine the validity of several occurrences into one value: the most
/// definitive (and most conservative) result wins.
pub fn merge(
    values: impl IntoIterator<Item = (Validity, ValidityBasis)>,
) -> (Validity, ValidityBasis) {
    use ValidityBasis::*;
    fn rank(pair: (Validity, ValidityBasis)) -> u8 {
        match pair {
            (Validity::Expired, _) => 5,
            (Validity::Invalid, _) => 4,
            (Validity::Valid, Verified) => 3,
            (Validity::Unknown, _) => 2,
            (Validity::Unsupported, _) => 1,
            (Validity::Valid, _) => 0,
        }
    }
    values
        .into_iter()
        .max_by_key(|pair| rank(*pair))
        .unwrap_or((Validity::Unknown, ValidityBasis::None))
}

/// Result of an opt-in network verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verification {
    pub validity: Validity,
    pub method: &'static str,
    pub detail: String,
}

/// API endpoints used for verification; overridable for testing and for
/// self-hosted instances.
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub github_api: String,
    pub gitlab_api: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Endpoints {
            github_api: std::env::var("SSI_GITHUB_API_URL")
                .unwrap_or_else(|_| "https://api.github.com".to_string()),
            gitlab_api: std::env::var("SSI_GITLAB_URL")
                .unwrap_or_else(|_| "https://gitlab.com".to_string()),
        }
    }
}

/// Whether SSI knows how to verify this credential online.
pub fn is_supported(secret: &str) -> bool {
    provider_for(secret).is_some()
}

fn provider_for(secret: &str) -> Option<&'static str> {
    if secret.starts_with("ghp_")
        || secret.starts_with("gho_")
        || secret.starts_with("ghu_")
        || secret.starts_with("ghs_")
        || secret.starts_with("ghr_")
        || secret.starts_with("github_pat_")
    {
        Some("github")
    } else if secret.starts_with("glpat-") {
        Some("gitlab")
    } else {
        None
    }
}

/// Verify a credential against its provider with a single read-only request.
/// Returns `None` when the provider cannot confirm either way (rate limiting,
/// missing scopes, network errors): an inconclusive check never becomes a
/// `valid` or `invalid` verdict.
pub async fn verify(
    secret: &str,
    http: &reqwest::Client,
    endpoints: &Endpoints,
) -> Option<Verification> {
    let request = match provider_for(secret)? {
        "github" => {
            crate::connectors::http_util::validate_endpoint(&endpoints.github_api, "GitHub API")
                .ok()?;
            http.get(format!(
                "{}/user",
                endpoints.github_api.trim_end_matches('/')
            ))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {secret}"))
            .header(
                reqwest::header::USER_AGENT,
                format!("ssi/{}", crate::VERSION),
            )
            .header("X-GitHub-Api-Version", "2022-11-28")
        }
        "gitlab" => {
            crate::connectors::http_util::validate_endpoint(&endpoints.gitlab_api, "GitLab API")
                .ok()?;
            http.get(format!(
                "{}/api/v4/user",
                endpoints.gitlab_api.trim_end_matches('/')
            ))
            .header("PRIVATE-TOKEN", secret)
        }
        _ => return None,
    };
    let response = request.send().await.ok()?;
    let status = response.status();
    let (validity, method) = match status.as_u16() {
        200 => (Validity::Valid, "network-verification"),
        401 => (Validity::Invalid, "network-verification"),
        _ => return None,
    };
    Some(Verification {
        validity,
        method,
        detail: format!("provider answered HTTP {}", status.as_u16()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn expiry_metadata_only_proves_expiry() {
        let now = at("2026-06-01T00:00:00Z");
        let expired = from_metadata(OccurrenceKind::Value, Some(at("2026-01-01T00:00:00Z")), now);
        assert_eq!(
            expired,
            (
                Validity::Expired,
                ValidityBasis::Metadata,
                Some("expiry-metadata")
            )
        );
        let future = from_metadata(OccurrenceKind::Value, Some(at("2027-01-01T00:00:00Z")), now);
        assert_eq!(future, (Validity::Unknown, ValidityBasis::None, None));
        let reference = from_metadata(
            OccurrenceKind::Reference,
            Some(at("2020-01-01T00:00:00Z")),
            now,
        );
        assert_eq!(reference, (Validity::Unknown, ValidityBasis::None, None));
    }

    #[test]
    fn merge_prefers_the_most_conservative_verdict() {
        assert_eq!(
            merge([
                (Validity::Valid, ValidityBasis::Verified),
                (Validity::Unknown, ValidityBasis::None)
            ])
            .0,
            Validity::Valid
        );
        assert_eq!(
            merge([
                (Validity::Expired, ValidityBasis::Metadata),
                (Validity::Valid, ValidityBasis::Verified)
            ])
            .0,
            Validity::Expired
        );
        assert_eq!(merge([]), (Validity::Unknown, ValidityBasis::None));
        assert_eq!(
            merge([
                (Validity::Unsupported, ValidityBasis::None),
                (Validity::Unknown, ValidityBasis::None)
            ])
            .0,
            Validity::Unknown
        );
    }

    #[test]
    fn only_known_token_formats_are_verified() {
        assert_eq!(
            provider_for("ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            Some("github")
        );
        assert_eq!(provider_for("glpat-abcdefghijklmnopqrst"), Some("gitlab"));
        assert_eq!(provider_for("AKIAIOSFODNN7EXAMPLE"), None);
    }

    /// Minimal mock provider: answers 200, 401 or 403 for every request.
    async fn mock(status: u16) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    let _ = socket.read(&mut buffer).await;
                    let body = "{}";
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (format!("http://{address}"), server)
    }

    #[tokio::test]
    async fn verification_maps_provider_answers_conservatively() {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap();
        let (ok_url, ok_server) = mock(200).await;
        let endpoints = Endpoints {
            github_api: ok_url.clone(),
            gitlab_api: ok_url.clone(),
        };
        let valid = verify(
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            &http,
            &endpoints,
        )
        .await
        .unwrap();
        assert_eq!(valid.validity, Validity::Valid);

        let (unauthorized_url, unauthorized_server) = mock(401).await;
        let endpoints = Endpoints {
            github_api: unauthorized_url.clone(),
            gitlab_api: unauthorized_url.clone(),
        };
        let invalid = verify("glpat-abcdefghijklmnopqrst", &http, &endpoints)
            .await
            .unwrap();
        assert_eq!(invalid.validity, Validity::Invalid);

        let (forbidden_url, forbidden_server) = mock(403).await;
        let endpoints = Endpoints {
            github_api: forbidden_url.clone(),
            gitlab_api: forbidden_url.clone(),
        };
        assert!(verify(
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            &http,
            &endpoints
        )
        .await
        .is_none());
        ok_server.abort();
        unauthorized_server.abort();
        forbidden_server.abort();
    }
}
