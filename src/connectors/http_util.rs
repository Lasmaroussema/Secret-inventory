//! Shared HTTP helpers: bounded client construction and sanitized error mapping.
//!
//! Every request has a timeout and every error is reduced to a status code and a
//! description of the call. Response bodies are never included in errors: they
//! can hold secret values (for example GitLab CI variables).

use std::path::Path;
use std::time::Duration;

use reqwest::header::HeaderMap;
use reqwest::{Client, StatusCode};
use serde_json::Value;

use crate::error::{Error, Result};

/// Require TLS for endpoints that receive credentials. Plain HTTP is accepted
/// only for loopback so local mock servers and local development remain usable.
pub fn validate_endpoint(url: &str, purpose: &str) -> Result<()> {
    let parsed =
        reqwest::Url::parse(url).map_err(|_| Error::Config(format!("{purpose} URL is invalid")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::Config(format!(
            "{purpose} URL must not contain embedded credentials"
        )));
    }
    if parsed.scheme() == "https" {
        return Ok(());
    }
    let loopback = parsed.host_str().is_some_and(|host| {
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if parsed.scheme() == "http" && loopback {
        return Ok(());
    }
    Err(Error::Config(format!(
        "{purpose} URL must use HTTPS (HTTP is allowed only on loopback)"
    )))
}

/// Build a client with conservative timeouts and the SSI user agent.
pub fn build_client(ca_cert: Option<&Path>, timeout: Duration) -> Result<Client> {
    let mut builder = Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .user_agent(format!("ssi/{}", crate::VERSION));
    if let Some(path) = ca_cert {
        let pem = std::fs::read(path)?;
        let certificate = reqwest::Certificate::from_pem(&pem).map_err(|error| {
            Error::Config(format!(
                "invalid CA certificate {}: {error}",
                path.display()
            ))
        })?;
        builder = builder.add_root_certificate(certificate);
    }
    Ok(builder.build()?)
}

/// Describe an HTTP status without echoing any part of the response.
pub fn describe_status(status: StatusCode) -> String {
    let reason = match status.as_u16() {
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        410 => "Gone",
        429 => "Too Many Requests",
        500..=599 => "server error",
        _ => "unexpected status",
    };
    format!("HTTP {} {reason}", status.as_u16())
}

/// Turn a non-success status into a connector error.
pub fn status_error(what: &str, status: StatusCode) -> Error {
    Error::Connector(format!("{what}: {}", describe_status(status)))
}

/// Issue a GET with extra headers and return the status together with the JSON
/// body (`Value::Null` when the body is not JSON). The body is handed to the
/// caller only; it is never logged.
pub async fn get_json(
    client: &Client,
    url: &str,
    headers: &[(&str, String)],
) -> Result<(StatusCode, Value)> {
    let (status, _, body) = get_with_headers(client, url, headers).await?;
    Ok((status, body))
}

/// Like [`get_json`] but also returns the response headers (pagination links).
pub async fn get_with_headers(
    client: &Client,
    url: &str,
    headers: &[(&str, String)],
) -> Result<(StatusCode, HeaderMap, Value)> {
    let mut request = client.get(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = match response.bytes().await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    Ok((status, headers, body))
}

/// Issue a GET and fail on non-success status.
pub async fn get_json_ok(
    client: &Client,
    url: &str,
    headers: &[(&str, String)],
    what: &str,
) -> Result<Value> {
    let (status, body) = get_json(client, url, headers).await?;
    if !status.is_success() {
        return Err(status_error(what, status));
    }
    Ok(body)
}

/// Issue a request with an arbitrary method (Vault uses `LIST`).
pub async fn request_json(
    client: &Client,
    method: &str,
    url: &str,
    headers: &[(&str, String)],
) -> Result<(StatusCode, Value)> {
    let method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| Error::Config(format!("invalid HTTP method {method}")))?;
    let mut request = client.request(method, url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let body = match response.bytes().await {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    Ok((status, body))
}

/// `rel="next"` URL of a GitHub-style `Link` header.
pub fn next_link(header: &str) -> Option<String> {
    for part in header.split(',') {
        let mut url = None;
        let mut is_next = false;
        for piece in part.split(';') {
            let piece = piece.trim();
            if let Some(rest) = piece.strip_prefix('<') {
                url = Some(rest.strip_suffix('>').unwrap_or(rest).to_string());
            } else if piece == "rel=\"next\"" {
                is_next = true;
            }
        }
        if is_next {
            return url;
        }
    }
    None
}

/// Read a token from the environment variable named by a source option.
pub fn token_from_env(variable: &str) -> Result<String> {
    std::env::var(variable)
        .ok()
        .filter(|token| !token.trim().is_empty())
        .ok_or_else(|| {
            Error::Config(format!(
                "environment variable `{variable}` is not set; SSI reads tokens from the environment and never stores them"
            ))
        })
}

/// Build header pairs for a bearer token.
pub fn bearer(token: &str) -> Vec<(&'static str, String)> {
    vec![(
        reqwest::header::AUTHORIZATION.as_str(),
        format!("Bearer {token}"),
    )]
}

/// Trim a trailing slash from a base URL.
pub fn trim_slash(url: &str) -> &str {
    url.trim().trim_end_matches('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_next_links() {
        let header = "<https://api.example/items?page=2>; rel=\"next\", <https://api.example/items?page=9>; rel=\"last\"";
        assert_eq!(
            next_link(header).as_deref(),
            Some("https://api.example/items?page=2")
        );
        assert_eq!(
            next_link("<https://api.example/items?page=9>; rel=\"last\""),
            None
        );
    }

    #[test]
    fn status_descriptions_mention_the_code() {
        assert_eq!(describe_status(StatusCode::FORBIDDEN), "HTTP 403 Forbidden");
        assert_eq!(
            describe_status(StatusCode::IM_A_TEAPOT),
            "HTTP 418 unexpected status"
        );
        assert_eq!(
            trim_slash("https://x.example/api/"),
            "https://x.example/api"
        );
    }

    #[test]
    fn endpoint_validation_requires_tls_except_for_loopback() {
        assert!(validate_endpoint("https://api.example", "provider").is_ok());
        assert!(validate_endpoint("http://127.0.0.1:8080", "provider").is_ok());
        assert!(validate_endpoint("http://[::1]:8080", "provider").is_ok());
        assert!(validate_endpoint("http://api.example", "provider").is_err());
        assert!(validate_endpoint("https://user:pass@api.example", "provider").is_err());
    }
}
