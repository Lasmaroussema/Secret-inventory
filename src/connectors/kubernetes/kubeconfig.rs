//! kubeconfig parsing and credential resolution.
//!
//! SSI supports the credential types it can use without delegating to another
//! tool: static bearer tokens, token files, client certificates and `exec`
//! credential plugins (the mechanism EKS and GKE rely on). Legacy
//! `auth-provider` entries are reported as unsupported.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;

use crate::connectors::common::decode_base64;
use crate::connectors::http_util::validate_endpoint;
use crate::core::detection::structured::parse_yaml;
use crate::error::{Error, Result};

/// How SSI authenticates against the API server. Secret material lives here only.
#[derive(Clone, Debug)]
pub enum Auth {
    Token(String),
    ClientCertificate { cert_pem: Vec<u8>, key_pem: Vec<u8> },
}

/// Everything needed to talk to one cluster.
#[derive(Clone, Debug)]
pub struct ClusterConnection {
    /// API server URL.
    pub server: String,
    /// API server host, used as the cluster identity in the inventory.
    pub cluster: String,
    pub context: String,
    pub ca_pem: Option<Vec<u8>>,
    pub insecure_skip_tls_verify: bool,
    pub namespace: Option<String>,
    pub auth: Auth,
}

/// Locate the kubeconfig file: explicit path, `KUBECONFIG` (first entry), or `~/.kube/config`.
pub fn default_path(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    if let Some(value) = std::env::var_os("KUBECONFIG") {
        let first = std::env::split_paths(&value)
            .next()
            .unwrap_or_else(|| PathBuf::from("."));
        return Ok(first);
    }
    let home = dirs::home_dir()
        .ok_or_else(|| Error::Config("cannot locate the home directory".to_string()))?;
    Ok(home.join(".kube").join("config"))
}

/// Resolve the cluster and credentials of a context.
pub async fn load(
    kubeconfig: Option<&Path>,
    context: Option<&str>,
    allow_exec: bool,
) -> Result<ClusterConnection> {
    let path = default_path(kubeconfig)?;
    let text = std::fs::read_to_string(&path).map_err(|error| {
        Error::Config(format!(
            "cannot read kubeconfig {}: {error}",
            path.display()
        ))
    })?;
    let document = parse_yaml(&text)
        .ok_or_else(|| Error::Config(format!("kubeconfig {} is not valid YAML", path.display())))?;

    let context_name = match context {
        Some(name) => name.to_string(),
        None => document
            .get("current-context")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                Error::Config(format!(
                    "kubeconfig {} has no current-context; pass `--context`",
                    path.display()
                ))
            })?
            .to_string(),
    };

    let named = |list: &str, name: &str| -> Option<&Value> {
        document
            .get(list)
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item.get("name").and_then(Value::as_str) == Some(name))
            })
    };

    let context = named("contexts", &context_name).ok_or_else(|| {
        Error::Config(format!(
            "context `{context_name}` not found in {}",
            path.display()
        ))
    })?;
    let context = context.get("context");
    let cluster_name = context
        .and_then(|value| value.get("cluster"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let user_name = context
        .and_then(|value| value.get("user"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let namespace = context
        .and_then(|value| value.get("namespace"))
        .and_then(Value::as_str)
        .filter(|namespace| !namespace.is_empty())
        .map(str::to_string);

    let cluster = named("clusters", cluster_name).ok_or_else(|| {
        Error::Config(format!(
            "cluster `{cluster_name}` of context `{context_name}` not found in kubeconfig"
        ))
    })?;
    let cluster = cluster
        .get("cluster")
        .ok_or_else(|| Error::Config(format!("cluster `{cluster_name}` has no settings")))?;
    let server = cluster
        .get("server")
        .and_then(Value::as_str)
        .filter(|server| !server.is_empty())
        .ok_or_else(|| Error::Config(format!("cluster `{cluster_name}` has no API server URL")))?
        .trim_end_matches('/')
        .to_string();
    validate_endpoint(&server, "Kubernetes API")?;
    let cluster_identity = server
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    let insecure_skip_tls_verify = cluster
        .get("insecure-skip-tls-verify")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if insecure_skip_tls_verify {
        return Err(Error::Config(
            "kubeconfig disables Kubernetes API certificate verification; SSI refuses to send credentials to an unverified server".to_string(),
        ));
    }
    let ca_pem = match cluster
        .get("certificate-authority-data")
        .and_then(Value::as_str)
    {
        Some(encoded) => match decode_base64(encoded) {
            Some(pem) => Some(pem.as_bytes().to_vec()),
            None => {
                return Err(Error::Config(format!(
                    "cluster `{cluster_name}` has an invalid certificate-authority-data"
                )))
            }
        },
        None => match cluster.get("certificate-authority").and_then(Value::as_str) {
            Some(file) => Some(std::fs::read(file).map_err(|error| {
                Error::Config(format!("cannot read cluster CA {}: {error}", file))
            })?),
            None => None,
        },
    };

    let user = named("users", user_name).ok_or_else(|| {
        Error::Config(format!(
            "user `{user_name}` of context `{context_name}` not found in kubeconfig"
        ))
    })?;
    let user = user.get("user").cloned().unwrap_or(Value::Null);
    let auth = resolve_auth(&user, &user_name, allow_exec).await?;

    Ok(ClusterConnection {
        server,
        cluster: cluster_identity,
        context: context_name,
        ca_pem,
        insecure_skip_tls_verify,
        namespace,
        auth,
    })
}

async fn resolve_auth(user: &Value, user_name: &str, allow_exec: bool) -> Result<Auth> {
    let text = |key: &str| {
        user.get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    if let Some(token) = text("token") {
        return Ok(Auth::Token(token.to_string()));
    }
    if let Some(file) = text("tokenFile") {
        let token = std::fs::read_to_string(file)
            .map_err(|error| Error::Config(format!("cannot read token file {file}: {error}")))?;
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err(Error::Config(format!("token file {file} is empty")));
        }
        return Ok(Auth::Token(token));
    }
    let certificate = match (text("client-certificate-data"), text("client-certificate")) {
        (Some(encoded), _) => decode_base64(encoded).map(|pem| pem.as_bytes().to_vec()),
        (None, Some(file)) => std::fs::read(file).ok(),
        _ => None,
    };
    let key = match (text("client-key-data"), text("client-key")) {
        (Some(encoded), _) => decode_base64(encoded).map(|pem| pem.as_bytes().to_vec()),
        (None, Some(file)) => std::fs::read(file).ok(),
        _ => None,
    };
    if let (Some(cert_pem), Some(key_pem)) = (certificate, key) {
        return Ok(Auth::ClientCertificate { cert_pem, key_pem });
    }
    if let Some(exec) = user.get("exec") {
        if !allow_exec {
            return Err(Error::Config(format!(
                "user `{user_name}` uses an exec credential plugin, which is disabled for this source (`allow_exec: false`)"
            )));
        }
        return exec_credentials(exec).await;
    }
    if user.get("auth-provider").is_some() {
        return Err(Error::Unsupported(format!(
            "user `{user_name}` uses an auth-provider (oidc, gcp, azure), which SSI cannot drive; \
             authenticate with your provider tooling and use a token or client certificate instead"
        )));
    }
    Err(Error::Config(format!(
        "user `{user_name}` has no credentials SSI can use (expected token, tokenFile, client certificate or exec)"
    )))
}

/// Run an `exec` credential plugin and read the returned credential.
async fn exec_credentials(exec: &Value) -> Result<Auth> {
    let command = exec
        .get("command")
        .and_then(Value::as_str)
        .filter(|command| !command.is_empty())
        .ok_or_else(|| Error::Config("exec credential plugin has no command".to_string()))?;
    let args: Vec<String> = exec
        .get("args")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut environment: BTreeMap<String, String> = BTreeMap::new();
    if let Some(variables) = exec.get("env").and_then(Value::as_array) {
        for variable in variables {
            if let (Some(name), Some(value)) = (
                variable.get("name").and_then(Value::as_str),
                variable.get("value").and_then(Value::as_str),
            ) {
                environment.insert(name.to_string(), value.to_string());
            }
        }
    }
    // Like kubectl, the plugin inherits the current environment plus the listed variables.
    let mut command = tokio::process::Command::new(command);
    command.args(&args);
    for (name, value) in &environment {
        command.env(name, value);
    }
    command.stdin(std::process::Stdio::null());
    command.kill_on_drop(true);

    let output = tokio::time::timeout(Duration::from_secs(60), command.output())
        .await
        .map_err(|_| {
            Error::Connector("exec credential plugin timed out after 60 seconds".to_string())
        })?
        .map_err(|error| {
            Error::Connector(format!("cannot start exec credential plugin: {error}"))
        })?;
    // Plugin output can hold tokens: it is parsed here and never reported.
    if !output.status.success() {
        return Err(Error::Connector(format!(
            "exec credential plugin exited with status {}",
            output
                .status
                .code()
                .map(|code| code.to_string())
                .unwrap_or_else(|| "signal".to_string())
        )));
    }
    let status = serde_json::from_slice::<Value>(&output.stdout)
        .ok()
        .and_then(|value| value.get("status").cloned())
        .ok_or_else(|| {
            Error::Connector("exec credential plugin returned an unexpected response".to_string())
        })?;
    if let Some(token) = status
        .get("token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
    {
        return Ok(Auth::Token(token.to_string()));
    }
    if let (Some(cert), Some(key)) = (
        status.get("clientCertificateData").and_then(Value::as_str),
        status.get("clientKeyData").and_then(Value::as_str),
    ) {
        return Ok(Auth::ClientCertificate {
            cert_pem: cert.as_bytes().to_vec(),
            key_pem: key.as_bytes().to_vec(),
        });
    }
    Err(Error::Connector(
        "exec credential plugin returned neither a token nor a client certificate".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn kubeconfig() -> String {
        format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: prod\nclusters:\n- name: prod\n  cluster:\n    server: https://prod.example:6443/\n    certificate-authority-data: {}\ncontexts:\n- name: prod\n  context:\n    cluster: prod\n    user: ci\n    namespace: payments\n- name: dev\n  context:\n    cluster: prod\n    user: exec-user\nusers:\n- name: ci\n  user:\n    token: s3cret-token\n- name: exec-user\n  user:\n    exec:\n      command: echo\n",
            base64::engine::general_purpose::STANDARD.encode("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
        )
    }

    #[tokio::test]
    async fn resolves_cluster_context_and_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, kubeconfig()).unwrap();
        let connection = load(Some(&path), None, true).await.unwrap();
        assert_eq!(connection.server, "https://prod.example:6443");
        assert_eq!(connection.cluster, "prod.example:6443");
        assert_eq!(connection.context, "prod");
        assert_eq!(connection.namespace.as_deref(), Some("payments"));
        assert!(connection.ca_pem.is_some());
        assert!(matches!(connection.auth, Auth::Token(token) if token == "s3cret-token"));
    }

    #[tokio::test]
    async fn exec_plugins_can_be_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, kubeconfig()).unwrap();
        let error = load(Some(&path), Some("dev"), false)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("exec credential plugin"), "{error}");
    }

    #[tokio::test]
    async fn missing_context_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        std::fs::write(&path, kubeconfig()).unwrap();
        let error = load(Some(&path), Some("nope"), true)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("context `nope` not found"), "{error}");
    }

    #[tokio::test]
    async fn refuses_unencrypted_remote_and_unverified_cluster_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let remote_http =
            kubeconfig().replace("https://prod.example:6443/", "http://prod.example:6443/");
        std::fs::write(&path, remote_http).unwrap();
        let error = load(Some(&path), None, true).await.unwrap_err().to_string();
        assert!(error.contains("must use HTTPS"), "{error}");

        let insecure = kubeconfig().replace(
            "    server: https://prod.example:6443/",
            "    server: https://prod.example:6443/\n    insecure-skip-tls-verify: true",
        );
        std::fs::write(&path, insecure).unwrap();
        let error = load(Some(&path), None, true).await.unwrap_err().to_string();
        assert!(
            error.contains("disables Kubernetes API certificate verification"),
            "{error}"
        );
    }
}
