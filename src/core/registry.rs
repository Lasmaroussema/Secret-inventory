use crate::config::AppConfig;
use crate::connectors::base::{Capabilities, Connector};
use crate::error::{Error, Result};
use crate::models::Source;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Implemented,
    Planned,
    NotBuilt,
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::Implemented => "available",
            Status::Planned => "planned",
            Status::NotBuilt => "not built",
        }
    }

    pub fn unavailable(&self, name: &str) -> Option<Error> {
        match self {
            Status::Implemented => None,
            Status::Planned => Some(Error::Unsupported(format!(
                "the `{name}` connector is planned but not implemented in this version"
            ))),
            Status::NotBuilt => Some(Error::Unsupported(format!(
                "the `{name}` connector is not compiled into this build; rebuild without `--no-default-features` to enable it"
            ))),
        }
    }
}

pub struct ProviderInfo {
    pub name: &'static str,
    pub display_name: &'static str,
    pub status: Status,
    pub priority: &'static str,
    pub scope: &'static str,
    pub capabilities: Capabilities,
    pub options: &'static [(&'static str, bool, &'static str)],
    pub permissions: &'static str,
}

const METADATA: Capabilities = Capabilities {
    metadata: true,
    values: false,
    validity: false,
    permissions: false,
    dependencies: false,
};

pub const CATALOG: &[ProviderInfo] = &[
    ProviderInfo {
        name: "filesystem",
        display_name: "Filesystem",
        status: Status::Implemented,
        priority: "P0",
        scope: ".env files, YAML/JSON/TOML/INI configuration, Terraform state, Kubernetes manifests, key files, free text",
        capabilities: Capabilities {
            metadata: true,
            values: true,
            validity: false,
            permissions: true,
            dependencies: true,
        },
        options: &[
            ("path", true, "Directory to scan (relative to the working directory)"),
            ("exclude", false, "Glob patterns to skip, relative to `path` (list)"),
            ("read_values", false, "Fingerprint values, or record file metadata only (default true)"),
            ("max_file_size", false, "Largest file to read in bytes (default 2097152)"),
        ],
        permissions: "Read access to the directory. Nothing is executed or modified.",
    },
    ProviderInfo {
        name: "kubernetes",
        display_name: "Kubernetes",
        status: Status::Implemented,
        priority: "P0",
        scope: "Secrets and the workloads (pods and their controllers) that reference them",
        capabilities: Capabilities {
            metadata: true,
            values: true,
            validity: false,
            permissions: false,
            dependencies: true,
        },
        options: &[
            ("context", false, "kubeconfig context (default: current-context)"),
            ("namespaces", false, "Namespaces to inspect (list; default: all namespaces)"),
            ("kubeconfig", false, "Path to a kubeconfig file (default: KUBECONFIG, ~/.kube/config)"),
            ("read_values", false, "Read Secret values to fingerprint them (default false: metadata only)"),
            ("allow_exec", false, "Run kubeconfig exec credential plugins such as `aws eks get-token` (default true)"),
        ],
        permissions: "RBAC: `list` on Secrets in the selected namespaces, `list` on Pods for dependency mapping.",
    },
    ProviderInfo {
        name: "aws",
        display_name: "AWS",
        status: if cfg!(feature = "aws") {
            Status::Implemented
        } else {
            Status::NotBuilt
        },
        priority: "P0",
        scope: "Secrets Manager secrets and Systems Manager Parameter Store SecureString parameters",
        capabilities: Capabilities {
            metadata: true,
            values: true,
            validity: false,
            permissions: false,
            dependencies: false,
        },
        options: &[
            ("profile", false, "Shared credentials profile (default: default provider chain)"),
            ("region", false, "AWS region (default: configured region)"),
            ("services", false, "`secretsmanager`, `ssm` or both (list; default: both)"),
            ("read_values", false, "Call GetSecretValue / GetParameter to fingerprint values (default false)"),
            ("max_resources", false, "Maximum resources per run (default 10000)"),
        ],
        permissions: "IAM: secretsmanager:ListSecrets, secretsmanager:DescribeSecret, ssm:DescribeParameters, \
            ssm:ListTagsForResource, sts:GetCallerIdentity; add secretsmanager:GetSecretValue and \
            ssm:GetParameter when reading values.",
    },
    ProviderInfo {
        name: "github",
        display_name: "GitHub Actions",
        status: Status::Implemented,
        priority: "P1",
        scope: "Repository, environment and organization secrets, with the workflows that reference them",
        capabilities: Capabilities {
            metadata: true,
            values: false,
            validity: false,
            permissions: false,
            dependencies: true,
        },
        options: &[
            ("owner", true, "Organization or user"),
            ("repo", false, "Single repository; omit together with `all_repos` for organization-wide discovery"),
            ("all_repos", false, "Discover every repository of the owner (default false)"),
            ("token_env", false, "Environment variable holding the token (default GITHUB_TOKEN)"),
            ("api_url", false, "API base URL for GitHub Enterprise (default https://api.github.com)"),
            ("ca_cert", false, "PEM file with a private CA for GitHub Enterprise"),
        ],
        permissions: "Token scopes: `repo` (repository secrets, workflows) and `admin:org` for organization secrets.",
    },
    ProviderInfo {
        name: "gitlab",
        display_name: "GitLab CI/CD",
        status: Status::Implemented,
        priority: "P1",
        scope: "Project and group CI/CD variables",
        capabilities: Capabilities {
            metadata: true,
            values: true,
            validity: false,
            permissions: false,
            dependencies: true,
        },
        options: &[
            ("url", false, "GitLab base URL (default https://gitlab.com)"),
            ("project_id", false, "Numeric project id"),
            ("group_id", false, "Numeric group id"),
            ("token_env", false, "Environment variable holding the token (default GITLAB_TOKEN)"),
            ("read_values", false, "Fingerprint variable values (default false: metadata only)"),
            ("ca_cert", false, "PEM file with a private CA for self-managed GitLab"),
        ],
        permissions: "Token scope `read_api`. Reporter reads metadata; Maintainer is required to read values.",
    },
    ProviderInfo {
        name: "vault",
        display_name: "HashiCorp Vault",
        status: Status::Implemented,
        priority: "P1",
        scope: "KV v2 secrets (metadata, versions, custom metadata)",
        capabilities: Capabilities {
            metadata: true,
            values: true,
            validity: false,
            permissions: false,
            dependencies: false,
        },
        options: &[
            ("url", true, "Vault address (or the VAULT_ADDR environment variable)"),
            ("mount", false, "KV v2 mount point (default secret)"),
            ("path", false, "Only list secrets under this path prefix"),
            ("namespace", false, "Vault Enterprise namespace"),
            ("token_env", false, "Environment variable holding the token (default VAULT_TOKEN)"),
            ("read_values", false, "Read secret data to fingerprint values (default false: metadata only)"),
            ("ca_cert", false, "PEM file with a private CA"),
        ],
        permissions: "Policy: `list` and `read` on `<mount>/metadata/*`, `read` on auth/token/lookup-self; \
            add `read` on `<mount>/data/*` when reading values.",
    },
    ProviderInfo {
        name: "azure",
        display_name: "Azure Key Vault",
        status: Status::Implemented,
        priority: "P2",
        scope: "Key Vault secrets (metadata, tags, expiration, enabled state)",
        capabilities: Capabilities {
            metadata: true,
            values: true,
            validity: false,
            permissions: false,
            dependencies: false,
        },
        options: &[
            ("vault_url", true, "Key Vault URL (e.g. https://my-vault.vault.azure.net)"),
            ("token_env", false, "Environment variable holding the access token (default AZURE_ACCESS_TOKEN)"),
            ("read_values", false, "Read secret values to fingerprint them (default false: metadata only)"),
            ("api_version", false, "Key Vault REST API version (default 7.4)"),
            ("ca_cert", false, "PEM file with a private CA"),
        ],
        permissions: "Data-plane `secrets/list` (or RBAC role); add `secrets/get` when reading values.",
    },
    ProviderInfo {
        name: "gcp",
        display_name: "GCP Secret Manager",
        status: Status::Implemented,
        priority: "P2",
        scope: "Secret Manager secrets (metadata, labels, rotation schedule, expiration)",
        capabilities: Capabilities {
            metadata: true,
            values: true,
            validity: false,
            permissions: false,
            dependencies: false,
        },
        options: &[
            ("project", true, "GCP project ID or number"),
            ("token_env", false, "Environment variable holding the access token (default GCP_ACCESS_TOKEN)"),
            ("api_url", false, "Secret Manager API base URL (default https://secretmanager.googleapis.com)"),
            ("read_values", false, "Access latest secret payloads to fingerprint values (default false: metadata only)"),
            ("ca_cert", false, "PEM file with a private CA"),
        ],
        permissions: "IAM: `secretmanager.secrets.list`; add `secretmanager.versions.access` when reading values.",
    },
    ProviderInfo {
        name: "jenkins",
        display_name: "Jenkins",
        status: Status::Implemented,
        priority: "P2",
        scope: "Credential metadata from a Jenkins credentials store",
        capabilities: METADATA,
        options: &[
            ("url", true, "Jenkins base URL"),
            ("user", false, "Jenkins username for HTTP Basic auth (uses Bearer auth if omitted)"),
            ("token_env", false, "Environment variable holding the API token (default JENKINS_TOKEN)"),
            ("store", false, "Credentials store name (default system)"),
            ("domain", false, "Credentials domain name (default _ for global)"),
            ("ca_cert", false, "PEM file with a private CA"),
        ],
        permissions: "Permission: `Credentials/View`. Jenkins never exposes secret values via its REST API.",
    },
];

pub fn provider(name: &str) -> Option<&'static ProviderInfo> {
    CATALOG.iter().find(|provider| provider.name == name)
}

pub fn build(source: &Source, config: &AppConfig) -> Result<Box<dyn Connector>> {
    let info = provider(&source.provider).ok_or_else(|| {
        Error::InvalidInput(format!(
            "unknown provider `{}`; run `ssi providers` for the list",
            source.provider
        ))
    })?;
    for key in source.options.keys() {
        if !info.options.iter().any(|(option, _, _)| *option == key) {
            let valid: Vec<&str> = info.options.iter().map(|(option, _, _)| *option).collect();
            return Err(Error::Config(format!(
                "source `{}`: unknown option `{key}` for provider `{}`; valid options: {}",
                source.name,
                source.provider,
                if valid.is_empty() {
                    "(none)".to_string()
                } else {
                    valid.join(", ")
                }
            )));
        }
    }
    for (option, required, _) in info.options {
        if *required && !source.options.contains_key(*option) {
            return Err(Error::Config(format!(
                "source `{}`: provider `{}` requires the `{option}` option",
                source.name, source.provider
            )));
        }
    }
    if let Some(error) = info.status.unavailable(&source.provider) {
        return Err(error);
    }
    match source.provider.as_str() {
        "filesystem" => Ok(Box::new(
            crate::connectors::filesystem::FilesystemConnector::new(source, config)?,
        )),
        "kubernetes" => Ok(Box::new(
            crate::connectors::kubernetes::KubernetesConnector::new(source),
        )),
        "github" => Ok(Box::new(crate::connectors::github::GithubConnector::new(
            source,
        ))),
        "gitlab" => Ok(Box::new(crate::connectors::gitlab::GitlabConnector::new(
            source,
        ))),
        "vault" => Ok(Box::new(crate::connectors::vault::VaultConnector::new(
            source,
        ))),
        "azure" => Ok(Box::new(
            crate::connectors::azure::AzureKeyVaultConnector::new(source),
        )),
        "gcp" => Ok(Box::new(
            crate::connectors::gcp::GcpSecretManagerConnector::new(source),
        )),
        "jenkins" => Ok(Box::new(
            crate::connectors::jenkins::JenkinsConnector::new(source),
        )),
        "aws" => {
            #[cfg(feature = "aws")]
            {
                Ok(Box::new(crate::connectors::aws::AwsConnector::new(source)))
            }
            #[cfg(not(feature = "aws"))]
            {
                Err(Error::Unsupported(format!(
                    "connector `{}` cannot be built",
                    source.provider
                )))
            }
        }
        _ => Err(Error::Unsupported(format!(
            "connector `{}` cannot be built",
            source.provider
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn source(provider: &str, options: &[(&str, serde_json::Value)]) -> Source {
        Source {
            id: None,
            name: "test".to_string(),
            provider: provider.to_string(),
            options: options
                .iter()
                .map(|(key, value)| (key.to_string(), value.clone()))
                .collect(),
            enabled: true,
            origin: "test".to_string(),
            created_at: None,
        }
    }

    fn error_of(result: Result<Box<dyn Connector>>) -> String {
        match result {
            Ok(_) => panic!("expected the source to be rejected"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn catalog_is_consistent() {
        let mut names = std::collections::BTreeSet::new();
        for provider in CATALOG {
            assert!(
                names.insert(provider.name),
                "duplicate provider {}",
                provider.name
            );
            let mut options = std::collections::BTreeSet::new();
            for (option, _, _) in provider.options {
                assert!(
                    options.insert(*option),
                    "duplicate option {option} on {}",
                    provider.name
                );
            }
        }
    }

    #[test]
    fn sources_are_validated_against_the_catalog() {
        let config = AppConfig::default();
        assert!(build(&source("nope", &[]), &config).is_err());
        let error = error_of(build(
            &source("filesystem", &[("bogus", json!(1))]),
            &config,
        ));
        assert!(error.contains("unknown option `bogus`"), "{error}");
        let error = error_of(build(&source("filesystem", &[]), &config));
        assert!(error.contains("requires the `path` option"), "{error}");
        let error = error_of(build(&source("azure", &[]), &config));
        assert!(error.contains("requires the `vault_url` option"), "{error}");
        let error = error_of(build(&source("gcp", &[]), &config));
        assert!(error.contains("requires the `project` option"), "{error}");
        let error = error_of(build(&source("jenkins", &[]), &config));
        assert!(error.contains("requires the `url` option"), "{error}");
        assert!(build(
            &source("azure", &[("vault_url", json!("https://example.vault.azure.net"))]),
            &config
        )
        .is_ok());
        assert!(build(&source("gcp", &[("project", json!("my-proj"))]), &config).is_ok());
        assert!(build(&source("jenkins", &[("url", json!("https://ci.example"))]), &config).is_ok());
        assert!(build(&source("filesystem", &[("path", json!("."))]), &config).is_ok());
    }

    #[test]
    fn aws_is_available_only_when_it_is_compiled_in() {
        let status = provider("aws").unwrap().status;
        if cfg!(feature = "aws") {
            assert_eq!(status, Status::Implemented);
        } else {
            assert_eq!(status, Status::NotBuilt);
            assert_eq!(status.label(), "not built");
            let error = error_of(build(&source("aws", &[]), &AppConfig::default()));
            assert!(error.contains("not compiled into this build"), "{error}");
        }
    }
}
