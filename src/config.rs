use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{yaml_error_location, Error, Result};
use crate::models::common::Environment;
use crate::models::scan::Source;

pub const CONFIG_FILE_NAMES: &[&str] = &["ssi.yaml", "ssi.yml"];

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    pub policy: Option<String>,
    pub exclude: Vec<String>,
    pub max_file_size: Option<u64>,
    pub environment: EnvironmentConfig,
    pub ownership: OwnershipConfig,
    pub sources: Vec<SourceConfig>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Mappings {
    pub by_path: BTreeMap<String, String>,
    pub by_resource: BTreeMap<String, String>,
    pub by_namespace: BTreeMap<String, String>,
    pub by_account: BTreeMap<String, String>,
    pub by_cluster: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnvironmentConfig {
    pub tag_keys: Vec<String>,
    pub mappings: Mappings,
}

impl Default for EnvironmentConfig {
    fn default() -> Self {
        EnvironmentConfig {
            tag_keys: vec!["environment".to_string(), "env".to_string()],
            mappings: Mappings::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OwnershipConfig {
    pub tag_keys: Vec<String>,
    pub mappings: Mappings,
}

impl Default for OwnershipConfig {
    fn default() -> Self {
        OwnershipConfig {
            tag_keys: [
                "owner",
                "team",
                "business-owner",
                "technical-owner",
                "infra-owner",
                "maintainer",
                "maintainers",
            ]
            .iter()
            .map(|key| key.to_string())
            .collect(),
            mappings: Mappings::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum SourceConfig {
    Filesystem {
        name: String,
        path: String,
        #[serde(default)]
        exclude: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_values: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_file_size: Option<u64>,
    },
    Kubernetes {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<String>,
        #[serde(default)]
        namespaces: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kubeconfig: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_values: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_exec: Option<bool>,
    },
    Aws {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        region: Option<String>,
        #[serde(default)]
        services: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_values: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_resources: Option<u64>,
    },
    Github {
        name: String,
        owner: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        all_repos: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert: Option<String>,
    },
    Gitlab {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_values: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert: Option<String>,
    },
    Vault {
        name: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mount: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_values: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert: Option<String>,
    },
    Azure {
        name: String,
        vault_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_values: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert: Option<String>,
    },
    Gcp {
        name: String,
        project: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_values: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert: Option<String>,
    },
    Jenkins {
        name: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        store: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert: Option<String>,
    },
}

impl SourceConfig {
    pub fn name(&self) -> &str {
        match self {
            SourceConfig::Filesystem { name, .. }
            | SourceConfig::Kubernetes { name, .. }
            | SourceConfig::Aws { name, .. }
            | SourceConfig::Github { name, .. }
            | SourceConfig::Gitlab { name, .. }
            | SourceConfig::Vault { name, .. }
            | SourceConfig::Azure { name, .. }
            | SourceConfig::Gcp { name, .. }
            | SourceConfig::Jenkins { name, .. } => name,
        }
    }

    pub fn provider(&self) -> &'static str {
        match self {
            SourceConfig::Filesystem { .. } => "filesystem",
            SourceConfig::Kubernetes { .. } => "kubernetes",
            SourceConfig::Aws { .. } => "aws",
            SourceConfig::Github { .. } => "github",
            SourceConfig::Gitlab { .. } => "gitlab",
            SourceConfig::Vault { .. } => "vault",
            SourceConfig::Azure { .. } => "azure",
            SourceConfig::Gcp { .. } => "gcp",
            SourceConfig::Jenkins { .. } => "jenkins",
        }
    }

    pub fn to_source(&self, origin: &str) -> Result<Source> {
        let value = serde_json::to_value(self)?;
        let mut options = BTreeMap::new();
        if let Some(object) = value.as_object() {
            for (key, value) in object {
                if key == "name" || key == "provider" || value.is_null() {
                    continue;
                }
                options.insert(key.clone(), value.clone());
            }
        }
        Ok(Source {
            id: None,
            name: self.name().to_string(),
            provider: self.provider().to_string(),
            options,
            enabled: true,
            origin: origin.to_string(),
            created_at: None,
        })
    }
}

impl AppConfig {
    pub fn discover(explicit: Option<&Path>) -> Result<(AppConfig, Option<PathBuf>)> {
        match explicit {
            Some(path) => {
                return AppConfig::load(path).map(|config| (config, Some(path.to_path_buf())))
            }
            None => {}
        }
        for name in CONFIG_FILE_NAMES {
            let path = Path::new(name);
            if path.is_file() {
                return AppConfig::load(path).map(|config| (config, Some(path.to_path_buf())));
            }
        }
        Ok((AppConfig::default(), None))
    }

    pub fn load(path: &Path) -> Result<AppConfig> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Error::Config(format!("cannot read {}: {error}", path.display())))?;
        AppConfig::load_text(&text).map_err(|error| {
            Error::Config(format!(
                "invalid configuration in {}: {error}",
                path.display()
            ))
        })
    }

    fn load_text(text: &str) -> Result<AppConfig> {
        let config: AppConfig = serde_yaml::from_str(text)
            .map_err(|error| Error::Config(yaml_error_location(&error)))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        for mappings in [&self.environment.mappings] {
            for (kind, table) in [
                ("environment.mappings.by_path", &mappings.by_path),
                ("environment.mappings.by_resource", &mappings.by_resource),
                ("environment.mappings.by_namespace", &mappings.by_namespace),
                ("environment.mappings.by_account", &mappings.by_account),
                ("environment.mappings.by_cluster", &mappings.by_cluster),
            ] {
                for (pattern, value) in table {
                    if Environment::from_label(value).is_none() {
                        return Err(Error::Config(format!(
                            "{kind}: `{pattern}` maps to unknown environment `{value}`; expected one of {}",
                            Environment::names().join(", ")
                        )));
                    }
                }
            }
        }
        let mut names = std::collections::BTreeSet::new();
        for source in &self.sources {
            if !names.insert(source.name().to_string()) {
                return Err(Error::Config(format!(
                    "duplicate source name `{}` in ssi.yaml",
                    source.name()
                )));
            }
            if !Self::valid_source_name(source.name()) {
                return Err(Error::Config(format!(
                    "invalid source name `{}`: use 1 to 64 letters, digits, `-`, `_` or `.`",
                    source.name()
                )));
            }
        }
        Ok(())
    }

    pub fn valid_source_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 64
            && name.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
            })
    }

    pub fn base_dir(config_path: Option<&Path>) -> PathBuf {
        config_path
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_names_are_short_and_quotable() {
        for name in ["repo", "prod-cluster", "team_aws", "europe.west", "K8S1"] {
            assert!(AppConfig::valid_source_name(name), "{name}");
        }
        for name in ["", "my source", "a/b", "é", "x\";drop", &"a".repeat(65)] {
            assert!(!AppConfig::valid_source_name(name), "{name:?}");
        }
    }

    #[test]
    fn configuration_rejects_unknown_keys_and_bad_names() {
        let error = AppConfig::load_text("bogus: 1").unwrap_err().to_string();
        assert!(error.contains("parse error at line 1"), "{error}");

        let error =
            AppConfig::load_text("sources:\n- provider: filesystem\n  name: my repo\n  path: .\n")
                .unwrap_err()
                .to_string();
        assert!(error.contains("invalid source name `my repo`"), "{error}");

        let error =
            AppConfig::load_text("environment:\n  mappings:\n    by_path:\n      \"*\": nowhere\n")
                .unwrap_err()
                .to_string();
        assert!(
            error.contains("maps to unknown environment `nowhere`"),
            "{error}"
        );

        AppConfig::load_text("sources:\n- provider: filesystem\n  name: repo\n  path: .\n")
            .unwrap();
    }
}
