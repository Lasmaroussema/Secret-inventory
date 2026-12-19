//! Application context shared by every command: data directory, project
//! configuration, output settings and how sources and policies are resolved.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::config::AppConfig;
use crate::error::{Error, Result};
use crate::governance::policy::Loaded;
use crate::models::Source;
use crate::output::Output;
use crate::storage::repositories;
use crate::storage::Database;

pub struct App {
    /// Directory holding `ssi.db` and `fingerprint.key.json`.
    pub data_dir: PathBuf,
    pub config: AppConfig,
    pub config_path: Option<PathBuf>,
    pub out: Output,
}

impl App {
    pub fn new(
        data_dir: Option<PathBuf>,
        config_path: Option<PathBuf>,
        out: Output,
    ) -> Result<App> {
        let (config, config_path) = AppConfig::discover(config_path.as_deref())?;
        let data_dir = data_dir
            .or_else(|| std::env::var_os("SSI_DATA_DIR").map(PathBuf::from))
            .unwrap_or_else(Self::default_data_dir);
        Ok(App {
            data_dir,
            config,
            config_path,
            out,
        })
    }

    /// `<user data dir>/ssi`: `%LOCALAPPDATA%\ssi` on Windows,
    /// `~/.local/share/ssi` on Linux, `~/Library/Application Support/ssi` on macOS.
    pub fn default_data_dir() -> PathBuf {
        dirs::data_local_dir()
            .map(|directory| directory.join("ssi"))
            .or_else(|| dirs::home_dir().map(|home| home.join(".ssi")))
            .unwrap_or_else(|| PathBuf::from(".ssi"))
    }

    pub fn initialized(&self) -> bool {
        self.data_dir
            .join(crate::storage::database::DB_FILE)
            .is_file()
    }

    pub fn database(&self) -> Result<Database> {
        Database::open(&self.data_dir)
    }

    /// Resolve the policy in effect: `--policy`, else `policy:` from ssi.yaml
    /// (relative to the configuration file), else the embedded default.
    pub fn load_policy(&self, override_path: Option<&Path>) -> Result<Loaded> {
        let path = match override_path {
            Some(path) => Some(path.to_path_buf()),
            None => self.config.policy.as_ref().map(|policy| {
                let base = AppConfig::base_dir(self.config_path.as_deref());
                // Keep the path as written when the configuration sits in the working directory.
                if base == Path::new(".") {
                    PathBuf::from(policy)
                } else {
                    base.join(policy)
                }
            }),
        };
        match path {
            Some(path) => Loaded::from_file(&path),
            None => Loaded::embedded(),
        }
    }

    /// Sources registered with `ssi connect`, with sources declared in ssi.yaml
    /// added (and, on a name clash, taking precedence).
    pub fn all_sources(&self, conn: &Connection) -> Result<Vec<Source>> {
        let mut sources = repositories::list_sources(conn)?;
        for declared in &self.config.sources {
            let source = declared.to_source("config")?;
            match sources
                .iter_mut()
                .find(|existing| existing.name == source.name)
            {
                Some(existing) => {
                    self.out.warn(format!(
                        "source `{}` is declared in ssi.yaml and replaces the source registered with `ssi connect`",
                        source.name
                    ));
                    *existing = source;
                }
                None => sources.push(source),
            }
        }
        Ok(sources)
    }

    /// Sources to scan: the requested ones, or every enabled source.
    pub fn select_sources(
        &self,
        conn: &Connection,
        requested: Option<&[String]>,
    ) -> Result<Vec<Source>> {
        let mut sources = self.all_sources(conn)?;
        if let Some(names) = requested {
            let mut selected = Vec::new();
            for name in names {
                match sources
                    .iter()
                    .find(|source| source.name.as_str() == name.as_str())
                {
                    Some(source) => selected.push(source.clone()),
                    None => {
                        return Err(Error::NotFound(format!(
                            "source `{name}`; run `ssi sources list` to see the registered sources"
                        )))
                    }
                }
            }
            sources = selected;
        } else {
            sources.retain(|source| source.enabled);
        }
        if sources.is_empty() {
            return Err(Error::Config(if requested.is_some() {
                "none of the requested sources are available".to_string()
            } else {
                "no sources registered".to_string()
            }));
        }
        if let Some(disabled) = sources.iter().find(|source| !source.enabled) {
            return Err(Error::Config(format!(
                "source `{}` is disabled; enable it with `ssi sources enable {}`",
                disabled.name, disabled.name
            )));
        }
        Ok(sources)
    }
}
