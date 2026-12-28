use std::collections::BTreeMap;
use std::path::Path;

use chrono::Utc;
use console::style;
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{json, Value};

use crate::app::App;
use crate::cli::{
    AuditArgs, ConnectCommand, DiffArgs, ExportArgs, GraphArgs, InspectArgs, InventoryCommand,
    InventoryFilters, KeyCommand, LogArgs, PolicyCommand, ScanArgs, SourcesCommand,
};
use crate::config::{AppConfig, SourceConfig};
use crate::core::fingerprint;
use crate::core::orchestrator::{self, ScanOptions};
use crate::core::registry;
use crate::error::{exit_code, Error, Result};
use crate::governance::policy;
use crate::governance::risk_engine;
use crate::history;
use crate::models::common::{Environment, OwnerStatus, RiskLevel, Severity, Validity};
use crate::models::{Credential, CredentialView, Finding, Scan, ScanStatus, Source, SourceRun};
use crate::output::colors;
use crate::reporting::{self, terminal, Stats};
use crate::storage::repositories;
use crate::storage::Database;

fn print_json(value: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn latest_snapshot(conn: &Connection) -> Result<Scan> {
    repositories::snapshot_scans(conn, 1)?
        .pop()
        .ok_or_else(|| Error::NotFound("no completed scan; run `ssi scan` first".to_string()))
}

fn resolve_scan(conn: &Connection, scan: Option<i64>) -> Result<Scan> {
    match scan {
        Some(id) => {
            let scan = repositories::require_scan(conn, id)?;
            if !matches!(scan.status, ScanStatus::Completed | ScanStatus::Partial) {
                return Err(Error::InvalidInput(format!(
                    "scan {id} is {} and holds no inventory",
                    scan.status
                )));
            }
            Ok(scan)
        }
        None => latest_snapshot(conn),
    }
}

fn find_credential(conn: &Connection, id_or_prefix: &str) -> Result<Credential> {
    let needle = id_or_prefix.trim().to_ascii_lowercase();
    if let Some(found) = repositories::credential_by_id(conn, &needle)? {
        return Ok(found);
    }
    let mut matches = repositories::credentials_by_prefix(conn, &needle)?;
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(Error::NotFound(format!("credential `{id_or_prefix}`"))),
        count => Err(Error::InvalidInput(format!(
            "`{id_or_prefix}` matches {count} credentials; use more characters"
        ))),
    }
}

fn describe_option(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(describe_option)
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    }
}

fn source_not_found(name: &str) -> Error {
    Error::NotFound(format!("source `{name}`; run `ssi sources list`"))
}

fn find_source(app: &App, conn: &Connection, name: &str) -> Result<Source> {
    app.all_sources(conn)?
        .into_iter()
        .find(|source| source.name.as_str() == name)
        .ok_or_else(|| source_not_found(name))
}

fn write_output(app: &App, out: Option<&Path>, text: &str) -> Result<()> {
    match out {
        Some(path) => {
            std::fs::write(path, text)?;
            app.out.info(format!("wrote {}", path.display()));
        }
        None => app.out.emit(text),
    }
    Ok(())
}

fn rule_table() -> comfy_table::Table {
    let mut table = terminal::new_table(&["ID", "RULE", "DEFAULT", "PRODUCTION", "DESCRIPTION"]);
    for rule in risk_engine::RULES {
        table.add_row(vec![
            terminal::cell(rule.id, None),
            terminal::cell(rule.name, None),
            terminal::cell(
                risk_engine::default_severity(rule.name, Environment::Unknown),
                None,
            ),
            terminal::cell(
                risk_engine::default_severity(rule.name, Environment::Production),
                None,
            ),
            terminal::cell(rule.title, None),
        ]);
    }
    table
}

fn policy_summary(policy: &policy::Policy, loaded: &policy::Loaded) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Policy: {} (sha256 {})",
        loaded.path,
        &loaded.sha256[..16]
    ));
    if let Some(description) = &policy.description {
        lines.push(format!("Description: {}", description.trim()));
    }
    lines.push(String::from("Approved storage:"));
    for (environment, kinds) in &policy.approved_storage {
        lines.push(format!(
            "  {environment:12} {}",
            if kinds.is_empty() {
                "(nothing)".to_string()
            } else {
                kinds.join(", ")
            }
        ));
    }
    let classes = &policy.storage_classes;
    lines.push(format!(
        "Storage classes: plaintext_files = {}; git_storage = {}; encrypted_stores = {}",
        if classes.plaintext_files.is_empty() {
            "-".into()
        } else {
            classes.plaintext_files.join(", ")
        },
        if classes.git_storage.is_empty() {
            "-".into()
        } else {
            classes.git_storage.join(", ")
        },
        if classes.encrypted_stores.is_empty() {
            "-".into()
        } else {
            classes.encrypted_stores.join(", ")
        }
    ));
    lines.push(String::from("Rules:"));
    let mut table = terminal::new_table(&[
        "ENVIRONMENT",
        "FORBID PLAINTEXT",
        "FORBID GIT",
        "REQUIRE OWNER",
        "REQUIRE ROTATION POLICY",
        "REQUIRE APPROVED STORAGE",
    ]);
    for environment in Environment::ALL {
        let rules = policy.rules_for(*environment);
        table.add_row(vec![
            terminal::cell(environment, Some(colors::environment(environment))),
            terminal::cell(rules.forbid_plaintext_files, None),
            terminal::cell(rules.forbid_git_storage, None),
            terminal::cell(rules.require_owner, None),
            terminal::cell(rules.require_expiration_or_rotation_policy, None),
            terminal::cell(rules.require_approved_storage, None),
        ]);
    }
    lines.push(table.to_string());
    let rotation = &policy.rotation_policy;
    let mut rotation_line = format!(
        "Rotation policy: warn {} days before the deadline; default maximum age {} days",
        rotation.warn_before_days, rotation.default_max_age_days
    );
    if !rotation.by_type.is_empty() {
        rotation_line.push_str(&format!(
            "; by type {}",
            rotation
                .by_type
                .iter()
                .map(|(name, days)| format!("{name}={days}d"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !rotation.by_environment.is_empty() {
        rotation_line.push_str(&format!(
            "; by environment {}",
            rotation
                .by_environment
                .iter()
                .map(|(name, days)| format!("{name}={days}d"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    lines.push(rotation_line);
    if !policy.severity.is_empty() {
        lines.push(format!(
            "Severity overrides: {}",
            policy
                .severity
                .iter()
                .map(|(rule, overrides)| format!(
                    "{rule} ({})",
                    overrides
                        .iter()
                        .map(|(scope, severity)| format!("{scope}={severity}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    lines.join("\n")
}

fn stats_text(stats: &Stats, scan: &Scan) -> String {
    let distribution = |map: &BTreeMap<String, usize>| {
        let mut entries: Vec<(String, usize)> = map
            .iter()
            .map(|(key, value)| (key.clone(), *value))
            .collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        if entries.is_empty() {
            "-".to_string()
        } else {
            entries
                .iter()
                .map(|(key, count)| format!("{key} {count}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let mut lines = vec![
        format!(
            "Snapshot {} · {} · {}",
            scan.id,
            scan.status,
            crate::models::common::ts(&scan.started_at)
        ),
        format!(
            "Credentials: {} ({} identified by value, {} by resource location only)",
            stats.credentials, stats.value_correlated, stats.resource_identity
        ),
        format!(
            "Occurrences: {} ({} placeholders)",
            stats.occurrences, stats.placeholders
        ),
        format!(
            "Duplicates: {} credentials ({} across environments)",
            stats.duplicates, stats.cross_environment_duplicates
        ),
        format!(
            "Ownership: {}% have an owner ({})",
            stats.owner_coverage(),
            distribution(&stats.owners)
        ),
        format!("Environment: {}", distribution(&stats.by_environment)),
        format!("Providers: {}", distribution(&stats.by_provider)),
        format!("Storage kinds: {}", distribution(&stats.by_storage_kind)),
        format!("Types: {}", distribution(&stats.by_type)),
        format!("Validity: {}", distribution(&stats.validity)),
        format!("Rotation: {}", distribution(&stats.rotation)),
        format!(
            "Approved storage: {}",
            distribution(&stats.approved_storage)
        ),
        format!("Risk: {}", distribution(&stats.risk)),
    ];
    if stats.findings.is_empty() {
        lines.push("Findings: none (or no audit for this snapshot)".to_string());
    } else {
        lines.push(format!("Findings: {}", distribution(&stats.findings)));
    }
    lines.join("\n")
}

pub fn init(app: &App) -> Result<u8> {
    let already = app.initialized();
    let db = Database::create(&app.data_dir)?;
    let (fingerprinter, key_created) = fingerprint::load_or_create(&app.data_dir)?;
    let now = Utc::now();
    repositories::register_key(db.conn(), fingerprinter.key_id(), &now)?;
    if key_created {
        app.out.info(
            "Generated a new fingerprint key. It never leaves this machine and is never exported.",
        );
    }
    if let Some(warning) = fingerprint::permission_warning(&fingerprint::key_path(&app.data_dir)) {
        app.out.warn(warning);
    }
    let mut pairs = vec![
        ("data directory", app.data_dir.display().to_string()),
        ("database", db.path().display().to_string()),
        (
            "schema version",
            format!(
                "{}/{}",
                db.schema_version()?,
                crate::storage::database::SCHEMA_VERSION
            ),
        ),
        ("fingerprint key", fingerprinter.key_id().to_string()),
        (
            "fingerprinting",
            "HMAC-SHA256 with a local key; secret values are never stored".to_string(),
        ),
        (
            "default policy",
            "built-in; copy it with `ssi policy default --out policies/default.yaml`".to_string(),
        ),
    ];
    if let Some(path) = &app.config_path {
        pairs.push(("project configuration", path.display().to_string()));
    }
    repositories::add_log(
        db.conn(),
        &now,
        None,
        "config",
        "init",
        "ok",
        Some(&app.data_dir.display().to_string()),
    )?;
    app.out.print(format!(
        "{} SSI\n{}\n",
        if already {
            "Using the existing"
        } else {
            "Initialized"
        },
        terminal::key_value(&pairs)
    ));
    app.out.info("Next: `ssi connect filesystem ./infrastructure` registers a directory, then `ssi scan` builds the inventory.");
    Ok(exit_code::SUCCESS)
}

fn source_config(command: &ConnectCommand) -> SourceConfig {
    let flag = |on: bool, value: bool| if on { Some(value) } else { None };
    match command {
        ConnectCommand::Filesystem {
            name,
            path,
            excludes,
            metadata_only,
        } => SourceConfig::Filesystem {
            name: name.clone().unwrap_or_else(|| "filesystem".to_string()),
            path: path.to_string_lossy().to_string(),
            exclude: excludes.clone(),
            read_values: flag(*metadata_only, false),
            max_file_size: None,
        },
        ConnectCommand::Kubernetes {
            name,
            context,
            kubeconfig,
            namespaces,
            read_values,
            no_exec,
        } => SourceConfig::Kubernetes {
            name: name.clone().unwrap_or_else(|| "kubernetes".to_string()),
            context: context.clone(),
            namespaces: namespaces.clone(),
            kubeconfig: kubeconfig
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
            read_values: flag(*read_values, true),
            allow_exec: flag(*no_exec, false),
        },
        ConnectCommand::Aws {
            name,
            profile,
            region,
            services,
            read_values,
        } => SourceConfig::Aws {
            name: name.clone().unwrap_or_else(|| "aws".to_string()),
            profile: profile.clone(),
            region: region.clone(),
            services: services.clone(),
            read_values: flag(*read_values, true),
            max_resources: None,
        },
        ConnectCommand::Github {
            name,
            owner,
            repo,
            all_repos,
            token_env,
            api_url,
            ca_cert,
        } => SourceConfig::Github {
            name: name.clone().unwrap_or_else(|| "github".to_string()),
            owner: owner.clone(),
            repo: repo.clone(),
            all_repos: flag(*all_repos, true),
            token_env: Some(token_env.clone()).filter(|value| value.as_str() != "GITHUB_TOKEN"),
            api_url: api_url.clone(),
            ca_cert: ca_cert
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
        },
        ConnectCommand::Gitlab {
            name,
            url,
            project_id,
            group_id,
            token_env,
            read_values,
            ca_cert,
        } => SourceConfig::Gitlab {
            name: name.clone().unwrap_or_else(|| "gitlab".to_string()),
            url: url.clone(),
            project_id: *project_id,
            group_id: *group_id,
            token_env: Some(token_env.clone()).filter(|value| value.as_str() != "GITLAB_TOKEN"),
            read_values: flag(*read_values, true),
            ca_cert: ca_cert
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
        },
        ConnectCommand::Vault {
            name,
            url,
            mount,
            path,
            namespace,
            token_env,
            read_values,
            ca_cert,
        } => SourceConfig::Vault {
            name: name.clone().unwrap_or_else(|| "vault".to_string()),
            url: url.clone(),
            mount: Some(mount.clone()).filter(|value| value.as_str() != "secret"),
            path: path.clone(),
            namespace: namespace.clone(),
            token_env: Some(token_env.clone()).filter(|value| value.as_str() != "VAULT_TOKEN"),
            read_values: flag(*read_values, true),
            ca_cert: ca_cert
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
        },
        ConnectCommand::Azure {
            name,
            vault_url,
            token_env,
            read_values,
            api_version,
            ca_cert,
        } => SourceConfig::Azure {
            name: name.clone().unwrap_or_else(|| "azure".to_string()),
            vault_url: vault_url.clone(),
            token_env: Some(token_env.clone())
                .filter(|value| value.as_str() != "AZURE_ACCESS_TOKEN"),
            read_values: flag(*read_values, true),
            api_version: Some(api_version.clone()).filter(|value| value.as_str() != "7.4"),
            ca_cert: ca_cert
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
        },
        ConnectCommand::Gcp {
            name,
            project,
            token_env,
            api_url,
            read_values,
            ca_cert,
        } => SourceConfig::Gcp {
            name: name.clone().unwrap_or_else(|| "gcp".to_string()),
            project: project.clone(),
            token_env: Some(token_env.clone())
                .filter(|value| value.as_str() != "GCP_ACCESS_TOKEN"),
            api_url: Some(api_url.clone())
                .filter(|value| value.as_str() != "https://secretmanager.googleapis.com"),
            read_values: flag(*read_values, true),
            ca_cert: ca_cert
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
        },
        ConnectCommand::Jenkins {
            name,
            url,
            user,
            token_env,
            store,
            domain,
            ca_cert,
        } => SourceConfig::Jenkins {
            name: name.clone().unwrap_or_else(|| "jenkins".to_string()),
            url: url.clone(),
            user: user.clone(),
            token_env: Some(token_env.clone()).filter(|value| value.as_str() != "JENKINS_TOKEN"),
            store: Some(store.clone()).filter(|value| value.as_str() != "system"),
            domain: Some(domain.clone()).filter(|value| value.as_str() != "_"),
            ca_cert: ca_cert
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
        },
    }
}

pub fn connect(app: &App, command: ConnectCommand) -> Result<u8> {
    let db = app.database()?;
    let source = source_config(&command).to_source("cli")?;
    if !AppConfig::valid_source_name(&source.name) {
        return Err(Error::InvalidInput(format!(
            "invalid source name `{}`: use 1 to 64 letters, digits, `-`, `_` or `.`",
            source.name
        )));
    }
    registry::build(&source, &app.config)?;
    let existing = repositories::get_source(db.conn(), &source.name)?;
    if let Some(existing) = &existing {
        if existing.provider != source.provider {
            return Err(Error::InvalidInput(format!(
                "a `{}` source named `{}` already exists; choose another name with `--name`",
                existing.provider, source.name
            )));
        }
    }
    let created = existing.is_none();
    repositories::upsert_source(db.conn(), &source, &Utc::now())?;
    repositories::add_log(
        db.conn(),
        &Utc::now(),
        None,
        "config",
        if created { "connect" } else { "reconnect" },
        "ok",
        Some(&format!("{} ({})", source.name, source.provider)),
    )?;
    let mut lines = vec![format!(
        "{} source `{}` ({})",
        if created { "Registered" } else { "Updated" },
        style(&source.name).bold(),
        source.provider
    )];
    for (key, value) in &source.options {
        lines.push(format!("  {key} = {}", describe_option(value)));
    }
    app.out.print(lines.join("\n"));
    app.out.info(format!(
        "Next: `ssi sources test {}` checks access; `ssi scan --source {}` scans it.",
        source.name, source.name
    ));
    Ok(exit_code::SUCCESS)
}

fn sources_table(sources: &[Source]) -> comfy_table::Table {
    let mut table = terminal::new_table(&["NAME", "PROVIDER", "ENABLED", "ORIGIN", "OPTIONS"]);
    for source in sources {
        let options: Vec<String> = source
            .options
            .iter()
            .map(|(key, value)| format!("{key}={}", describe_option(value)))
            .collect();
        table.add_row(vec![
            terminal::cell(&source.name, None),
            terminal::cell(&source.provider, None),
            terminal::cell(
                source.enabled,
                if source.enabled {
                    Some(console::Color::Green)
                } else {
                    Some(console::Color::Yellow)
                },
            ),
            terminal::cell(&source.origin, None),
            terminal::cell(options.join(" "), None),
        ]);
    }
    table
}

pub async fn sources(app: &App, command: SourcesCommand) -> Result<u8> {
    let db = app.database()?;
    let conn = db.conn();
    let enabling = matches!(command, SourcesCommand::Enable { .. });
    match command {
        SourcesCommand::List { json: wants_json } => {
            let sources = app.all_sources(conn)?;
            if wants_json {
                print_json(&json!({ "sources": sources }))?;
            } else if sources.is_empty() {
                app.out.print("No sources registered. Add one with `ssi connect <provider> ...` or declare sources in ssi.yaml.");
            } else {
                app.out.emit(&sources_table(&sources).to_string());
            }
        }
        SourcesCommand::Show { name } => {
            let source = find_source(app, conn, &name)?;
            let info = registry::provider(&source.provider);
            let mut pairs = vec![
                ("name", source.name.clone()),
                ("provider", source.provider.clone()),
                ("enabled", source.enabled.to_string()),
                ("origin", source.origin.clone()),
            ];
            if let Some(info) = info {
                pairs.push(("connector", info.status.label().to_string()));
                pairs.push(("discovers", info.scope.to_string()));
                pairs.push(("permissions", info.permissions.to_string()));
            }
            for (key, value) in &source.options {
                pairs.push((key, describe_option(value)));
            }
            app.out.print(terminal::key_value(&pairs));
        }
        SourcesCommand::Test { name } => {
            let source = find_source(app, conn, &name)?;
            let connector = registry::build(&source, &app.config)?;
            app.out.info(format!(
                "Testing source `{name}` ({}) with a read-only call…",
                source.provider
            ));
            let outcome = connector.authenticate().await;
            repositories::add_log(
                conn,
                &Utc::now(),
                None,
                "connector",
                &format!("test {}", source.name),
                if outcome.is_ok() { "ok" } else { "error" },
                outcome
                    .as_ref()
                    .ok()
                    .and_then(|info| info.identity.clone())
                    .as_deref(),
            )?;
            let info = outcome?;
            app.out.print(format!(
                "{} source `{name}`: authenticated as {}",
                style("ok").green(),
                info.identity
                    .unwrap_or_else(|| "(identity not reported)".to_string())
            ));
            for note in &info.notes {
                app.out.warn(note.clone());
            }
        }
        SourcesCommand::Enable { name } | SourcesCommand::Disable { name } => {
            let found = find_source(app, conn, &name)?;
            if found.origin != "cli" {
                return Err(Error::InvalidInput(format!(
                    "source `{name}` is declared in ssi.yaml; change it there"
                )));
            }
            repositories::set_source_enabled(conn, &name, enabling, &Utc::now())?;
            repositories::add_log(
                conn,
                &Utc::now(),
                None,
                "config",
                if enabling { "enable" } else { "disable" },
                "ok",
                Some(&name),
            )?;
            app.out.print(format!(
                "Source `{name}` is now {}.",
                if enabling { "enabled" } else { "disabled" }
            ));
        }
        SourcesCommand::Remove { name } => {
            if !repositories::delete_source(conn, &name)? {
                return Err(source_not_found(&name));
            }
            repositories::add_log(
                conn,
                &Utc::now(),
                None,
                "config",
                "remove-source",
                "ok",
                Some(&name),
            )?;
            app.out.print(format!(
                "Removed source `{name}`. Its snapshots are kept; use `ssi inventory --scan` to inspect them."
            ));
        }
    }
    Ok(exit_code::SUCCESS)
}

pub fn providers(app: &App) -> Result<u8> {
    let yes = |value: bool| {
        if value {
            "yes".to_string()
        } else {
            "-".to_string()
        }
    };
    let mut table = terminal::new_table(&[
        "CONNECTOR",
        "STATUS",
        "PRIORITY",
        "METADATA",
        "VALUES",
        "PERMISSIONS",
        "DEPENDENCIES",
    ]);
    for provider in registry::CATALOG {
        table.add_row(vec![
            terminal::cell(provider.name, None),
            terminal::cell(provider.status.label(), None),
            terminal::cell(provider.priority, None),
            terminal::cell(yes(provider.capabilities.metadata), None),
            terminal::cell(yes(provider.capabilities.values), None),
            terminal::cell(yes(provider.capabilities.permissions), None),
            terminal::cell(yes(provider.capabilities.dependencies), None),
        ]);
    }
    app.out.emit(&table.to_string());
    for provider in registry::CATALOG
        .iter()
        .filter(|provider| provider.status != registry::Status::Planned)
    {
        let mut lines = vec![format!(
            "\n{} ({}): {}",
            style(provider.name).bold(),
            provider.display_name,
            provider.scope
        )];
        if let Some(error) = provider.status.unavailable(provider.name) {
            lines.push(format!("  note: {error}"));
        }
        for (option, required, help) in provider.options {
            lines.push(format!(
                "  --{option}{}  {help}",
                if *required { " (required)" } else { "" }
            ));
        }
        lines.push(format!("  access: {}", provider.permissions));
        app.out.print(lines.join("\n"));
    }
    app.out
        .info("\nStorage kinds (used by `approved_storage` policies):");
    app.out.print(terminal::storage_kinds_lines());
    Ok(exit_code::SUCCESS)
}

pub async fn scan(app: &App, args: ScanArgs) -> Result<u8> {
    let options = ScanOptions {
        sources: if args.sources.is_empty() {
            None
        } else {
            Some(args.sources.clone())
        },
        policy_path: args.policy.clone(),
        audit: !args.no_audit,
        verify: args.verify,
        fail_on: args.fail_on.into(),
    };
    if options.verify {
        app.out.warn(
            "--verify sends discovered GitHub and GitLab tokens to their provider in a read-only request to check whether they are still valid.",
        );
    }
    let report = orchestrator::run_scan(app, &options).await?;
    if report.key_created {
        app.out.info("Generated a new fingerprint key.");
    }
    if report.stale_credentials > 0 {
        app.out.warn(format!(
            "{} credentials were fingerprinted with a previous key and cannot be compared with this scan; \
             rescan every source to rebuild them",
            report.stale_credentials
        ));
    }
    if args.json {
        print_json(&json!({
            "scan": report.scan,
            "runs": report.runs,
            "credentials": report.credential_count,
            "duplicates": report.duplicate_count,
            "new_credentials": report.new_credentials,
            "stale_credentials": report.stale_credentials,
            "audit": report.audit,
            "findings": report.findings,
            "exit_code": report.exit_code,
        }))?;
        return Ok(report.exit_code);
    }
    let status_color = match report.scan.status {
        ScanStatus::Completed => Some(console::Color::Green),
        ScanStatus::Partial => Some(console::Color::Yellow),
        _ => Some(console::Color::Red),
    };
    app.out.print(format!(
        "Scan {} · {} · {}",
        report.scan.id,
        match status_color {
            Some(color) => style(report.scan.status).fg(color),
            None => style(report.scan.status),
        },
        crate::models::common::ts(&report.scan.started_at)
    ));
    app.out
        .print(format!("\nSources\n{}", terminal::runs_table(&report.runs)));
    if app.out.verbose >= 1 {
        print_run_notes(app, &report.runs);
    } else if report.runs.iter().any(|run| !run.notes.is_empty()) {
        app.out
            .info("Some sources reported notes; run with -v to see them.");
    }
    if report.scan.status != ScanStatus::Failed {
        app.out.print(format!(
            "\n{} occurrences · {} credentials ({} new) · {} duplicated",
            report.scan.occurrence_count,
            report.credential_count,
            report.new_credentials,
            report.duplicate_count
        ));
        if let Some(audit) = &report.audit {
            app.out.print(format!(
                "\nPolicy {} ({})\n{}",
                audit.policy_path,
                &audit.policy_sha256[..12.min(audit.policy_sha256.len())],
                terminal::severity_line(audit)
            ));
            let shown = report.findings.iter().take(50).cloned().collect::<Vec<_>>();
            if !shown.is_empty() {
                app.out.print(format!(
                    "\n{}",
                    terminal::findings_table(&shown, app.out.verbose >= 1)
                ));
            }
            if report.findings.len() > shown.len() {
                app.out.info(format!(
                    "{} more findings; run `ssi audit` to list them all",
                    report.findings.len() - shown.len()
                ));
            }
        } else {
            app.out.print("\nPolicy evaluation skipped (--no-audit).");
        }
    }
    if let Some(error) = &report.scan.error {
        app.out.error(format!("first error: {error}"));
    }
    Ok(report.exit_code)
}

fn print_run_notes(app: &App, runs: &[SourceRun]) {
    for run in runs {
        if run.notes.is_empty() && run.error.is_none() {
            continue;
        }
        let mut lines = vec![format!("Notes for `{}`:", run.source_name)];
        if let Some(error) = &run.error {
            lines.push(format!("  error: {error}"));
        }
        for note in &run.notes {
            lines.push(format!("  {note}"));
        }
        app.out.info(lines.join("\n"));
    }
}

fn matches_filters(
    view: &CredentialView,
    filters: &InventoryFilters,
    findings: &[Finding],
    rule_filter: &[String],
) -> bool {
    if let Some(environment) = filters.environment {
        let environment: Environment = environment.into();
        if !view.environments.contains(&environment) {
            return false;
        }
    }
    if !filters.provider.is_empty()
        && !filters
            .provider
            .iter()
            .any(|provider| view.providers.iter().any(|found| found == provider))
    {
        return false;
    }
    if !filters.storage.is_empty()
        && !view.occurrences.iter().any(|occurrence| {
            filters
                .storage
                .iter()
                .any(|kind| kind == &occurrence.storage_kind)
        })
    {
        return false;
    }
    if !filters.credential_type.is_empty()
        && !view.occurrences.iter().any(|occurrence| {
            filters
                .credential_type
                .iter()
                .any(|kind| kind == occurrence.credential_type.as_str())
        })
    {
        return false;
    }
    if let Some(owner) = &filters.owner {
        let needle = owner.to_lowercase();
        let matches = match &view.owner {
            Some(value) => value.to_lowercase().contains(&needle),
            None => needle == "none" || needle == "-",
        };
        if !matches {
            return false;
        }
    }
    if filters.duplicates && !view.is_duplicate() {
        return false;
    }
    if filters.cross_environment && !(view.is_duplicate() && view.known_environments() > 1) {
        return false;
    }
    if filters.unapproved && !has_rule(findings, &view.credential.id, "unapproved_storage") {
        return false;
    }
    if filters.missing_owner && view.owner_status != OwnerStatus::None {
        return false;
    }
    if filters.stale && !matches!(view.validity, Validity::Expired | Validity::Invalid) {
        return false;
    }
    if let Some(rotation) = filters.rotation {
        if view.rotation_status != rotation.into() {
            return false;
        }
    }
    if !rule_filter.is_empty()
        && !rule_filter.iter().all(|rule| {
            findings.iter().any(|finding| {
                finding.credential_id == view.credential.id
                    && (finding.rule_name == *rule || finding.rule_id.to_lowercase() == *rule)
            })
        })
    {
        return false;
    }
    match filters.min_risk.into() {
        RiskLevel::None => true,
        minimum => view.risk.level <= minimum,
    }
}

fn has_rule(findings: &[Finding], credential_id: &str, rule: &str) -> bool {
    findings
        .iter()
        .any(|finding| finding.credential_id == credential_id && finding.rule_name == rule)
}

pub fn inventory(app: &App, command: InventoryCommand) -> Result<u8> {
    let db = app.database()?;
    let conn = db.conn();
    match command {
        InventoryCommand::Scans { json: wants_json } => {
            let scans = repositories::recent_scans(conn, 50)?;
            if wants_json {
                print_json(&json!({ "scans": scans }))?;
            } else if scans.is_empty() {
                app.out.print("No scans stored yet; run `ssi scan`.");
            } else {
                let mut table = terminal::new_table(&[
                    "SCAN",
                    "STARTED",
                    "STATUS",
                    "SOURCES",
                    "OCCURRENCES",
                    "CREDENTIALS",
                ]);
                for scan in &scans {
                    table.add_row(vec![
                        terminal::cell(scan.id, None),
                        terminal::cell(crate::models::common::ts(&scan.started_at), None),
                        terminal::cell(scan.status, None),
                        terminal::cell(scan.sources.join(", "), None),
                        terminal::cell(scan.occurrence_count, None),
                        terminal::cell(scan.credential_count, None),
                    ]);
                }
                app.out.emit(&table.to_string());
            }
        }
        InventoryCommand::Stats {
            scan,
            json: wants_json,
        } => {
            let scan = resolve_scan(conn, scan)?;
            let policy = app.load_policy(None)?;
            let (views, audit) = orchestrator::views_for_scan(
                conn,
                scan.id,
                &policy.policy.rotation_policy,
                Utc::now(),
            )?;
            let occurrences = repositories::occurrences_for_scan(conn, scan.id)?;
            let runs = repositories::source_runs(conn, scan.id)?;
            let stats = reporting::stats::compute(
                &views,
                &occurrences,
                audit.as_ref(),
                &policy.policy,
                &runs,
            );
            if wants_json {
                print_json(
                    &json!({ "scan": scan, "policy": policy.path, "audit": audit, "stats": stats }),
                )?;
            } else {
                app.out.print(stats_text(&stats, &scan));
                app.out
                    .print(format!("\nSources\n{}", terminal::runs_table(&runs)));
            }
        }
        InventoryCommand::List(filters) => {
            let scan = resolve_scan(conn, filters.scan)?;
            let policy = app.load_policy(None)?;
            let (mut views, audit) = orchestrator::views_for_scan(
                conn,
                scan.id,
                &policy.policy.rotation_policy,
                Utc::now(),
            )?;
            let dependencies = repositories::dependencies_for_scan(conn, scan.id)?;
            let findings = match &audit {
                Some(audit) => repositories::findings_for_audit(conn, audit.id)?,
                None => Vec::new(),
            };
            let rule_filter: Vec<String> = filters
                .findings
                .iter()
                .map(|rule| rule.to_lowercase())
                .collect();
            if !filters.include_placeholders {
                for view in &mut views {
                    view.occurrences
                        .retain(|occurrence| !occurrence.is_placeholder);
                    view.occurrence_count = view.occurrences.len();
                }
            }
            let placeholder_only = views
                .iter()
                .filter(|view| view.occurrences.is_empty())
                .count();
            views.retain(|view| {
                !view.occurrences.is_empty()
                    && matches_filters(view, &filters, &findings, &rule_filter)
            });
            views.sort_by(|a, b| {
                b.risk
                    .score
                    .cmp(&a.risk.score)
                    .then(
                        b.primary_environment
                            .rank()
                            .cmp(&a.primary_environment.rank()),
                    )
                    .then(a.credential.id.cmp(&b.credential.id))
            });
            let matched = views.len();
            views.truncate(filters.limit);

            match filters.format {
                crate::cli::InventoryFormat::Json => {
                    let mut document = reporting::inventory_json(&views, &dependencies, false);
                    document["scan"] = json!(scan);
                    document["policy"] = json!(policy.path);
                    document["audit"] = json!(audit);
                    document["matched"] = json!(matched);
                    print_json(&document)?;
                }
                crate::cli::InventoryFormat::Csv => {
                    app.out
                        .emit(&reporting::inventory_csv(&views, &dependencies, false))
                }
                crate::cli::InventoryFormat::Table => {
                    app.out.print(format!(
                        "Snapshot {} · {} credentials ({} shown){}",
                        scan.id,
                        matched,
                        views.len(),
                        if placeholder_only > 0 {
                            format!(", {placeholder_only} placeholder-only hidden (use --include-placeholders)")
                        } else {
                            String::new()
                        }
                    ));
                    if views.is_empty() {
                        app.out.print("No credentials match the filters.");
                    } else {
                        app.out
                            .emit(&terminal::credentials_table(&views).to_string());
                    }
                    if audit.is_none() {
                        app.out.info("Risk columns need an audit: run `ssi audit`.");
                    }
                }
            }
        }
    }
    Ok(exit_code::SUCCESS)
}

pub fn inspect(app: &App, args: InspectArgs) -> Result<u8> {
    let db = app.database()?;
    let conn = db.conn();
    let credential = find_credential(conn, &args.credential_id)?;
    let history = repositories::occurrences_of_credential(conn, &credential.id)?;
    if history.is_empty() {
        return Err(Error::NotFound(format!(
            "observations of credential `{}`; the inventory may have been rebuilt with a new fingerprint key",
            credential.id
        )));
    }
    let scan = match args.scan {
        Some(id) => repositories::require_scan(conn, id)?,
        None => repositories::require_scan(
            conn,
            history
                .last()
                .map(|occurrence| occurrence.scan_id)
                .unwrap_or(0),
        )?,
    };
    let policy = app.load_policy(None)?;
    let (views, audit) =
        orchestrator::views_for_scan(conn, scan.id, &policy.policy.rotation_policy, Utc::now())?;
    let dependencies =
        repositories::dependencies_of_credential(conn, &credential.id, Some(scan.id))?;
    let findings = match &audit {
        Some(audit) => repositories::findings_for_audit(conn, audit.id)?
            .into_iter()
            .filter(|finding| finding.credential_id == credential.id)
            .collect(),
        None => Vec::new(),
    };
    let mut seen_in: BTreeMap<i64, usize> = BTreeMap::new();
    for occurrence in &history {
        *seen_in.entry(occurrence.scan_id).or_insert(0) += 1;
    }
    let view = views
        .into_iter()
        .find(|view| view.credential.id == credential.id);
    if args.json {
        let mut document = json!({
            "credential": credential,
            "scan": scan,
            "view": view,
            "dependencies": dependencies,
            "findings": findings,
            "seen_in": seen_in,
        });
        if !args.unredacted {
            reporting::redact_fingerprints(&mut document);
        }
        print_json(&document)?;
        return Ok(exit_code::SUCCESS);
    }
    let Some(view) = view else {
        return Err(Error::NotFound(format!(
            "credential `{}` in scan {}; it was last observed in scan {}",
            credential.id,
            scan.id,
            history
                .last()
                .map(|occurrence| occurrence.scan_id)
                .unwrap_or_default()
        )));
    };
    let mut methods: Vec<String> = Vec::new();
    for occurrence in &view.occurrences {
        let method = format!(
            "{}: {}",
            occurrence.environment,
            crate::intelligence::environment::describe(&occurrence.environment_source)
        );
        if !methods.contains(&method) {
            methods.push(method);
        }
    }
    let pairs = vec![
        ("credential", credential.id.clone()),
        ("type", credential.credential_type.to_string()),
        (
            "identity",
            match credential.identity_basis {
                crate::models::IdentityBasis::Value => {
                    "fingerprinted by value: equal values are the same credential".to_string()
                }
                crate::models::IdentityBasis::Resource => {
                    "resource location only: the value was not read, correlation is unknown"
                        .to_string()
                }
            },
        ),
        ("fingerprint", view.fingerprint_short.clone()),
        (
            "first discovered",
            crate::models::common::ts(&credential.first_discovered_at),
        ),
        (
            "last discovered",
            crate::models::common::ts(&credential.last_discovered_at),
        ),
        (
            "environments",
            format!(
                "{} ({})",
                view.environments
                    .iter()
                    .map(|value| value.as_str().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                methods.join("; ")
            ),
        ),
        (
            "owner",
            match (&view.owner, view.owner_status) {
                (Some(owner), status) => format!("{owner} ({status})"),
                (None, OwnerStatus::None) => "none".to_string(),
                (None, status) => status.to_string(),
            },
        ),
        (
            "validity",
            format!("{} (basis: {})", view.validity, view.validity_basis),
        ),
        (
            "expires",
            view.expires_at
                .map(|value| crate::models::common::ts(&value))
                .unwrap_or_else(|| "-".to_string()),
        ),
        (
            "rotation",
            format!(
                "{}{}",
                view.rotation_status,
                view.rotation_due_at
                    .map(|value| format!(" (due {})", crate::models::common::ts(&value)))
                    .unwrap_or_default()
            ),
        ),
        ("risk", format!("{} ({})", view.risk.level, view.risk.score)),
        (
            "copies",
            format!("{} in scan {}", view.occurrence_count, scan.id),
        ),
    ];
    app.out.print(format!(
        "Credential {} in snapshot {}\n{}",
        style(&credential.id).bold(),
        scan.id,
        terminal::key_value(&pairs)
    ));
    app.out.print(format!(
        "\nCopies\n{}",
        terminal::occurrences_table(&view.occurrences, &dependencies)
    ));
    if app.out.verbose >= 1 {
        for occurrence in &view.occurrences {
            app.out.print(format!(
                "\nEvidence for {}\n{}",
                occurrence.describe(),
                terminal::evidence_table(&occurrence.evidence)
            ));
            if let Some(permissions) = &occurrence.permissions {
                app.out.print(format!(
                    "\nGranted permissions of {}\n{}",
                    occurrence.describe(),
                    crate::intelligence::permissions::summary(permissions)
                ));
            }
        }
    } else {
        app.out
            .info("Run with -v to see the evidence behind every attribute.");
    }
    if !findings.is_empty() {
        app.out.print(format!(
            "\nFindings\n{}",
            terminal::findings_table(&findings, app.out.verbose >= 1)
        ));
    }
    if args.history {
        let mut table = terminal::new_table(&["SCAN", "STARTED", "STATUS", "COPIES"]);
        for (id, copies) in &seen_in {
            let scan = repositories::get_scan(conn, *id)?;
            table.add_row(vec![
                terminal::cell(id, None),
                terminal::cell(
                    scan.as_ref()
                        .map(|scan| crate::models::common::ts(&scan.started_at))
                        .unwrap_or_default(),
                    None,
                ),
                terminal::cell(
                    scan.as_ref()
                        .map(|scan| scan.status.as_str().to_string())
                        .unwrap_or_default(),
                    None,
                ),
                terminal::cell(copies, None),
            ]);
        }
        app.out.print(format!("\nHistory\n{table}"));
    }
    Ok(exit_code::SUCCESS)
}

pub fn audit(app: &App, args: AuditArgs) -> Result<u8> {
    let db = app.database()?;
    let conn = db.conn();
    let scan = resolve_scan(conn, args.scan)?;
    let policy = app.load_policy(args.policy.as_deref())?;
    let outcome = orchestrator::run_audit(conn, &policy, &scan, Utc::now())?;
    let code = orchestrator::exit_code(scan.status, Some(&outcome.audit), args.fail_on.into());
    if args.json {
        print_json(&json!({
            "scan": scan,
            "policy": { "path": policy.path, "sha256": policy.sha256 },
            "audit": outcome.audit,
            "findings": outcome.findings,
            "exit_code": code,
        }))?;
        return Ok(code);
    }
    app.out.print(format!(
        "Audit of snapshot {} with policy {} ({})\n{}",
        scan.id,
        policy.path,
        &policy.sha256[..12],
        terminal::severity_line(&outcome.audit)
    ));
    if outcome.audit.total() == 0 {
        app.out
            .print("No findings: every credential satisfies the policy.");
    } else {
        let shown: Vec<Finding> = outcome.findings.iter().take(args.limit).cloned().collect();
        app.out.print(format!(
            "\n{}",
            terminal::findings_table(&shown, app.out.verbose >= 1)
        ));
        if outcome.findings.len() > shown.len() {
            app.out.info(format!(
                "{} more findings not shown; raise --limit or use --json",
                outcome.findings.len() - shown.len()
            ));
        }
    }
    if args.rules {
        app.out.print(format!("\nRules\n{}", rule_table()));
    }
    if code == exit_code::VIOLATIONS {
        app.out.info(format!(
            "Exit code 1: findings at or above `{}` were found (--fail-on).",
            Severity::from(args.fail_on)
        ));
    }
    Ok(code)
}

pub fn diff(app: &App, args: DiffArgs) -> Result<u8> {
    let db = app.database()?;
    let conn = db.conn();
    let usable = |scan: &Scan| matches!(scan.status, ScanStatus::Completed | ScanStatus::Partial);
    let mut pair = match (args.from, args.to) {
        (Some(from), Some(to)) => (
            repositories::require_scan(conn, from)?,
            repositories::require_scan(conn, to)?,
        ),
        (Some(from), None) => (
            repositories::require_scan(conn, from)?,
            latest_snapshot(conn)?,
        ),
        (None, Some(to)) => {
            let to = repositories::require_scan(conn, to)?;
            let from = repositories::snapshot_scans(conn, 1000)?
                .into_iter()
                .find(|scan| scan.id < to.id)
                .ok_or_else(|| {
                    Error::NotFound(format!("an earlier snapshot than scan {}", to.id))
                })?;
            (from, to)
        }
        (None, None) => history::latest_pair(conn)?.ok_or_else(|| {
            Error::NotFound("two snapshots are needed to compare; run `ssi scan` again".to_string())
        })?,
    };
    for scan in [&pair.0, &pair.1] {
        if !usable(scan) {
            return Err(Error::InvalidInput(format!(
                "scan {} is {} and holds no inventory",
                scan.id, scan.status
            )));
        }
    }
    if pair.0.id > pair.1.id {
        app.out.warn(
            "Snapshots were given in reverse order; comparing the older one with the newer one.",
        );
        pair = (pair.1, pair.0);
    }
    let policy = app.load_policy(None)?;
    let report = history::diff(
        conn,
        &pair.0,
        &pair.1,
        &policy.policy.rotation_policy,
        &policy.policy,
        Utc::now(),
    )?;
    if args.json {
        print_json(&report)?;
    } else {
        app.out.emit(&terminal::diff_report(&report));
    }
    Ok(exit_code::SUCCESS)
}

pub fn graph(app: &App, args: GraphArgs) -> Result<u8> {
    let db = app.database()?;
    let conn = db.conn();
    let scan = resolve_scan(conn, args.scan)?;
    let policy = app.load_policy(None)?;
    let (mut views, _) =
        orchestrator::views_for_scan(conn, scan.id, &policy.policy.rotation_policy, Utc::now())?;
    let mut dependencies = repositories::dependencies_for_scan(conn, scan.id)?;
    if let Some(needle) = &args.credential {
        let credential = find_credential(conn, needle)?;
        views.retain(|view| view.credential.id == credential.id);
        dependencies.retain(|dependency| dependency.credential_id == credential.id);
    }
    if let Some(environment) = args.environment {
        let environment: Environment = environment.into();
        views.retain(|view| view.environments.contains(&environment));
    }
    let view_ids: Vec<String> = views
        .iter()
        .map(|view| view.credential.id.clone())
        .collect();
    dependencies.retain(|dependency| view_ids.contains(&dependency.credential_id));
    if views.is_empty() {
        return Err(Error::NotFound(
            "no credentials match; nothing to draw".to_string(),
        ));
    }
    let text = match args.format {
        crate::cli::GraphFormat::Dot => reporting::graph_dot(&views, &dependencies),
        crate::cli::GraphFormat::Json => {
            serde_json::to_string_pretty(&reporting::graph_json(&views, &dependencies))?
        }
    };
    write_output(app, args.out.as_deref(), &text)?;
    Ok(exit_code::SUCCESS)
}

pub fn export(app: &App, args: ExportArgs) -> Result<u8> {
    let db = app.database()?;
    let conn = db.conn();
    let scan = resolve_scan(conn, args.scan)?;
    let policy = app.load_policy(None)?;
    let (mut views, audit) =
        orchestrator::views_for_scan(conn, scan.id, &policy.policy.rotation_policy, Utc::now())?;
    let dependencies = repositories::dependencies_for_scan(conn, scan.id)?;
    if !args.include_placeholders {
        for view in &mut views {
            view.occurrences
                .retain(|occurrence| !occurrence.is_placeholder);
        }
        views.retain(|view| !view.occurrences.is_empty());
    }
    let text = match (args.format, args.what) {
        (_, crate::cli::ExportWhat::Dependencies) => match args.format {
            crate::cli::ExportFormat::Json => {
                serde_json::to_string_pretty(&reporting::dependencies_json(&dependencies))?
            }
            _ => {
                let mut text = String::from(
                    "credential_id,occurrence_key,kind,name,namespace,confidence,evidence\n",
                );
                for dependency in &dependencies {
                    text.push_str(&format!(
                        "{},{},{},{},{},{},{}\n",
                        dependency.credential_id,
                        dependency.occ_key,
                        dependency.dependency.kind,
                        dependency.dependency.name,
                        dependency.dependency.namespace.clone().unwrap_or_default(),
                        dependency.dependency.confidence,
                        dependency.dependency.evidence.replace(',', " ")
                    ));
                }
                text
            }
        },
        (crate::cli::ExportFormat::Sarif, _) => {
            let audit = audit.ok_or_else(|| {
                Error::NotFound(format!(
                    "an audit of snapshot {}; run `ssi audit --scan {}` first",
                    scan.id, scan.id
                ))
            })?;
            let findings = repositories::findings_for_audit(conn, audit.id)?;
            serde_json::to_string_pretty(&reporting::sarif(&findings, &views))?
        }
        (crate::cli::ExportFormat::Json, crate::cli::ExportWhat::Findings) => {
            let findings = match &audit {
                Some(audit) => repositories::findings_for_audit(conn, audit.id)?,
                None => Vec::new(),
            };
            serde_json::to_string_pretty(&reporting::findings_json(&findings, audit.as_ref()))?
        }
        (crate::cli::ExportFormat::Json, crate::cli::ExportWhat::Inventory) => {
            serde_json::to_string_pretty(&reporting::inventory_json(
                &views,
                &dependencies,
                args.unredacted,
            ))?
        }
        (crate::cli::ExportFormat::Csv, crate::cli::ExportWhat::Findings) => {
            let findings = match &audit {
                Some(audit) => repositories::findings_for_audit(conn, audit.id)?,
                None => Vec::new(),
            };
            reporting::findings_csv(&findings, &views)
        }
        (crate::cli::ExportFormat::Csv, crate::cli::ExportWhat::Inventory) => {
            reporting::inventory_csv(&views, &dependencies, args.unredacted)
        }
    };
    write_output(app, args.out.as_deref(), &text)?;
    Ok(exit_code::SUCCESS)
}

pub fn policy(app: &App, command: PolicyCommand) -> Result<u8> {
    match command {
        PolicyCommand::Validate { file } => {
            let loaded = policy::Loaded::from_file(&file)?;
            app.out.print(format!(
                "{} {}\n{}",
                style("Valid policy:").green(),
                file.display(),
                policy_summary(&loaded.policy, &loaded)
            ));
        }
        PolicyCommand::Default { out } => {
            match out {
                Some(path) => {
                    if path.exists() {
                        return Err(Error::InvalidInput(format!(
                            "{} already exists; choose another path",
                            path.display()
                        )));
                    }
                    if let Some(parent) = path
                        .parent()
                        .filter(|parent| !parent.as_os_str().is_empty())
                    {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&path, policy::DEFAULT_POLICY)?;
                    app.out
                        .print(format!("Wrote the default policy to {}", path.display()));
                }
                None => app.out.emit(policy::DEFAULT_POLICY.trim_end()),
            };
        }
        PolicyCommand::Rules => {
            app.out.emit(&rule_table().to_string());
        }
    }
    Ok(exit_code::SUCCESS)
}

pub fn key(app: &App, command: KeyCommand) -> Result<u8> {
    let db = app.database()?;
    let conn = db.conn();
    match command {
        KeyCommand::Status => {
            let fingerprinter = fingerprint::load(&app.data_dir)?;
            let keys = repositories::list_keys(conn)?;
            let active = repositories::active_key_id(conn)?;
            let stale = repositories::other_key_credential_count(conn, fingerprinter.key_id())?;
            let text =
                std::fs::read_to_string(fingerprint::key_path(&app.data_dir)).unwrap_or_default();
            let created = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|value| {
                    value
                        .get("created_at")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_default();
            let pairs = vec![
                (
                    "key file",
                    fingerprint::key_path(&app.data_dir).display().to_string(),
                ),
                ("active key", fingerprinter.key_id().to_string()),
                ("created", created),
                ("algorithm", "HMAC-SHA256, 256-bit key".to_string()),
                ("keys known to the database", keys.len().to_string()),
                ("credentials with other keys", stale.to_string()),
                (
                    "storage",
                    "a local file with owner-only permissions; export it nowhere".to_string(),
                ),
            ];
            app.out.print(terminal::key_value(&pairs));
            if let Some(warning) =
                fingerprint::permission_warning(&fingerprint::key_path(&app.data_dir))
            {
                app.out.warn(warning);
            }
            if active.as_deref() != Some(fingerprinter.key_id()) {
                app.out.warn(format!(
                    "the database marks key `{}` as active but the key file holds `{}`; the next `ssi scan` switches to the key file",
                    active.unwrap_or_else(|| "(none)".to_string()),
                    fingerprinter.key_id()
                ));
            }
        }
        KeyCommand::Rotate { confirm } => {
            if !confirm {
                return Err(Error::InvalidInput(
                    "key rotation invalidates correlation with every earlier snapshot; rerun with --confirm to proceed"
                        .to_string(),
                ));
            }
            let before = fingerprint::load(&app.data_dir)?;
            let (fingerprinter, backup) = fingerprint::rotate(&app.data_dir)?;
            let now = Utc::now();
            repositories::register_key(conn, fingerprinter.key_id(), &now)?;
            repositories::add_log(
                conn,
                &now,
                None,
                "key",
                "rotate",
                "ok",
                Some(&format!(
                    "{} -> {}",
                    before.key_id(),
                    fingerprinter.key_id()
                )),
            )?;
            app.out.print(format!(
                "Rotated the fingerprint key: {} -> {}.\nThe previous key file is kept as {}.\nRescan every source: fingerprints from earlier snapshots cannot be compared with new ones.",
                before.key_id(),
                style(fingerprinter.key_id()).bold(),
                backup.display()
            ));
        }
    }
    Ok(exit_code::SUCCESS)
}

pub fn log(app: &App, args: LogArgs) -> Result<u8> {
    let db = app.database()?;
    let fetch = if args.scan.is_some() {
        100_000
    } else {
        args.limit
    };
    let mut entries = repositories::audit_log(db.conn(), fetch)?;
    entries.retain(|entry| args.scan.is_none() || entry.scan_id == args.scan);
    entries.truncate(args.limit);
    if args.json {
        print_json(&json!({ "entries": entries }))?;
        return Ok(exit_code::SUCCESS);
    }
    if entries.is_empty() {
        app.out.print("The log is empty.");
        return Ok(exit_code::SUCCESS);
    }
    let mut table =
        terminal::new_table(&["TIME", "SCAN", "CATEGORY", "ACTION", "OUTCOME", "DETAIL"]);
    for entry in entries {
        table.add_row(vec![
            terminal::cell(crate::models::common::ts(&entry.ts), None),
            terminal::cell(
                entry.scan_id.map(|id| id.to_string()).unwrap_or_default(),
                None,
            ),
            terminal::cell(&entry.category, None),
            terminal::cell(&entry.action, None),
            terminal::cell(&entry.outcome, None),
            terminal::cell(entry.detail.clone().unwrap_or_default(), None),
        ]);
    }
    app.out.emit(&table.to_string());
    Ok(exit_code::SUCCESS)
}
