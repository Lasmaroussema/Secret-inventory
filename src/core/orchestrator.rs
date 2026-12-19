//! Scan orchestration: connectors, normalization, storage and policy evaluation.
//!
//! Sources are scanned one after another (bounded API usage, predictable
//! output). Observations are normalized as soon as a connector returns, so
//! plaintext values live only for the moment between discovery and
//! fingerprinting. Every scan appends its observations, which makes it an
//! inventory snapshot that later scans can be compared against.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use rusqlite::Connection;

use crate::app::App;
use crate::connectors::base::ScanContext;
use crate::connectors::http_util::build_client;
use crate::core::correlation::build_views;
use crate::core::detection::Detector;
use crate::core::fingerprint;
use crate::core::normalization::Normalizer;
use crate::core::registry;
use crate::error::{exit_code, Error, Result};
use crate::governance::policy::Loaded;
use crate::governance::risk_engine;
use crate::intelligence::environment::CompiledMappings;
use crate::intelligence::{validity, RotationPolicy};
use crate::models::common::Severity;
use crate::models::{
    Audit, CredentialDependency, CredentialView, Finding, Link, LinkTarget, NewOccurrence, Scan,
    ScanStatus, SourceRun, SourceRunStatus,
};
use crate::storage::repositories;

/// Upper bound on resources processed by a single connector run.
pub const DEFAULT_MAX_RESOURCES: usize = 10_000;

pub struct ScanOptions {
    /// Source names to scan; `None` scans every enabled source.
    pub sources: Option<Vec<String>>,
    pub policy_path: Option<PathBuf>,
    /// Evaluate the policy after scanning.
    pub audit: bool,
    /// Run opt-in network validity checks for supported token types.
    pub verify: bool,
    /// Lowest severity that makes the command exit with code 1.
    pub fail_on: Severity,
}

pub struct ScanReport {
    pub scan: Scan,
    pub runs: Vec<SourceRun>,
    pub credential_count: usize,
    pub duplicate_count: usize,
    pub new_credentials: usize,
    /// Credentials left from before a fingerprint key rotation.
    pub stale_credentials: usize,
    pub key_created: bool,
    pub audit: Option<Audit>,
    pub findings: Vec<Finding>,
    pub views: Vec<CredentialView>,
    pub exit_code: u8,
}

pub struct AuditOutcome {
    pub audit: Audit,
    pub findings: Vec<Finding>,
    pub views: Vec<CredentialView>,
}

fn run_status(error: &Error) -> SourceRunStatus {
    match error {
        Error::Unsupported(_) => SourceRunStatus::Unsupported,
        Error::Connector(message) => {
            let message = message.to_lowercase();
            if ["401", "unauthorized", "not authorized", "accessdenied"]
                .iter()
                .any(|needle| message.contains(needle))
            {
                SourceRunStatus::AuthRequired
            } else {
                SourceRunStatus::Error
            }
        }
        _ => SourceRunStatus::Error,
    }
}

/// Run every selected source and store the result as a new snapshot.
pub async fn run_scan(app: &App, opts: &ScanOptions) -> Result<ScanReport> {
    let db = app.database()?;
    let conn = db.conn();
    let sources = app.select_sources(conn, opts.sources.as_deref())?;
    let (fingerprinter, key_created) = fingerprint::load_or_create(&app.data_dir)?;
    let policy = app.load_policy(opts.policy_path.as_deref())?;
    let now = Utc::now();

    repositories::register_key(conn, fingerprinter.key_id(), &now)?;
    let stale_credentials = repositories::other_key_credential_count(conn, fingerprinter.key_id())?;
    let known = repositories::known_credential_ids(conn)?;
    let source_names: Vec<String> = sources.iter().map(|source| source.name.clone()).collect();
    let scan_id = repositories::begin_scan(conn, fingerprinter.key_id(), &source_names, &now)?;
    repositories::add_log(
        conn,
        &now,
        Some(scan_id),
        "scan",
        "start",
        "ok",
        Some(&format!(
            "{} sources: {}",
            sources.len(),
            source_names.join(", ")
        )),
    )?;

    let detector = Detector::new()?;
    let env_mappings = CompiledMappings::compile(&app.config.environment.mappings)?;
    let owner_mappings = CompiledMappings::compile(&app.config.ownership.mappings)?;
    let endpoints = validity::Endpoints::default();
    let environment_tag_keys: Vec<&str> = app
        .config
        .environment
        .tag_keys
        .iter()
        .map(String::as_str)
        .collect();
    let owner_tag_keys: Vec<&str> = app
        .config
        .ownership
        .tag_keys
        .iter()
        .map(String::as_str)
        .collect();
    let http = if opts.verify {
        Some(build_client(None, Duration::from_secs(20))?)
    } else {
        None
    };
    let context = ScanContext {
        detector: &detector,
        now,
        max_resources: DEFAULT_MAX_RESOURCES,
    };
    let normalizer = Normalizer {
        fingerprinter: &fingerprinter,
        env_mappings: &env_mappings,
        owner_mappings: &owner_mappings,
        environment_tag_keys: &environment_tag_keys,
        owner_tag_keys: &owner_tag_keys,
        rotation: &policy.policy.rotation_policy,
        now,
        verify: opts.verify,
        http: http.as_ref(),
        endpoints: &endpoints,
    };

    let mut staged: Vec<NewOccurrence> = Vec::new();
    let mut links: Vec<Link> = Vec::new();
    let mut runs: Vec<SourceRun> = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut failures = 0usize;
    let mut partial = false;
    let mut first_error: Option<String> = None;

    for source in &sources {
        let started = Instant::now();
        let start = staged.len();
        app.out.debug(format!(
            "scanning source `{}` ({})",
            source.name, source.provider
        ));
        let mut run = SourceRun {
            id: None,
            scan_id,
            source_name: source.name.clone(),
            provider: source.provider.clone(),
            status: SourceRunStatus::Error,
            occurrences: 0,
            dependencies: 0,
            duration_ms: 0,
            error: None,
            identity: None,
            notes: Vec::new(),
        };
        let discovery = match registry::build(source, &app.config) {
            Err(error) => Err(error),
            Ok(connector) => match connector.authenticate().await {
                Err(error) => Err(error),
                Ok(auth) => {
                    run.identity = auth.identity;
                    run.notes.extend(auth.notes);
                    connector.discover(&context).await
                }
            },
        };
        match discovery {
            Ok(discovery) => {
                app.out.trace(format!(
                    "source `{}` returned {} occurrences, {} links and {} notes",
                    source.name,
                    discovery.occurrences.len(),
                    discovery.links.len(),
                    discovery.notes.len()
                ));
                for event in &discovery.audit {
                    repositories::add_log(
                        conn,
                        &now,
                        Some(scan_id),
                        "connector",
                        &event.action,
                        &event.outcome,
                        event.detail.as_deref(),
                    )?;
                }
                for raw in discovery.occurrences {
                    // Locations only: a trace must never carry a value.
                    app.out.trace(format!(
                        "  {} {} `{}` at {}",
                        raw.provider, raw.resource_type, raw.resource_id, raw.location
                    ));
                    if let Some(normalized) = normalizer.normalize(raw, source).await {
                        if let Some((validity, detail)) = &normalized.verification {
                            repositories::add_log(
                                conn,
                                &now,
                                Some(scan_id),
                                "verification",
                                &format!("verify {}", normalized.credential.id),
                                validity.as_str(),
                                Some(detail),
                            )?;
                        }
                        staged.push(NewOccurrence {
                            credential: normalized.credential,
                            occurrence: normalized.occurrence,
                        });
                    }
                }
                for occurrence in &mut staged[start..] {
                    occurrence.occurrence.scan_id = scan_id;
                }
                repositories::store_occurrences(
                    conn,
                    fingerprinter.key_id(),
                    &staged[start..],
                    &now,
                )?;
                links.extend(discovery.links);
                run.occurrences = staged.len() - start;
                run.notes.extend(discovery.notes);
                run.status = SourceRunStatus::Success;
                if discovery.partial {
                    partial = true;
                }
            }
            Err(error) => {
                run.status = run_status(&error);
                run.error = Some(error.to_string());
                failures += 1;
                if first_error.is_none() {
                    first_error.clone_from(&run.error);
                }
                repositories::add_log(
                    conn,
                    &now,
                    Some(scan_id),
                    "connector",
                    &format!("discover {}", source.name),
                    run.status.as_str(),
                    run.error.as_deref(),
                )?;
                app.out
                    .warn(format!("source `{}` failed: {error}", source.name));
            }
        }
        run.duration_ms = started.elapsed().as_millis() as u64;
        ranges.push((start, staged.len()));
        runs.push(run);
    }

    // Relationships are resolved once every source has been discovered, so a
    // manifest in a repository can be attached to the live Secret it references.
    let (dependencies, unresolved) = resolve_links(scan_id, &staged, links);
    repositories::store_dependencies(conn, &dependencies)?;
    if unresolved > 0 {
        app.out.debug(format!(
            "{unresolved} workload references could not be matched to a discovered secret"
        ));
    }
    for (run, (start, end)) in runs.iter_mut().zip(&ranges) {
        let keys: BTreeSet<&str> = staged[*start..*end]
            .iter()
            .map(|occurrence| occurrence.occurrence.occ_key.as_str())
            .collect();
        run.dependencies = dependencies
            .iter()
            .filter(|dependency| keys.contains(dependency.occ_key.as_str()))
            .count();
        repositories::insert_source_run(conn, run)?;
    }

    let credential_count = staged
        .iter()
        .map(|occurrence| occurrence.credential.id.clone())
        .collect::<BTreeSet<_>>()
        .len();
    let new_credentials = staged
        .iter()
        .filter(|occurrence| !known.contains(&occurrence.credential.id))
        .map(|occurrence| occurrence.credential.id.clone())
        .collect::<BTreeSet<_>>()
        .len();
    let status = if failures == sources.len() {
        ScanStatus::Failed
    } else if failures > 0 || partial {
        ScanStatus::Partial
    } else {
        ScanStatus::Completed
    };
    repositories::finish_scan(
        conn,
        scan_id,
        status,
        staged.len(),
        credential_count,
        first_error.as_deref(),
        &Utc::now(),
    )?;
    repositories::add_log(
        conn,
        &Utc::now(),
        Some(scan_id),
        "scan",
        "finish",
        status.as_str(),
        Some(&format!(
            "{} occurrences, {} credentials, {} dependencies",
            staged.len(),
            credential_count,
            dependencies.len()
        )),
    )?;
    let scan = repositories::require_scan(conn, scan_id)?;

    let mut report = ScanReport {
        scan: scan.clone(),
        runs,
        credential_count,
        duplicate_count: 0,
        new_credentials,
        stale_credentials,
        key_created,
        audit: None,
        findings: Vec::new(),
        views: Vec::new(),
        exit_code: exit_code::SUCCESS,
    };
    if status == ScanStatus::Failed {
        report.exit_code = exit_code::ERROR;
        return Ok(report);
    }
    if opts.audit {
        let outcome = run_audit(conn, &policy, &scan, Utc::now())?;
        report.duplicate_count = outcome
            .views
            .iter()
            .filter(|view| view.is_duplicate())
            .count();
        report.exit_code = exit_code(status, Some(&outcome.audit), opts.fail_on);
        report.audit = Some(outcome.audit);
        report.findings = outcome.findings;
        report.views = outcome.views;
    } else {
        let views = views_for_scan(conn, scan_id, &policy.policy.rotation_policy, Utc::now())?.0;
        report.duplicate_count = views.iter().filter(|view| view.is_duplicate()).count();
        report.exit_code = exit_code(status, None, opts.fail_on);
    }
    Ok(report)
}

/// Process exit code for a scan: an incomplete scan wins over violations.
pub fn exit_code(status: ScanStatus, audit: Option<&Audit>, fail_on: Severity) -> u8 {
    match status {
        ScanStatus::Partial => exit_code::PARTIAL,
        ScanStatus::Failed => exit_code::ERROR,
        _ => match audit {
            Some(audit)
                if Severity::ALL.iter().any(|severity| {
                    audit.count(*severity) > 0 && risk_engine::exceeds(*severity, fail_on)
                }) =>
            {
                exit_code::VIOLATIONS
            }
            _ => exit_code::SUCCESS,
        },
    }
}

/// Attach each emitted relationship to the occurrences it targets.
fn resolve_links(
    scan_id: i64,
    staged: &[NewOccurrence],
    links: Vec<Link>,
) -> (Vec<CredentialDependency>, usize) {
    let mut by_resource: HashMap<(&str, &str), Vec<&NewOccurrence>> = HashMap::new();
    let mut by_file: HashMap<&str, Vec<&NewOccurrence>> = HashMap::new();
    for occurrence in staged {
        let current = &occurrence.occurrence;
        by_resource
            .entry((current.provider.as_str(), current.resource_id.as_str()))
            .or_default()
            .push(occurrence);
        if current.provider == "filesystem" {
            by_file
                .entry(current.resource_id.as_str())
                .or_default()
                .push(occurrence);
        }
    }
    let matches_field = |occurrence: &&NewOccurrence, field: &Option<String>| {
        field
            .as_deref()
            .map(|field| occurrence.occurrence.field.as_deref() == Some(field))
            .unwrap_or(true)
    };
    let mut seen: HashSet<(String, String, String, String)> = HashSet::new();
    let mut dependencies = Vec::new();
    let mut unresolved = 0;
    for link in links {
        let candidates: Vec<&NewOccurrence> = match &link.target {
            LinkTarget::Resource {
                provider,
                resource_id,
                field,
            } => by_resource
                .get(&(provider.as_str(), resource_id.as_str()))
                .map(|entries| {
                    entries
                        .iter()
                        .filter(|entry| matches_field(entry, field))
                        .copied()
                        .collect()
                })
                .unwrap_or_default(),
            LinkTarget::File { resource_id, field } => by_file
                .get(resource_id.as_str())
                .map(|entries| {
                    entries
                        .iter()
                        .filter(|entry| matches_field(entry, field))
                        .copied()
                        .collect()
                })
                .unwrap_or_default(),
        };
        if candidates.is_empty() {
            unresolved += 1;
            continue;
        }
        for candidate in candidates {
            let key = (
                candidate.credential.id.clone(),
                candidate.occurrence.occ_key.clone(),
                link.dependency.kind.clone(),
                link.dependency.name.clone(),
            );
            if seen.insert(key) {
                dependencies.push(CredentialDependency {
                    scan_id,
                    credential_id: candidate.credential.id.clone(),
                    occ_key: candidate.occurrence.occ_key.clone(),
                    dependency: link.dependency.clone(),
                });
            }
        }
    }
    (dependencies, unresolved)
}

/// Evaluate a policy against a stored snapshot and record the result as an audit.
pub fn run_audit(
    conn: &Connection,
    policy: &Loaded,
    scan: &Scan,
    now: DateTime<Utc>,
) -> Result<AuditOutcome> {
    let occurrences = repositories::occurrences_for_scan(conn, scan.id)?;
    let credentials = repositories::credentials_for_scan(conn, scan.id)?;
    let dependencies = repositories::dependencies_for_scan(conn, scan.id)?;
    let mut views = build_views(
        &credentials,
        occurrences,
        &dependencies,
        &policy.policy.rotation_policy,
        now,
    );
    let mut findings = risk_engine::evaluate(&policy.policy, &policy.sha256, &views, now);
    let mut audit = Audit {
        id: 0,
        scan_id: scan.id,
        policy_path: policy.path.clone(),
        policy_sha256: policy.sha256.clone(),
        created_at: now,
        occurrences_evaluated: views.iter().map(|view| view.occurrences.len()).sum(),
        credentials_evaluated: views.len(),
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
    };
    for finding in &findings {
        let counter = match finding.severity {
            Severity::Critical => &mut audit.critical,
            Severity::High => &mut audit.high,
            Severity::Medium => &mut audit.medium,
            Severity::Low => &mut audit.low,
            Severity::Info => &mut audit.info,
        };
        *counter += 1;
    }
    audit.id = repositories::create_audit(conn, &audit)?;
    for finding in &mut findings {
        finding.audit_id = audit.id;
    }
    repositories::insert_findings(conn, audit.id, &findings)?;
    repositories::add_log(
        conn,
        &now,
        Some(scan.id),
        "audit",
        "evaluate",
        "ok",
        Some(&format!(
            "policy {}: {} findings",
            policy.path,
            findings.len()
        )),
    )?;
    risk_engine::apply_risk(&mut views, &findings);
    Ok(AuditOutcome {
        audit,
        findings,
        views,
    })
}

/// Credential views of a snapshot with the risk from its latest audit.
pub fn views_for_scan(
    conn: &Connection,
    scan_id: i64,
    rotation: &RotationPolicy,
    now: DateTime<Utc>,
) -> Result<(Vec<CredentialView>, Option<Audit>)> {
    let occurrences = repositories::occurrences_for_scan(conn, scan_id)?;
    let credentials = repositories::credentials_for_scan(conn, scan_id)?;
    let dependencies = repositories::dependencies_for_scan(conn, scan_id)?;
    let mut views = build_views(&credentials, occurrences, &dependencies, rotation, now);
    let audit = repositories::latest_audit(conn, scan_id)?;
    if let Some(audit) = &audit {
        let findings = repositories::findings_for_audit(conn, audit.id)?;
        risk_engine::apply_risk(&mut views, &findings);
    }
    Ok((views, audit))
}
