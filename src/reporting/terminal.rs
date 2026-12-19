//! Terminal reports: tables and summaries. No function here ever receives a
//! secret value; only inventory metadata.

use std::io::IsTerminal;

use comfy_table::{presets, Cell, Color as CellColor, ContentArrangement, Table};
use console::Color;

use crate::history::DiffReport;
use crate::models::common::storage_kinds;
use crate::models::{
    Audit, CredentialDependency, CredentialView, Evidence, Finding, Occurrence, SourceRun,
};
use crate::output::colors;

/// Whether tables may use Unicode borders: only on a terminal.
pub fn interactive() -> bool {
    std::io::stdout().is_terminal()
}

fn table_color(color: Color) -> Option<CellColor> {
    if !console::colors_enabled() {
        return None;
    }
    Some(match color {
        Color::Red => CellColor::Red,
        Color::Green => CellColor::Green,
        Color::Yellow => CellColor::Yellow,
        Color::Blue => CellColor::Blue,
        Color::Magenta => CellColor::Magenta,
        Color::Cyan => CellColor::Cyan,
        _ => CellColor::DarkGrey,
    })
}

pub fn new_table(headers: &[&str]) -> Table {
    let mut table = Table::new();
    if interactive() {
        table.load_preset(presets::UTF8_FULL);
    } else {
        table.load_preset(presets::ASCII_FULL_CONDENSED);
    }
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(
        headers
            .iter()
            .map(|header| Cell::new(*header).fg(CellColor::DarkGrey)),
    );
    table
}

pub fn cell(text: impl std::fmt::Display, color: Option<Color>) -> Cell {
    let cell = Cell::new(text.to_string());
    match color.and_then(table_color) {
        Some(color) => cell.fg(color),
        None => cell,
    }
}

fn or_none(value: Option<&str>) -> String {
    value.map(str::to_string).unwrap_or_else(|| "-".to_string())
}

fn truncate(text: &str, length: usize) -> String {
    if text.chars().count() <= length {
        return text.to_string();
    }
    let kept: String = text.chars().take(length.saturating_sub(1)).collect();
    format!("{kept}…")
}

/// One row per logical credential.
pub fn credentials_table(views: &[CredentialView]) -> Table {
    let mut table = new_table(&[
        "ID", "TYPE", "ENV", "OWNER", "COPIES", "SOURCES", "VALIDITY", "ROTATION", "RISK",
    ]);
    for view in views {
        let all_placeholders = view
            .occurrences
            .iter()
            .all(|occurrence| occurrence.is_placeholder);
        let credential_type = if all_placeholders {
            format!("{} (placeholder)", view.credential.credential_type)
        } else {
            view.credential.credential_type.to_string()
        };
        let environment = if view.environments.len() > 1 {
            format!(
                "{} +{}",
                view.primary_environment,
                view.environments.len() - 1
            )
        } else {
            view.primary_environment.to_string()
        };
        let owner = match (&view.owner, view.owner_status) {
            (Some(owner), _) => truncate(owner, 22),
            (None, crate::models::OwnerStatus::Conflicting) => "conflicting".to_string(),
            _ => "-".to_string(),
        };
        let sources = view.providers.join("+");
        table.add_row(vec![
            cell(&view.credential.id, None),
            cell(credential_type, None),
            cell(
                environment,
                Some(colors::environment(&view.primary_environment)),
            ),
            cell(owner, None),
            cell(view.occurrence_count, None),
            cell(sources, None),
            cell(view.validity, Some(colors::validity(&view.validity))),
            cell(
                view.rotation_status,
                match view.rotation_status {
                    crate::models::RotationStatus::Overdue => Some(Color::Red),
                    crate::models::RotationStatus::DueSoon => Some(Color::Yellow),
                    _ => None,
                },
            ),
            cell(
                match view.risk.level {
                    crate::models::RiskLevel::None => "-".to_string(),
                    _ => format!("{} ({})", view.risk.level, view.risk.score),
                },
                Some(colors::severity(&severity_like(view.risk.level))),
            ),
        ]);
    }
    table
}

fn severity_like(level: crate::models::RiskLevel) -> crate::models::Severity {
    use crate::models::{RiskLevel, Severity};
    match level {
        RiskLevel::Critical => Severity::Critical,
        RiskLevel::High => Severity::High,
        RiskLevel::Medium => Severity::Medium,
        RiskLevel::Low => Severity::Low,
        RiskLevel::None => Severity::Info,
    }
}

/// Every copy of one credential, with the workloads attached to it.
pub fn occurrences_table(
    occurrences: &[Occurrence],
    dependencies: &[CredentialDependency],
) -> Table {
    let mut table = new_table(&[
        "LOCATION", "FIELD", "PROVIDER", "STORAGE", "ENV", "OWNER", "VALIDITY", "ROTATION",
        "USED BY",
    ]);
    for occurrence in occurrences {
        let consumers: Vec<String> = dependencies
            .iter()
            .filter(|dependency| dependency.occ_key == occurrence.occ_key)
            .map(|dependency| dependency.dependency.name.clone())
            .take(3)
            .collect();
        table.add_row(vec![
            cell(&occurrence.location, None),
            cell(or_none(occurrence.field.as_deref()), None),
            cell(&occurrence.provider, None),
            cell(
                if occurrence.is_placeholder {
                    format!("{} (placeholder)", occurrence.storage_kind)
                } else {
                    occurrence.storage_kind.clone()
                },
                None,
            ),
            cell(
                occurrence.environment,
                Some(colors::environment(&occurrence.environment)),
            ),
            cell(or_none(occurrence.owner.as_deref()), None),
            cell(
                if occurrence.validity_basis == crate::models::ValidityBasis::Verified {
                    format!("{} (verified)", occurrence.validity)
                } else {
                    occurrence.validity.to_string()
                },
                Some(colors::validity(&occurrence.validity)),
            ),
            cell(occurrence.rotation_status, None),
            cell(consumers.join(", "), None),
        ]);
    }
    table
}

/// Provenance of each attribute of an occurrence.
pub fn evidence_table(evidence: &[Evidence]) -> Table {
    let mut table = new_table(&[
        "ATTRIBUTE",
        "SOURCE",
        "METHOD",
        "CONFIDENCE",
        "OBSERVED",
        "LIMITATIONS",
    ]);
    for item in evidence {
        table.add_row(vec![
            cell(&item.attribute, None),
            cell(&item.source, None),
            cell(&item.method, None),
            cell(item.confidence, None),
            cell(crate::models::common::ts(&item.observed_at), None),
            cell(item.limitations.join(" | "), None),
        ]);
    }
    table
}

pub fn findings_table(findings: &[Finding], verbose: bool) -> Table {
    let mut table = new_table(&["SEVERITY", "RULE", "ENV", "CREDENTIAL", "EXPLANATION"]);
    for finding in findings {
        table.add_row(vec![
            cell(finding.severity, Some(colors::severity(&finding.severity))),
            cell(format!("{} {}", finding.rule_id, finding.rule_name), None),
            cell(
                finding.environment,
                Some(colors::environment(&finding.environment)),
            ),
            cell(&finding.credential_id, None),
            cell(
                if verbose {
                    format!("{}\n  → {}", finding.explanation, finding.recommendation)
                } else {
                    truncate(&finding.explanation, 100)
                },
                None,
            ),
        ]);
    }
    table
}

pub fn severity_line(audit: &Audit) -> String {
    let parts: Vec<String> = crate::models::Severity::ALL
        .iter()
        .map(|severity| {
            let count = audit.count(*severity);
            format!(
                "{} {severity}",
                if console::colors_enabled() {
                    console::style(count).fg(colors::severity(severity))
                } else {
                    console::style(count)
                }
            )
        })
        .collect();
    format!("{} findings: {}", audit.total(), parts.join(", "))
}

pub fn runs_table(runs: &[SourceRun]) -> Table {
    let mut table = new_table(&[
        "SOURCE",
        "PROVIDER",
        "STATUS",
        "OCCURRENCES",
        "DEPENDENCIES",
        "TIME",
        "NOTES",
    ]);
    for run in runs {
        table.add_row(vec![
            cell(&run.source_name, None),
            cell(&run.provider, None),
            cell(
                run.status,
                match run.status {
                    crate::models::SourceRunStatus::Success => Some(Color::Green),
                    _ => Some(Color::Red),
                },
            ),
            cell(run.occurrences, None),
            cell(run.dependencies, None),
            cell(format!("{} ms", run.duration_ms), None),
            cell(
                if run.notes.is_empty() {
                    "-".to_string()
                } else {
                    run.notes.len().to_string()
                },
                None,
            ),
        ]);
    }
    table
}

/// Key/value block used for `inspect`, `sources show` and `policy validate`.
pub fn key_value(pairs: &[(&str, String)]) -> String {
    let width = pairs
        .iter()
        .map(|(key, _)| key.chars().count())
        .max()
        .unwrap_or(0);
    pairs
        .iter()
        .map(|(key, value)| format!("{key:width$}  {value}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn change_rows(changes: &[crate::history::AttributeChange]) -> Vec<Vec<Cell>> {
    changes
        .iter()
        .map(|change| {
            vec![
                cell(&change.credential_id, None),
                cell(&change.attribute, None),
                cell(&change.before, None),
                cell(&change.after, Some(Color::Yellow)),
                cell(truncate(&change.locations.join(", "), 80), None),
            ]
        })
        .collect()
}

/// Text report of a snapshot comparison.
pub fn diff_report(report: &DiffReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Comparing scan {} ({}) with scan {} ({})\n",
        report.from.id,
        crate::models::common::ts(&report.from.started_at),
        report.to.id,
        crate::models::common::ts(&report.to.started_at)
    ));
    for note in &report.notes {
        out.push_str(&format!("note: {note}\n"));
    }
    let section = |title: String, table: Table| {
        let mut text = format!("\n{title}\n");
        if table.row_count() == 0 {
            text.push_str("  none\n");
        } else {
            text.push_str(&table.to_string());
            text.push('\n');
        }
        text
    };

    let mut added = new_table(&["ADDED LOCATION", "FIELD", "PROVIDER", "ENV", "TYPE"]);
    for occurrence in &report.added {
        added.add_row(vec![
            cell(&occurrence.location, Some(Color::Green)),
            cell(or_none(occurrence.field.as_deref()), None),
            cell(&occurrence.provider, None),
            cell(occurrence.environment, None),
            cell(occurrence.credential_type, None),
        ]);
    }
    out.push_str(&section(
        format!("Added occurrences ({})", report.added.len()),
        added,
    ));

    let mut removed = new_table(&["REMOVED LOCATION", "FIELD", "PROVIDER", "ENV", "TYPE"]);
    for occurrence in &report.removed {
        removed.add_row(vec![
            cell(&occurrence.location, Some(Color::Red)),
            cell(or_none(occurrence.field.as_deref()), None),
            cell(&occurrence.provider, None),
            cell(occurrence.environment, None),
            cell(occurrence.credential_type, None),
        ]);
    }
    out.push_str(&section(
        format!("Removed occurrences ({})", report.removed.len()),
        removed,
    ));

    out.push_str(&format!(
        "\nCredentials: {} new, {} no longer present\n",
        report.new_credentials.len(),
        report.vanished_credentials.len()
    ));
    for id in &report.new_credentials {
        out.push_str(&format!("  + {id}\n"));
    }
    for id in &report.vanished_credentials {
        out.push_str(&format!("  - {id}\n"));
    }

    let mut duplicates = new_table(&[
        "CREDENTIAL",
        "TYPE",
        "BEFORE",
        "AFTER",
        "ENVIRONMENTS",
        "NEW LOCATIONS",
    ]);
    for change in &report.new_duplicates {
        duplicates.add_row(vec![
            cell(&change.credential_id, None),
            cell(&change.credential_type, None),
            cell(change.before, None),
            cell(change.after, Some(Color::Red)),
            cell(
                if change.cross_environment {
                    format!("{} (cross-environment)", change.environments.join(", "))
                } else {
                    change.environments.join(", ")
                },
                None,
            ),
            cell(truncate(&change.added_locations.join(", "), 80), None),
        ]);
    }
    out.push_str(&section(
        format!("New duplicates ({})", report.new_duplicates.len()),
        duplicates,
    ));

    let mut attributes = new_table(&["CREDENTIAL", "ATTRIBUTE", "BEFORE", "AFTER", "LOCATIONS"]);
    for row in change_rows(&report.attribute_changes) {
        attributes.add_row(row);
    }
    out.push_str(&section(
        format!("Attribute changes ({})", report.attribute_changes.len()),
        attributes,
    ));

    let mut storage = new_table(&["CREDENTIAL", "CHANGE", "BEFORE", "AFTER", "LOCATION"]);
    for row in change_rows(&report.storage_changes) {
        storage.add_row(row);
    }
    out.push_str(&section(
        format!(
            "Approved-storage changes ({})",
            report.storage_changes.len()
        ),
        storage,
    ));

    out.push_str(&section(
        format!("New policy violations ({})", report.new_findings.len()),
        findings_table(&report.new_findings, false),
    ));
    out.push_str(&section(
        format!(
            "Resolved policy violations ({})",
            report.resolved_findings.len()
        ),
        findings_table(&report.resolved_findings, false),
    ));
    out
}

/// One line per storage kind with its description.
pub fn storage_kinds_lines() -> String {
    storage_kinds::ALL
        .iter()
        .map(|(name, description)| format!("{name:28} {description}"))
        .collect::<Vec<_>>()
        .join("\n")
}
