//! Console output helpers.
//!
//! Results go to stdout so they can be piped; warnings, hints and debug traces go
//! to stderr. Nothing in this module is ever given a secret value.

use std::io::Write;

use console::style;

#[derive(Clone, Copy, Debug)]
pub struct Output {
    pub quiet: bool,
    pub verbose: u8,
}

impl Output {
    pub fn new(quiet: bool, verbose: u8, no_color: bool) -> Self {
        if no_color || std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()) {
            console::set_colors_enabled(false);
        }
        Output { quiet, verbose }
    }

    /// Normal result output on stdout.
    pub fn print(&self, message: impl std::fmt::Display) {
        println!("{message}");
    }

    /// Status line on stderr, suppressed by `--quiet`.
    pub fn info(&self, message: impl std::fmt::Display) {
        if !self.quiet {
            eprintln!("{message}");
        }
    }

    /// Warning on stderr, always shown.
    pub fn warn(&self, message: impl std::fmt::Display) {
        eprintln!("{} {message}", style("warning:").yellow());
    }

    /// Error context on stderr, always shown.
    pub fn error(&self, message: impl std::fmt::Display) {
        eprintln!("{} {message}", style("error:").red().bold());
    }

    /// Detailed trace, enabled by `-v`.
    pub fn debug(&self, message: impl std::fmt::Display) {
        if self.verbose >= 1 {
            eprintln!("{} {message}", style("debug:").dim());
        }
    }

    /// Very verbose trace, enabled by `-vv`.
    pub fn trace(&self, message: impl std::fmt::Display) {
        if self.verbose >= 2 {
            eprintln!("{} {message}", style("trace:").dim());
        }
    }

    /// Write raw text (tables, JSON, DOT) to stdout.
    pub fn emit(&self, text: &str) {
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(text.as_bytes());
        let _ = stdout.write_all(b"\n");
        let _ = stdout.flush();
    }
}

/// Colors used consistently across terminal reports.
pub mod colors {
    use console::Color;

    use crate::models::{Environment, Validity};

    pub fn severity(severity: &crate::models::Severity) -> Color {
        use crate::models::Severity;
        match severity {
            Severity::Critical => Color::Red,
            Severity::High => Color::Red,
            Severity::Medium => Color::Yellow,
            Severity::Low => Color::Blue,
            Severity::Info => Color::Cyan,
        }
    }

    pub fn environment(environment: &Environment) -> Color {
        match environment {
            Environment::Production => Color::Red,
            Environment::Staging => Color::Yellow,
            Environment::Shared => Color::Magenta,
            Environment::Testing | Environment::Development => Color::Blue,
            // Mid grey; console has no dedicated "dim" colour.
            Environment::Unknown => Color::Color256(245),
        }
    }

    pub fn validity(validity: &Validity) -> Color {
        match validity {
            Validity::Valid => Color::Green,
            Validity::Invalid | Validity::Expired => Color::Red,
            Validity::Unknown | Validity::Unsupported => Color::Color256(245),
        }
    }
}
