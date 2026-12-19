//! Filesystem connector.
//!
//! Scans a directory tree for credentials in dotenv files, structured
//! configuration (YAML, JSON, TOML, INI), Terraform state, Kubernetes manifests,
//! key files and free text. Values are read only to compute fingerprints: SSI
//! stores locations, never the content.
//!
//! Directories such as `.git`, `node_modules` and `target` are skipped,
//! symlinks are not followed, files above a size limit are not read and
//! user-provided glob exclusions are honoured.

pub mod manifest;
pub mod terraform;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use globset::{GlobBuilder, GlobMatcher};
use serde_json::Value;
use walkdir::{DirEntry, WalkDir};
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::core::detection::classifier::{is_documented_example, jwt_claims};
use crate::core::detection::{classify_leaf, walk_json, Classified, Detector, Format};
use crate::error::{Error, Result};
use crate::models::common::parse_ts;
use crate::models::common::storage_kinds::{
    ANSIBLE_VAULT, CONFIG_FILE, DOCUMENT, DOTENV_FILE, KEYSTORE_FILE, PRIVATE_KEY_FILE,
    SOURCE_CODE, TERRAFORM_STATE,
};
use crate::models::common::{Confidence, CredentialType, OccurrenceKind};
use crate::models::{Evidence, Link, RawOccurrence, Source};
use crate::util::{normalize_lexical, relative_slashes, sha256_hex};

/// Largest file read by default.
pub const DEFAULT_MAX_FILE_SIZE: u64 = 2 * 1024 * 1024;

/// Upper bound on files inspected per scan.
const MAX_FILES: usize = 200_000;

/// Directories never descended into (lowercase names).
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    "out",
    ".venv",
    "venv",
    "__pycache__",
    ".terraform",
    ".idea",
    ".vscode",
    ".next",
    ".cache",
    "coverage",
    ".pytest_cache",
    "bower_components",
    ".tox",
    ".mypy_cache",
    ".ruff_cache",
    ".serverless",
    ".gradle",
    "cmake-build-debug",
];

const CODE_EXTENSIONS: &[&str] = &[
    "sh", "bash", "zsh", "fish", "ps1", "psm1", "py", "rb", "js", "jsx", "ts", "tsx", "go", "java",
    "kt", "k", "php", "c", "h", "cpp", "hpp", "cs", "swift", "rs", "tf", "tfvars", "hcl", "groovy",
    "sql", "pl", "lua", "mk", "bazel", "bzl", "cmake", "gradle",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileKind {
    Dotenv,
    TerraformState,
    Structured(Format),
    KeyFile,
    Keystore,
    Netrc,
    Pgpass,
    Text,
}

/// What a file is, derived from its (lowercase) name.
fn classify_file(name: &str) -> FileKind {
    let extension = Path::new(name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("");
    if name.ends_with(".tfstate") || name.ends_with(".tfstate.json") {
        return FileKind::TerraformState;
    }
    if name == ".env"
        || name == ".envrc"
        || name == "env"
        || name.starts_with(".env.")
        || name.starts_with(".envrc.")
        || name.ends_with(".env")
    {
        return FileKind::Dotenv;
    }
    if matches!(extension, "pem" | "key" | "ppk" | "p8")
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        return FileKind::KeyFile;
    }
    if matches!(extension, "p12" | "pfx" | "jks" | "keystore" | "kdbx") {
        return FileKind::Keystore;
    }
    if name == ".netrc" || name == "_netrc" {
        return FileKind::Netrc;
    }
    if name == ".pgpass" {
        return FileKind::Pgpass;
    }
    if let Some(format) = Format::for_extension(extension) {
        return FileKind::Structured(format);
    }
    if name == ".npmrc" || name == ".pypirc" || name.ends_with(".npmrc") {
        return FileKind::Structured(Format::Ini);
    }
    FileKind::Text
}

/// Template files are recorded but flagged: their values are examples.
fn is_template(name: &str) -> bool {
    [
        ".example",
        ".sample",
        ".template",
        ".tmpl",
        ".dist",
        ".stub",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
        || name.contains(".example.")
        || name.contains(".sample.")
}

/// Context of the file currently being processed.
pub(crate) struct FileContext<'a> {
    /// Path relative to the scan root, forward slashes.
    pub relative: &'a str,
    /// Lowercase file name.
    pub name: &'a str,
    pub in_git: bool,
    pub template: bool,
    pub now: DateTime<Utc>,
}

impl FileContext<'_> {
    /// Turn a classified value into an occurrence of this file.
    pub(crate) fn raw(
        &self,
        classified: Classified,
        storage_kind: &str,
        resource_type: &str,
        line: Option<u32>,
    ) -> RawOccurrence {
        let method = classified.method;
        let mut metadata = classified.metadata.clone();
        if let Some(line) = line {
            metadata.insert("line".to_string(), line.to_string());
        }
        let expires_at = metadata
            .remove("jwt_exp")
            .and_then(|value| parse_ts(&value));
        let created_at = metadata
            .remove("jwt_iat")
            .and_then(|value| parse_ts(&value));
        let mut tags = BTreeMap::new();
        if self.in_git {
            tags.insert("in_git".to_string(), "true".to_string());
        }
        if self.template {
            tags.insert("template_file".to_string(), "true".to_string());
        }
        let limitation = if self.template {
            "The file is a template; its values are examples."
        } else if metadata.get("detected_by").map(String::as_str) == Some("generic-assignment") {
            "Generic pattern match in free text; verify manually."
        } else if classified.is_placeholder {
            "Documented example value, not a real credential."
        } else if method == "file-type" {
            "Inferred from the file type; the value was not fingerprinted."
        } else {
            "Fingerprinted from the plaintext value found in this file."
        };
        let evidence = vec![
            Evidence::new(
                "identity",
                "filesystem",
                classified.confidence,
                format!("file-scan:{method}"),
                self.now,
            )
            .limited(limitation),
            Evidence::new(
                "location",
                "filesystem",
                Confidence::High,
                "file-scan",
                self.now,
            ),
        ];
        let location = match line {
            Some(line) => format!("{}:{line}", self.relative),
            None => self.relative.to_string(),
        };
        RawOccurrence {
            provider: FilesystemConnector::PROVIDER.to_string(),
            storage_kind: storage_kind.to_string(),
            kind: Some(OccurrenceKind::Value),
            resource_type: resource_type.to_string(),
            resource_id: self.relative.to_string(),
            location,
            field: Some(classified.field.clone()).filter(|field| !field.is_empty()),
            secret: Some(classified.secret),
            credential_type: Some(classified.credential_type),
            identity_hint: classified.identity_hint,
            is_placeholder: self.template || classified.is_placeholder,
            tags,
            created_at,
            expires_at,
            metadata,
            evidence,
            ..Default::default()
        }
    }

    /// An occurrence whose value was not (or could not) be read.
    fn unread(
        &self,
        kind: OccurrenceKind,
        storage_kind: &str,
        resource_type: &str,
        credential_type: CredentialType,
        method: &str,
        limitation: &str,
    ) -> RawOccurrence {
        let mut tags = BTreeMap::new();
        if self.in_git {
            tags.insert("in_git".to_string(), "true".to_string());
        }
        RawOccurrence {
            provider: FilesystemConnector::PROVIDER.to_string(),
            storage_kind: storage_kind.to_string(),
            kind: Some(kind),
            resource_type: resource_type.to_string(),
            resource_id: self.relative.to_string(),
            location: self.relative.to_string(),
            credential_type: Some(credential_type),
            tags,
            evidence: vec![
                Evidence::new(
                    "identity",
                    "filesystem",
                    Confidence::High,
                    format!("file-scan:{method}"),
                    self.now,
                )
                .limited(limitation),
                Evidence::new(
                    "location",
                    "filesystem",
                    Confidence::High,
                    "file-scan",
                    self.now,
                ),
            ],
            ..Default::default()
        }
    }
}

/// Where a free-text hit lives.
fn text_storage(name: &str) -> (&'static str, &'static str) {
    let extension = match name.rsplit_once('.') {
        Some((_, extension)) => extension,
        None => name,
    };
    if CODE_EXTENSIONS.contains(&extension)
        || matches!(name, "dockerfile" | "jenkinsfile" | "makefile")
        || name.ends_with(".dockerfile")
    {
        (SOURCE_CODE, "source")
    } else {
        (DOCUMENT, "text")
    }
}

/// Storage kind of a hit found in the raw text of a file that also has a
/// dedicated parser: it belongs to the file's own kind, not to "document".
fn dedicated_storage(kind: FileKind) -> Option<(&'static str, &'static str)> {
    match kind {
        FileKind::Dotenv | FileKind::Netrc | FileKind::Pgpass => Some((DOTENV_FILE, "dotenv")),
        FileKind::Structured(format) => Some((CONFIG_FILE, format.resource_type())),
        FileKind::KeyFile => Some((PRIVATE_KEY_FILE, "key_file")),
        FileKind::TerraformState => Some((TERRAFORM_STATE, "terraform_state")),
        FileKind::Text | FileKind::Keystore => None,
    }
}

fn line_of(text: &str, offset: usize) -> u32 {
    text[..offset].matches('\n').count() as u32 + 1
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|byte| *byte == 0)
}

fn skip_entry(entry: &DirEntry) -> bool {
    if entry.depth() == 0 || !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
    SKIP_DIRS.contains(&name.as_str())
}

/// Apply the built-in rules to raw text. Detections whose value was already
/// classified by a dedicated parser are skipped.
fn scan_content(
    text: &str,
    file: &FileContext,
    ctx: &ScanContext,
    strong_only: bool,
    seen: &[String],
    fallback: Option<(&'static str, &'static str)>,
    out: &mut Vec<RawOccurrence>,
) {
    let detected = if strong_only {
        ctx.detector.scan_strong(text)
    } else {
        ctx.detector.scan(text)
    };
    for found in detected {
        if seen.contains(&sha256_hex(found.secret.as_bytes())) {
            continue;
        }
        let documented = is_documented_example(&found.secret);
        let mut metadata = BTreeMap::new();
        metadata.insert("detected_by".to_string(), found.rule_id.to_string());
        if let Some(key) = &found.key {
            metadata.insert("key".to_string(), key.clone());
        }
        let mut created_at = None;
        let mut expires_at = None;
        if found.rule_id == "jwt" {
            if let Some(claims) = jwt_claims(&found.secret) {
                expires_at = claims.get("jwt_exp").and_then(|value| parse_ts(value));
                created_at = claims.get("jwt_iat").and_then(|value| parse_ts(value));
            }
        }
        let classified = Classified {
            field: found
                .key
                .clone()
                .unwrap_or_else(|| found.rule_id.to_string()),
            secret: found.secret,
            credential_type: found.credential_type,
            identity_hint: None,
            is_placeholder: documented,
            method: "pattern",
            confidence: found.confidence,
            metadata,
        };
        let (storage_kind, resource_type) = fallback.unwrap_or_else(|| text_storage(file.name));
        let mut raw = file.raw(
            classified,
            storage_kind,
            resource_type,
            Some(line_of(text, found.start)),
        );
        raw.created_at = created_at;
        raw.expires_at = expires_at;
        out.push(raw);
    }
}

/// AWS secret keys are identified by the access key id found next to them.
fn attach_key_ids(
    text: &str,
    file: &FileContext,
    detector: &Detector,
    produced: &mut [RawOccurrence],
) {
    let mut key_ids: Option<Vec<String>> = None;
    for occurrence in produced {
        if occurrence.credential_type == Some(CredentialType::AwsSecretKey)
            && occurrence.identity_hint.is_none()
        {
            let key_ids = key_ids.get_or_insert_with(|| detector.aws_key_ids(text));
            if let Some(key_id) = key_ids.first() {
                occurrence.identity_hint = Some(key_id.clone());
                occurrence.metadata.insert(
                    "access_key_id_source".to_string(),
                    file.relative.to_string(),
                );
            }
        }
    }
}

fn scan_dotenv(text: &str, file: &FileContext, ctx: &ScanContext, out: &mut Vec<RawOccurrence>) {
    for line in crate::core::detection::dotenv::parse_dotenv(text) {
        for classified in classify_leaf(&line.key, &line.key, &line.value, ctx.detector, true) {
            out.push(file.raw(classified, DOTENV_FILE, "dotenv", Some(line.line as u32)));
        }
    }
}

fn scan_structured(
    format: Format,
    text: &str,
    file: &FileContext,
    ctx: &ScanContext,
    out: &mut Vec<RawOccurrence>,
    links: &mut Vec<Link>,
    notes: &mut Vec<String>,
) {
    if format == Format::Yaml {
        let (documents, failed) = crate::core::detection::structured::parse_yaml_documents(text);
        if failed > 0 {
            notes.push(format!(
                "{}: {failed} YAML document(s) could not be parsed and were skipped",
                file.relative
            ));
        }
        for document in documents {
            if document.get("kind").and_then(Value::as_str) == Some("Secret") {
                manifest::secret_document(&document, file, ctx, out, notes);
                continue;
            }
            for classified in walk_json("", &document, ctx.detector, false) {
                out.push(file.raw(classified, CONFIG_FILE, "yaml", None));
            }
            manifest::document_links(&document, file, links);
        }
        return;
    }
    match crate::core::detection::structured::parse_text(text, format) {
        Ok(value) => {
            for classified in walk_json("", &value, ctx.detector, false) {
                out.push(file.raw(classified, CONFIG_FILE, format.resource_type(), None));
            }
        }
        Err(error) => notes.push(format!("{}: {error}; file skipped", file.relative)),
    }
}

fn scan_key_file(text: &str, file: &FileContext, ctx: &ScanContext, out: &mut Vec<RawOccurrence>) {
    let before = out.len();
    for found in ctx.detector.scan_strong(text) {
        if found.rule_id != "private-key" {
            continue;
        }
        let header = found.secret.lines().next().unwrap_or("").to_string();
        let mut metadata = BTreeMap::new();
        metadata.insert("detected_by".to_string(), "private-key".to_string());
        if header.contains("ENCRYPTED") {
            metadata.insert("passphrase_protected".to_string(), "true".to_string());
        }
        let algorithm = header
            .trim_start_matches("-----BEGIN ")
            .trim_end_matches(" PRIVATE KEY-----")
            .replace("ENCRYPTED ", "")
            .trim()
            .to_string();
        metadata.insert("key_algorithm".to_string(), algorithm);
        let classified = Classified {
            field: String::new(),
            secret: found.secret,
            credential_type: CredentialType::PrivateKey,
            identity_hint: None,
            is_placeholder: false,
            method: "pattern",
            confidence: Confidence::High,
            metadata,
        };
        out.push(file.raw(
            classified,
            PRIVATE_KEY_FILE,
            "private_key",
            Some(line_of(text, found.start)),
        ));
    }
    if out.len() > before {
        return;
    }
    let trimmed = text.trim();
    // A public certificate is not a credential; anything else that lives in a key file is key material.
    if trimmed.is_empty()
        || trimmed.starts_with("-----BEGIN CERTIFICATE")
        || trimmed.contains("BEGIN PUBLIC KEY")
    {
        return;
    }
    let classified = Classified {
        field: String::new(),
        secret: Zeroizing::new(trimmed.to_string()),
        credential_type: CredentialType::PrivateKey,
        identity_hint: None,
        is_placeholder: false,
        method: "file-type",
        confidence: Confidence::Medium,
        metadata: BTreeMap::new(),
    };
    let mut raw = file.raw(classified, PRIVATE_KEY_FILE, "private_key", None);
    raw.metadata
        .insert("detection".to_string(), "file-type".to_string());
    out.push(raw);
}

fn scan_netrc(text: &str, file: &FileContext, _ctx: &ScanContext, out: &mut Vec<RawOccurrence>) {
    for (index, raw_line) in text.lines().enumerate() {
        let mut tokens = raw_line.split_whitespace().peekable();
        let mut machine = String::new();
        let mut login = None;
        let mut password = None;
        while let Some(token) = tokens.next() {
            match token {
                "machine" => machine = tokens.next().unwrap_or("").to_string(),
                "login" | "account" => login = tokens.next().map(str::to_string),
                "password" => password = tokens.next().map(str::to_string),
                _ => {}
            }
        }
        if let Some(password) = password.filter(|password| !password.is_empty()) {
            let classified = Classified {
                field: format!("machine {machine}"),
                secret: Zeroizing::new(password),
                credential_type: CredentialType::Password,
                identity_hint: login,
                is_placeholder: false,
                method: "key-name",
                confidence: Confidence::High,
                metadata: BTreeMap::new(),
            };
            out.push(file.raw(classified, CONFIG_FILE, "netrc", Some(index as u32 + 1)));
        }
    }
}

/// `.pgpass` lines are `host:port:db:user:password`; `\:` escapes a literal colon.
fn split_pgpass(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for character in line.chars() {
        match (character, escaped) {
            ('\\', false) => escaped = true,
            (':', false) => fields.push(std::mem::take(&mut current)),
            (character, true) => {
                current.push('\\');
                current.push(character);
                escaped = false;
            }
            (character, false) => current.push(character),
        }
    }
    fields.push(current);
    fields
}

fn scan_pgpass(text: &str, file: &FileContext, _ctx: &ScanContext, out: &mut Vec<RawOccurrence>) {
    for (index, raw_line) in text.lines().enumerate() {
        if raw_line.trim().is_empty() || raw_line.starts_with('#') {
            continue;
        }
        let fields = split_pgpass(raw_line);
        if fields.len() < 5 || fields[4].is_empty() {
            continue;
        }
        let classified = Classified {
            field: format!("{}:{}", fields[0], fields[1]),
            secret: Zeroizing::new(fields[4].clone()),
            credential_type: CredentialType::Password,
            identity_hint: Some(fields[3].clone()),
            is_placeholder: false,
            method: "key-name",
            confidence: Confidence::High,
            metadata: BTreeMap::new(),
        };
        out.push(file.raw(classified, CONFIG_FILE, "pgpass", Some(index as u32 + 1)));
    }
}

#[derive(Default)]
struct Stats {
    files: usize,
    excluded: usize,
    too_large: usize,
    binary: usize,
    unreadable: usize,
    with_credentials: usize,
}

pub struct FilesystemConnector {
    source: Source,
    root: PathBuf,
    excludes: Vec<GlobMatcher>,
    max_file_size: u64,
    read_values: bool,
}

impl FilesystemConnector {
    pub const PROVIDER: &'static str = "filesystem";

    pub fn new(source: &Source, config: &AppConfig) -> Result<Self> {
        let path = source.require_str("path")?;
        let root = normalize_lexical(Path::new(&path));
        let mut patterns = config.exclude.clone();
        patterns.extend(source.opt_list("exclude"));
        let mut excludes = Vec::new();
        for pattern in &patterns {
            let glob = GlobBuilder::new(pattern)
                .literal_separator(true)
                .build()
                .map_err(|error| {
                    Error::Config(format!(
                        "source `{}`: invalid exclude pattern `{pattern}`: {error}",
                        source.name
                    ))
                })?;
            excludes.push(glob.compile_matcher());
        }
        let max_file_size = source
            .opt_u64("max_file_size")
            .or(config.max_file_size)
            .unwrap_or(DEFAULT_MAX_FILE_SIZE)
            .clamp(1024, 64 * 1024 * 1024);
        Ok(FilesystemConnector {
            source: source.clone(),
            root,
            excludes,
            max_file_size,
            read_values: source.opt_bool("read_values", true),
        })
    }

    fn is_excluded(&self, relative: &str) -> bool {
        self.excludes
            .iter()
            .any(|matcher| matcher.is_match(relative))
    }

    /// Whether the scan root sits inside a Git working tree.
    fn inside_git_tree(&self) -> bool {
        self.root
            .ancestors()
            .take(64)
            .any(|ancestor| ancestor.join(".git").exists())
    }

    fn scan(&self, ctx: &ScanContext) -> Discovery {
        let mut discovery = Discovery::default();
        let mut occurrences: Vec<RawOccurrence> = Vec::new();
        let mut links: Vec<Link> = Vec::new();
        let mut stats = Stats::default();
        let in_git = self.inside_git_tree();
        let walker = WalkDir::new(&self.root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !skip_entry(entry));

        for entry in walker {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    stats.unreadable += 1;
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Some(relative) = relative_slashes(&self.root, path) else {
                continue;
            };
            if self.is_excluded(&relative) {
                stats.excluded += 1;
                continue;
            }
            stats.files += 1;
            if stats.files > MAX_FILES {
                discovery.partial = true;
                discovery.note(format!(
                    "stopped after {MAX_FILES} files; narrow the source path or add excludes"
                ));
                break;
            }
            let Some(name) = path
                .file_name()
                .map(|name| name.to_string_lossy().to_lowercase())
            else {
                continue;
            };
            let kind = classify_file(&name);
            let file = FileContext {
                relative: &relative,
                name: &name,
                in_git,
                template: is_template(&name),
                now: ctx.now,
            };
            let start = occurrences.len();

            if kind == FileKind::Keystore {
                let format = name.rsplit('.').next().unwrap_or("keystore");
                let mut occurrence = file.unread(
                    OccurrenceKind::Encrypted,
                    KEYSTORE_FILE,
                    "keystore",
                    CredentialType::PrivateKey,
                    "file-type:keystore",
                    "Binary keystore: the bundle was not decrypted, so its keys cannot be correlated with other copies.",
                );
                occurrence
                    .metadata
                    .insert("format".to_string(), format.to_string());
                occurrences.push(occurrence);
                stats.with_credentials += 1;
                continue;
            }

            let metadata = entry.metadata().ok();
            let size = metadata
                .as_ref()
                .map(|metadata| metadata.len())
                .unwrap_or(0);
            if size > self.max_file_size {
                stats.too_large += 1;
                continue;
            }
            // The last change of the file is the most recent time a value in it
            // can have changed; it anchors rotation deadlines when nothing
            // better is known.
            let modified_at = metadata
                .as_ref()
                .and_then(|metadata| metadata.modified().ok())
                .map(DateTime::<Utc>::from);
            let bytes = match std::fs::read(path) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(_) => {
                    stats.unreadable += 1;
                    continue;
                }
            };
            if is_binary(&bytes) {
                stats.binary += 1;
                continue;
            }
            let text = Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());

            if text.trim_start().starts_with("$ANSIBLE_VAULT") {
                occurrences.push(file.unread(
                    OccurrenceKind::Encrypted,
                    ANSIBLE_VAULT,
                    "ansible_vault",
                    CredentialType::AnsibleVaultSecret,
                    "file-type:ansible-vault",
                    "The file is Ansible Vault encrypted: the value was not decrypted, so it cannot be correlated with other copies.",
                ));
                stats.with_credentials += 1;
                continue;
            }

            match kind {
                FileKind::Dotenv => scan_dotenv(&text, &file, ctx, &mut occurrences),
                FileKind::TerraformState => {
                    if let Err(error) =
                        terraform::parse(&text, &file, ctx, &mut occurrences, &mut discovery.notes)
                    {
                        discovery.note(format!("{relative}: {error}"));
                    }
                }
                FileKind::KeyFile => scan_key_file(&text, &file, ctx, &mut occurrences),
                FileKind::Netrc => scan_netrc(&text, &file, ctx, &mut occurrences),
                FileKind::Pgpass => scan_pgpass(&text, &file, ctx, &mut occurrences),
                FileKind::Structured(format) => scan_structured(
                    format,
                    &text,
                    &file,
                    ctx,
                    &mut occurrences,
                    &mut links,
                    &mut discovery.notes,
                ),
                FileKind::Text | FileKind::Keystore => {}
            }

            // Known credential formats in the raw text; dedicated parsers take precedence.
            let seen: Vec<String> = occurrences[start..]
                .iter()
                .filter_map(|occurrence| {
                    occurrence
                        .secret
                        .as_ref()
                        .map(|secret| sha256_hex(secret.as_bytes()))
                })
                .collect();
            scan_content(
                &text,
                &file,
                ctx,
                kind != FileKind::Text,
                &seen,
                dedicated_storage(kind),
                &mut occurrences,
            );
            attach_key_ids(&text, &file, ctx.detector, &mut occurrences[start..]);
            for occurrence in &mut occurrences[start..] {
                occurrence.modified_at = modified_at;
            }

            if !self.read_values && occurrences.len() > start {
                let produced = &occurrences[start..];
                let credential_type = produced
                    .iter()
                    .filter_map(|occurrence| occurrence.credential_type)
                    .max_by_key(|credential_type| credential_type.specificity())
                    .unwrap_or(CredentialType::Unknown);
                let count = produced.len();
                let (storage_kind, resource_type) = (
                    produced[0].storage_kind.clone(),
                    produced[0].resource_type.clone(),
                );
                occurrences.truncate(start);
                occurrences.push(file.unread(
                    OccurrenceKind::Reference,
                    &storage_kind,
                    &resource_type,
                    credential_type,
                    "file-scan:metadata-only",
                    "Secret values were not read (read_values = false); correlation with other copies is unknown.",
                ));
                discovery.note(format!(
                    "{relative}: {count} values were not read (read_values = false)"
                ));
            }
            if occurrences.len() > start {
                stats.with_credentials += 1;
            }
        }

        if stats.excluded > 0 {
            discovery.note(format!(
                "{} files excluded by exclude patterns",
                stats.excluded
            ));
        }
        if stats.too_large > 0 {
            discovery.note(format!(
                "{} files larger than {} bytes were not read",
                stats.too_large, self.max_file_size
            ));
        }
        if stats.binary > 0 {
            discovery.note(format!("{} binary files were not read", stats.binary));
        }
        if stats.unreadable > 0 {
            discovery.note(format!(
                "{} files or directories could not be read",
                stats.unreadable
            ));
            discovery.partial = true;
        }
        discovery.event(
            "scan-directory",
            "ok",
            Some(format!(
                "{} files inspected, {} with credentials, {} occurrences",
                stats.files,
                stats.with_credentials,
                occurrences.len()
            )),
        );
        discovery.occurrences = occurrences;
        discovery.links = links;
        discovery
    }
}

#[async_trait]
impl Connector for FilesystemConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        if !self.root.is_dir() {
            return Err(Error::Config(format!(
                "source `{}`: path {} is not a directory",
                self.source.name,
                self.root.display()
            )));
        }
        Ok(AuthInfo {
            identity: Some(format!("directory {}", self.root.display())),
            notes: Vec::new(),
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let mut discovery = self.scan(ctx);
        discovery.event(
            "scan-duration",
            "ok",
            Some(format!("{} ms", started.elapsed().as_millis())),
        );
        Ok(discovery)
    }
}
