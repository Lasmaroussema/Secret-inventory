//! End-to-end tests of the `ssi` binary.
//!
//! Every test drives the real executable with its own data directory and a
//! generated project full of invented credentials, so the workflow, the exit
//! codes, the configuration file and the security guarantees are checked the
//! way a user would exercise them.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, SystemTime};

use assert_cmd::Command;
use base64::Engine as _;
use serde_json::Value;
use tempfile::TempDir;

/// Secret values planted in the fixture project. None of them is real: they are
/// invented for these tests and must never show up outside the fixture.
const PLANTED: &[&str] = &[
    "S3cret-Prod-Pass-42",
    "local-dev-pass-1",
    "Zx9QmK2LpR7sVb3NcT5wYh8JfD6gA4eH1uSi0oEr",
    "sk_test_Q9w2e5R7t1Y3u4I6o8P0a3s6d9f2g5h8",
    "live_q8W3e6R9t2Y5u8I1o4P7",
    "mail-pass-9173",
    "cache-pass-5521",
    "ghp_Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8",
    "svc-tok-77123456",
    "AKIAQ7X2M9PLW4TRDB8K",
    "tf-api-key-4451",
    "MIIEowIBAAKCAQ8A7xQm2VzL9pRd4",
];

const SHARED_PASSWORD: &str = "S3cret-Prod-Pass-42";

// ------------------------------------------------------------------ harness

struct Workspace {
    _root: TempDir,
    data: PathBuf,
    project: PathBuf,
}

impl Workspace {
    /// An empty workspace with separate data and project directories.
    fn empty() -> Workspace {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        fs::create_dir_all(&project).unwrap();
        Workspace {
            data: root.path().join("data"),
            project,
            _root: root,
        }
    }

    /// A workspace whose project holds the credential fixture.
    fn with_fixture() -> Workspace {
        let workspace = Workspace::empty();
        fixture(&workspace.project);
        workspace
    }

    fn ssi(&self) -> Command {
        let mut command = Command::cargo_bin("ssi").unwrap();
        command
            .env("SSI_DATA_DIR", &self.data)
            .env("NO_COLOR", "1")
            .env_remove("SSI_CONFIG")
            .current_dir(&self.project);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.ssi().args(args).output().expect("ssi starts")
    }

    fn code(&self, args: &[&str]) -> Option<i32> {
        self.run(args).status.code()
    }

    /// Run a command that must succeed and return its stdout.
    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "`ssi {}` should succeed\nstdout: {}\nstderr: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// Run a command that must exit with `code` and return its stdout.
    fn with_code(&self, code: i32, args: &[&str]) -> String {
        let output = self.run(args);
        assert_eq!(
            output.status.code(),
            Some(code),
            "`ssi {}` should exit with {code}\nstdout: {}\nstderr: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        parse_json(&self.ok(args), args)
    }

    /// `init`, `connect`, `scan`: an initialized workspace with one snapshot.
    /// The fixture breaks the default policy, so the scan exits with code 1 and
    /// still prints its JSON summary.
    fn scanned(&self) -> Value {
        self.ok(&["init"]);
        self.ok(&["connect", "filesystem", ".", "--name", "repo"]);
        parse_json(&self.with_code(1, &["scan", "--json"]), &["scan", "--json"])
    }

    fn write(&self, relative: &str, content: &str) {
        write(&self.project, relative, content);
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.project.join(relative)
    }
}

fn parse_json(text: &str, args: &[&str]) -> Value {
    serde_json::from_str(text).unwrap_or_else(|error| {
        panic!(
            "`ssi {}` should print JSON: {error}\n{text}",
            args.join(" ")
        )
    })
}

fn write(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// A small project with credentials in every storage kind SSI recognizes.
fn fixture(root: &Path) {
    fs::create_dir_all(root).unwrap();
    write(
        root,
        ".env",
        "DATABASE_URL=postgres://app:local-dev-pass-1@localhost:5432/app\n\
         AWS_ACCESS_KEY_ID=AKIAQ7X2M9PLW4TRDB8K\n\
         AWS_SECRET_ACCESS_KEY=Zx9QmK2LpR7sVb3NcT5wYh8JfD6gA4eH1uSi0oEr\n\
         STRIPE_API_KEY=sk_test_Q9w2e5R7t1Y3u4I6o8P0a3s6d9f2g5h8\n",
    );
    write(
        root,
        "prod/.env",
        "DB_PASSWORD=S3cret-Prod-Pass-42\nPAYMENT_API_KEY=live_q8W3e6R9t2Y5u8I1o4P7\n",
    );
    write(
        root,
        "config/app.yaml",
        "database:\n  host: db.internal\n  password: \"S3cret-Prod-Pass-42\"\n",
    );
    write(
        root,
        "k8s/deploy.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n  namespace: payments\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n            - name: DB_PASSWORD\n              valueFrom:\n                secretKeyRef:\n                  name: db\n                  key: password\n",
    );
    write(
        root,
        "k8s/secret.yaml",
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\n  namespace: payments\n  labels:\n    environment: production\n    owner: payments-team\ntype: Opaque\nstringData:\n  password: S3cret-Prod-Pass-42\n",
    );
    write(
        root,
        "src/config.py",
        "SMTP_PASSWORD = \"mail-pass-9173\"\nredis_url = \"redis://default:cache-pass-5521@redis:6379\"\n",
    );
    write(
        root,
        "docs/runbook.md",
        "# Runbook\n\nAsk the platform team for the CI token.\nThe old token ghp_Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8 was revoked.\n",
    );
    // Credentials published in provider documentation: examples, not secrets.
    write(
        root,
        "docs/examples.md",
        "The AWS docs use AKIAIOSFODNN7EXAMPLE and wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY as examples.\n",
    );
    write(
        root,
        "README.md",
        "# Example app\n\n```\nDATABASE_URL=postgres://user:<your-password>@localhost:5432/app\nAPI_KEY=changeme\n```\n",
    );
    // Skipped directories and excluded paths are never inventoried.
    write(
        root,
        "node_modules/left-pad/index.js",
        "process.env.AWS_SECRET_ACCESS_KEY = \"Zx9QmK2LpR7sVb3NcT5wYh8JfD6gA4eH1uSi0oEr\";\n",
    );
    write(root, "deploy.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQ8A7xQm2VzL9pRd4\n-----END RSA PRIVATE KEY-----\n");
    write(
        root,
        "terraform.tfstate",
        &format!(
            "{{\"version\":4,\"terraform_version\":\"1.5.0\",\"resources\":[\
             {{\"type\":\"aws_secretsmanager_secret\",\"name\":\"api\",\"instances\":[{{\"attributes\":{{\
             \"name\":\"prod/api\",\"arn\":\"arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/api-AbCdEf\",\
             \"tags\":{{\"environment\":\"production\",\"owner\":\"payments-team\"}}}}}}]}},\
             {{\"type\":\"aws_secretsmanager_secret_version\",\"name\":\"api\",\"instances\":[{{\"attributes\":{{\
             \"secret_id\":\"prod/api\",\"secret_string\":\"{{\\\"api_key\\\":\\\"tf-api-key-4451\\\"}}\"}}}}]}}]}}",
        ),
    );
    // A file last changed long ago exercises rotation tracking.
    let old = fs::OpenOptions::new()
        .write(true)
        .open(root.join("prod/.env"))
        .unwrap();
    let stamp = SystemTime::UNIX_EPOCH + Duration::from_secs(1_736_726_400); // 2025-01-13
    old.set_modified(stamp)
        .expect("file modification time can be set");
}

fn strings_at<'a>(value: &'a Value, path: &[&str]) -> Vec<&'a str> {
    let pointer = format!("/{}", path.join("/"));
    match value.pointer(&pointer) {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn credential_by_type<'a>(document: &'a Value, credential_type: &str) -> &'a Value {
    document["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|credential| credential["credential_type"] == credential_type)
        .unwrap_or_else(|| panic!("no {credential_type} credential in the inventory"))
}

/// The credential that has an occurrence with the given field value.
fn credential_with_occurrence<'a>(document: &'a Value, field: &str, value: &str) -> &'a Value {
    document["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|credential| {
            credential["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .any(|occurrence| occurrence[field] == value)
        })
        .unwrap_or_else(|| panic!("no occurrence with {field} = {value}"))
}

/// Every occurrence of an inventory document, as `(location, storage kind)` pairs.
fn locations(document: &Value) -> Vec<(String, String)> {
    document["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|credential| credential["occurrences"].as_array().unwrap())
        .map(|occurrence| {
            (
                occurrence["location"].as_str().unwrap().to_string(),
                occurrence["storage_kind"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// Sizes and modification times of every file below `root`.
fn tree_state(root: &Path) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    let mut state = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let metadata = entry.metadata().unwrap();
            if metadata.is_dir() {
                pending.push(path);
            } else {
                state.insert(path, (metadata.len(), metadata.modified().unwrap()));
            }
        }
    }
    state
}

// -------------------------------------------------------------- help, errors

#[test]
fn every_command_documents_itself() {
    let workspace = Workspace::empty();
    let commands: &[&[&str]] = &[
        &[],
        &["init"],
        &["connect"],
        &["connect", "filesystem"],
        &["connect", "kubernetes"],
        &["connect", "aws"],
        &["connect", "github"],
        &["connect", "gitlab"],
        &["connect", "vault"],
        &["sources"],
        &["sources", "list"],
        &["sources", "show"],
        &["sources", "test"],
        &["sources", "enable"],
        &["sources", "disable"],
        &["sources", "remove"],
        &["providers"],
        &["scan"],
        &["inventory"],
        &["inventory", "list"],
        &["inventory", "stats"],
        &["inventory", "scans"],
        &["inspect"],
        &["audit"],
        &["diff"],
        &["graph"],
        &["export"],
        &["policy"],
        &["policy", "validate"],
        &["policy", "rules"],
        &["policy", "default"],
        &["key"],
        &["key", "status"],
        &["key", "rotate"],
        &["log"],
        &["completions"],
    ];
    for command in commands {
        let mut args = command.to_vec();
        args.push("--help");
        let output = workspace.run(&args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "`ssi {} --help` exits 0",
            args.join(" ")
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains("Usage: ssi"),
            "`ssi {} --help` prints a usage line",
            args.join(" ")
        );
        assert!(
            stdout.contains("Options:"),
            "`ssi {} --help` prints options",
            args.join(" ")
        );
    }
    let version = workspace.ok(&["--version"]);
    assert!(
        version.starts_with("ssi "),
        "--version prints the program name and version"
    );
}

#[test]
fn usage_errors_exit_with_code_2() {
    let workspace = Workspace::empty();
    assert_eq!(workspace.code(&["no-such-command"]), Some(2));
    assert_eq!(workspace.code(&["scan", "--no-such-flag"]), Some(2));
    assert_eq!(workspace.code(&["connect", "nope"]), Some(2));
    assert_eq!(
        workspace.code(&["connect", "filesystem", "."]),
        Some(2),
        "an uninitialized data directory is an error"
    );
}

#[test]
fn inventory_commands_need_a_database_or_a_scan() {
    let workspace = Workspace::empty();
    let output = workspace.run(&["inventory", "list"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("not initialized"));

    workspace.ok(&["init"]);
    let output = workspace.run(&["inventory", "list"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("run `ssi scan` first"));
}

#[test]
fn init_is_idempotent_and_keeps_the_fingerprint_key() {
    let workspace = Workspace::empty();
    let first = workspace.run(&["init"]);
    assert_eq!(first.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&first.stderr).contains("Generated a new fingerprint key"));
    assert!(String::from_utf8_lossy(&first.stdout).contains("Initialized SSI"));
    let key_file = workspace.data.join("fingerprint.key.json");
    let key = fs::read_to_string(&key_file).unwrap();
    assert!(
        workspace.data.join("ssi.db").is_file(),
        "init creates the database"
    );

    let second = workspace.run(&["init"]);
    assert_eq!(second.status.code(), Some(0));
    let printed = String::from_utf8_lossy(&second.stdout).to_string()
        + &String::from_utf8_lossy(&second.stderr);
    assert!(
        !printed.contains("Generated"),
        "a second init keeps the existing key"
    );
    assert_eq!(
        fs::read_to_string(&key_file).unwrap(),
        key,
        "the fingerprint key is unchanged"
    );

    let status = workspace.ok(&["key", "status"]);
    assert!(status.contains("active key") && status.contains("credentials with other keys"));
}

// -------------------------------------------------------------------- scans

#[test]
fn scan_builds_an_inventory_and_exits_1_on_policy_violations() {
    let workspace = Workspace::with_fixture();
    let summary = workspace.scanned();

    assert_eq!(
        summary["exit_code"], 1,
        "policy violations make the scan exit 1"
    );
    assert_eq!(summary["scan"]["status"], "completed");
    assert!(
        summary["credentials"].as_u64().unwrap() >= 8,
        "every distinct value is a credential"
    );
    assert!(
        summary["duplicates"].as_u64().unwrap() >= 1,
        "the shared password is a duplicate"
    );
    assert!(
        summary["audit"]["critical"].as_u64().unwrap() >= 1,
        "plaintext production credentials are critical"
    );

    let rules: Vec<&str> = summary["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["rule_id"].as_str().unwrap())
        .collect();
    for expected in ["SSI001", "SSI002", "SSI004", "SSI006", "SSI008"] {
        assert!(
            rules.contains(&expected),
            "rule {expected} fires on the fixture"
        );
    }

    let text = workspace.with_code(1, &["scan"]);
    assert!(text.contains("completed") && text.contains("duplicated"));

    // `--fail-on critical` still fails on critical findings; `--no-audit` never does.
    assert_eq!(workspace.code(&["scan", "--fail-on", "critical"]), Some(1));
    let output = workspace.run(&["scan", "--no-audit"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("findings:"));
}

#[test]
fn equal_values_in_several_files_are_one_credential() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    let inventory = workspace.json(&["inventory", "list", "--format", "json"]);
    let password = credential_by_type(&inventory, "password");

    assert_eq!(
        password["occurrence_count"], 3,
        "three files hold the same password"
    );
    assert_eq!(password["identity_basis"], "value");
    let locations: Vec<&str> = password["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|occurrence| occurrence["location"].as_str().unwrap())
        .collect();
    assert!(locations.contains(&"prod/.env:1"));
    assert!(locations.contains(&"config/app.yaml"));
    assert!(locations.contains(&"k8s/secret.yaml#payments/db"));
    assert_eq!(
        password["dependencies"][0]["name"], "Deployment/api",
        "the Kubernetes manifest links the workload"
    );
    assert_eq!(
        password["owner"], "payments-team",
        "labels on the manifest name the owner"
    );
    assert_eq!(password["owner_status"], "confirmed");
    assert_eq!(password["primary_environment"], "production");
    assert_eq!(
        password["rotation_status"], "overdue",
        "the file was last changed over a year ago"
    );
    assert!(password["risk"]["score"].as_u64().unwrap() >= 80);

    let duplicates = workspace.json(&["inventory", "list", "--duplicates", "--format", "json"]);
    assert_eq!(duplicates["credentials"].as_array().unwrap().len(), 1);

    let across = workspace.code(&["inventory", "list", "--cross-environment"]);
    assert_eq!(across, Some(0));
}

#[test]
fn every_storage_kind_of_the_fixture_is_found() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    let inventory = workspace.json(&["inventory", "list", "--format", "json"]);
    let found = locations(&inventory);
    let has = |kind: &str, location: &str| {
        found.iter().any(|(found_location, found_kind)| {
            found_kind == kind && found_location.contains(location)
        })
    };
    assert!(has("dotenv_file", "prod/.env:1"), "{found:?}");
    assert!(has("config_file", "config/app.yaml"));
    assert!(has("kubernetes_manifest", "k8s/secret.yaml"));
    assert!(has("source_code", "src/config.py:1"));
    assert!(has("document", "docs/runbook.md:4"));
    assert!(has("private_key_file", "deploy.pem"));
    assert!(has("terraform_state", "terraform.tfstate"));
    assert!(
        !found
            .iter()
            .any(|(_, location)| location.contains("node_modules")),
        "vendor directories are skipped"
    );
    assert!(
        !found
            .iter()
            .any(|(_, location)| location.contains("README.md")),
        "placeholders are not credentials"
    );
    assert!(
        !found
            .iter()
            .any(|(_, location)| location.contains("docs/examples.md")),
        "documented examples are hidden"
    );

    let terraform = credential_with_occurrence(&inventory, "storage_kind", "terraform_state");
    let state = &terraform["occurrences"].as_array().unwrap()[0];
    assert_eq!(
        state["environment_source"], "tag:environment",
        "tags of the parent secret apply"
    );
    assert_eq!(terraform["owner"], "payments-team");
}

#[test]
fn documented_examples_are_placeholders_and_raise_no_finding() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    let plain = workspace.json(&["inventory", "list", "--format", "json"]);
    let with_placeholders = workspace.json(&[
        "inventory",
        "list",
        "--include-placeholders",
        "--format",
        "json",
    ]);
    let count = |document: &Value| document["credentials"].as_array().unwrap().len();
    assert!(
        with_placeholders["credentials"].as_array().unwrap().len() > count(&plain),
        "placeholder-only credentials are hidden by default"
    );
    let placeholder: &Value = with_placeholders["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|credential| {
            credential["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .any(|occurrence| occurrence["is_placeholder"] == true)
        })
        .expect("the documented example is recorded as a placeholder");
    assert_eq!(
        placeholder["risk"]["score"], 0,
        "placeholders never count as risk"
    );
}

#[test]
fn inventory_filters_select_credentials() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    let production = workspace.json(&[
        "inventory",
        "list",
        "--environment",
        "production",
        "--format",
        "json",
    ]);
    for credential in production["credentials"].as_array().unwrap() {
        assert!(strings_at(credential, &["environments"]).contains(&"production"));
    }
    assert!(production["credentials"].as_array().unwrap().len() >= 2);

    let critical = workspace.json(&[
        "inventory",
        "list",
        "--min-risk",
        "critical",
        "--format",
        "json",
    ]);
    assert!(!critical["credentials"].as_array().unwrap().is_empty());
    for credential in critical["credentials"].as_array().unwrap() {
        assert_eq!(credential["risk"]["level"], "critical");
    }

    let passwords = workspace.json(&[
        "inventory",
        "list",
        "--type",
        "password",
        "--format",
        "json",
    ]);
    assert_eq!(passwords["credentials"].as_array().unwrap().len(), 1);

    let duplicates = workspace.json(&[
        "inventory",
        "list",
        "--finding",
        "duplicate_credential",
        "--format",
        "json",
    ]);
    assert_eq!(duplicates["credentials"].as_array().unwrap().len(), 1);

    let none = workspace.json(&[
        "inventory",
        "list",
        "--environment",
        "development",
        "--format",
        "json",
    ]);
    assert!(none["credentials"].as_array().unwrap().is_empty());

    let csv = workspace.ok(&["inventory", "list", "--format", "csv"]);
    assert!(csv.starts_with("credential_id,credential_type,identity_basis,fingerprint,"));

    let stats = workspace.json(&["inventory", "stats", "--json"]);
    assert!(stats["stats"]["occurrences"].as_u64().unwrap() >= 10);
    assert!(stats["stats"]["by_storage_kind"]["terraform_state"] == 1);
}

#[test]
fn inspect_shows_copies_evidence_and_consumers() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    let inventory = workspace.json(&["inventory", "list", "--format", "json"]);
    let password = credential_by_type(&inventory, "password");
    let id = password["id"].as_str().unwrap();

    let text = workspace.ok(&["inspect", &id[..16]]);
    assert!(
        text.contains("Copies") && text.contains("prod/.env:1") && text.contains("Deployment/api")
    );
    assert!(text.contains("Findings") && text.contains("SSI001"));
    let verbose = workspace.ok(&["inspect", id, "-v"]);
    assert!(
        verbose.contains("rotation") && verbose.contains("Move the credential"),
        "-v adds evidence and recommendations"
    );

    let document = workspace.json(&["inspect", id, "--json"]);
    assert_eq!(document["credential"]["id"], id);
    assert_eq!(document["dependencies"].as_array().unwrap().len(), 1);
    let fingerprint = document["credential"]["fingerprint"].as_str().unwrap();
    assert!(
        fingerprint.ends_with('…') && fingerprint.chars().count() == 13,
        "fingerprints are truncated by default, got {fingerprint}"
    );

    let full = workspace.json(&["inspect", id, "--json", "--unredacted"]);
    let fingerprint = full["credential"]["fingerprint"].as_str().unwrap();
    assert!(fingerprint.starts_with("hmac-sha256:") && fingerprint.len() > 60);

    let ambiguous = workspace.run(&["inspect", "cred"]);
    assert_eq!(ambiguous.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&ambiguous.stderr).contains("matches")
            && String::from_utf8_lossy(&ambiguous.stderr).contains("use more characters")
    );

    let missing = workspace.run(&["inspect", "cred_0000000000000000"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("not found"));
}

// ------------------------------------------------------------------- policy

#[test]
fn audit_exit_code_follows_the_fail_on_threshold_and_the_policy() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    assert_eq!(
        workspace.code(&["audit"]),
        Some(1),
        "critical and high findings fail by default"
    );
    assert_eq!(workspace.code(&["audit", "--fail-on", "low"]), Some(1));
    assert_eq!(workspace.code(&["audit", "--fail-on", "info"]), Some(1));

    // A policy that approves everything and demands nothing outside storage rules.
    let kinds = [
        "dotenv_file",
        "config_file",
        "kubernetes_manifest",
        "source_code",
        "document",
        "private_key_file",
        "keystore_file",
        "ansible_vault",
        "terraform_state",
        "aws_secrets_manager",
        "aws_parameter_store",
        "kubernetes_secret",
        "hashicorp_vault",
        "github_actions_secret",
        "gitlab_ci_variable",
    ]
    .join(", ");
    let mut approved = String::new();
    for environment in [
        "development",
        "testing",
        "staging",
        "production",
        "shared",
        "unknown",
    ] {
        approved.push_str(&format!("  {environment}: [{kinds}]\n"));
    }
    workspace.write(
        "relaxed.yaml",
        &format!(
            "api_version: v1\ndescription: Approve everything, require nothing\napproved_storage:\n{approved}\
             rules:\n  all:\n    require_approved_storage: false\n",
        ),
    );
    let relaxed = workspace.json(&[
        "audit",
        "--policy",
        "relaxed.yaml",
        "--fail-on",
        "critical",
        "--json",
    ]);
    assert_eq!(relaxed["exit_code"], 0);
    assert_eq!(relaxed["audit"]["critical"], 0);
    let rules: Vec<&str> = relaxed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["rule_id"].as_str().unwrap())
        .collect();
    assert!(!rules.contains(&"SSI001") && !rules.contains(&"SSI002") && !rules.contains(&"SSI004"));

    // An invalid policy is a configuration error, reported without a stack trace.
    workspace.write(
        "broken.yaml",
        "api_version: v1\nrules:\n  production:\n    unknown_rule: true\n",
    );
    let output = workspace.run(&["policy", "validate", "broken.yaml"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown_rule"));
}

#[test]
fn a_default_policy_can_be_written_and_validated() {
    let workspace = Workspace::with_fixture();
    workspace.ok(&["init"]);
    let text = workspace.ok(&["policy", "default", "--out", "policies/team.yaml"]);
    assert!(text.contains("policies/team.yaml"));
    let validated = workspace.ok(&["policy", "validate", "policies/team.yaml"]);
    assert!(validated.contains("Valid policy") && validated.contains("production"));
    let rules = workspace.ok(&["policy", "rules"]);
    assert!(rules.contains("SSI001") && rules.contains("unapproved_storage"));
}

#[test]
fn sources_can_be_enabled_disabled_and_removed() {
    let workspace = Workspace::with_fixture();
    workspace.ok(&["init"]);
    workspace.ok(&["connect", "filesystem", ".", "--name", "repo"]);
    workspace.ok(&["sources", "test", "repo"]);
    let shown = workspace.ok(&["sources", "show", "repo"]);
    assert!(shown.contains("filesystem") && shown.contains("path"));

    workspace.ok(&["sources", "disable", "repo"]);
    let list = workspace.ok(&["sources", "list"]);
    assert!(list.contains("false"), "the source is shown as disabled");
    let output = workspace.run(&["scan"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "nothing enabled is a configuration error"
    );

    workspace.ok(&["sources", "enable", "repo"]);
    assert_eq!(workspace.code(&["scan", "--no-audit"]), Some(0));

    workspace.ok(&["sources", "remove", "repo"]);
    assert!(workspace
        .ok(&["sources", "list"])
        .contains("No sources registered"));
    let output = workspace.run(&["sources", "remove", "repo"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "removing an unknown source fails"
    );
}

// ------------------------------------------------------- history and drift

#[test]
fn diff_reports_what_changed_between_two_snapshots() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    fs::remove_file(workspace.path("docs/runbook.md")).unwrap();
    workspace.write("prod/.env", "DB_PASSWORD=S3cret-Prod-Pass-42\nPAYMENT_API_KEY=live_q8W3e6R9t2Y5u8I1o4P7\nNEW_TOKEN=svc-tok-77123456\n");
    workspace.ok(&["scan", "--no-audit"]);

    let diff = workspace.json(&["diff", "--json"]);
    assert_eq!(diff["comparable"], true);
    assert_eq!(diff["summary"]["added_occurrences"], 1);
    assert_eq!(diff["summary"]["removed_occurrences"], 1);
    assert_eq!(diff["summary"]["new_credentials"], 1);
    assert_eq!(diff["summary"]["vanished_credentials"], 1);
    let added: Vec<&str> = diff["added"]
        .as_array()
        .unwrap()
        .iter()
        .map(|occurrence| occurrence["location"].as_str().unwrap())
        .collect();
    assert_eq!(added, vec!["prod/.env:3"]);
    let removed: Vec<&str> = diff["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|occurrence| occurrence["location"].as_str().unwrap())
        .collect();
    assert_eq!(removed, vec!["docs/runbook.md:4"]);

    let text = workspace.ok(&["diff", "--latest"]);
    assert!(text.contains("Added occurrences (1)") && text.contains("prod/.env:3"));
    assert!(text.contains("Removed occurrences (1)") && text.contains("docs/runbook.md:4"));

    let scans = workspace.json(&["inventory", "scans", "--json"]);
    let scans = scans["scans"].as_array().unwrap();
    assert_eq!(scans.len(), 2);
    assert_eq!(scans[0]["id"], 2, "newest first");
    let explicit = workspace.json(&["diff", "--from", "1", "--to", "2", "--json"]);
    assert_eq!(explicit["summary"]["added_occurrences"], 1);
}

#[test]
fn rotating_the_key_breaks_value_comparison_with_earlier_snapshots() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    let before = workspace.ok(&["key", "status"]);
    let key_before = before
        .lines()
        .find(|line| line.contains("active key"))
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap()
        .to_string();

    let refused = workspace.run(&["key", "rotate"]);
    assert_eq!(refused.status.code(), Some(2), "rotation needs --confirm");

    workspace.ok(&["key", "rotate", "--confirm"]);
    let after = workspace.ok(&["key", "status"]);
    let key_after = after
        .lines()
        .find(|line| line.contains("active key"))
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap()
        .to_string();
    assert_ne!(key_before, key_after);
    let backups: Vec<_> = fs::read_dir(&workspace.data)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .filter(|name| name.starts_with("fingerprint.key.json.bak-"))
        .collect();
    assert_eq!(backups.len(), 1, "the previous key is kept as a backup");

    let summary = parse_json(
        &workspace.with_code(1, &["scan", "--json"]),
        &["scan", "--json"],
    );
    assert!(
        summary["stale_credentials"].as_u64().unwrap() >= 8,
        "earlier credentials use the old key"
    );
    let diff = workspace.json(&["diff", "--json"]);
    assert_eq!(diff["comparable"], false);
    assert!(diff["notes"].as_array().unwrap().iter().any(|note| note
        .as_str()
        .unwrap()
        .contains("different fingerprint keys")));
}

// ------------------------------------------------------------------ exports

#[test]
fn exports_are_well_formed_and_redacted_by_default() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();

    let sarif = workspace.json(&["export", "--format", "sarif"]);
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for result in results {
        assert!(result["ruleId"].as_str().unwrap().starts_with("SSI"));
        assert!(["error", "warning", "note"].contains(&result["level"].as_str().unwrap()));
        assert!(result["message"]["text"].as_str().is_some());
    }
    assert!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len()
            >= 12
    );

    let inventory = workspace.json(&["export", "--format", "json"]);
    assert!(inventory["schema"].as_str().unwrap().starts_with("ssi."));
    for credential in inventory["credentials"].as_array().unwrap() {
        let fingerprint = credential["fingerprint"].as_str().unwrap();
        assert!(
            fingerprint.ends_with('…'),
            "full fingerprints are not exported by default"
        );
    }
    let full = workspace.json(&["export", "--format", "json", "--unredacted"]);
    for credential in full["credentials"].as_array().unwrap() {
        assert!(credential["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("hmac-sha256:"));
    }

    let csv = workspace.ok(&["export", "--format", "csv"]);
    assert!(csv.lines().count() >= 10, "one row per occurrence");
    let findings_csv = workspace.ok(&["export", "--format", "csv", "--what", "findings"]);
    assert!(findings_csv.starts_with("id,rule_id,rule_name,severity,"));

    let dependencies = workspace.json(&["export", "--format", "json", "--what", "dependencies"]);
    assert_eq!(dependencies["dependencies"][0]["name"], "Deployment/api");

    workspace.ok(&["export", "--format", "sarif", "--out", "out.sarif"]);
    let written: Value =
        serde_json::from_str(&fs::read_to_string(workspace.path("out.sarif")).unwrap()).unwrap();
    assert_eq!(written["version"], "2.1.0");
}

#[test]
fn graph_outputs_dot_and_json() {
    let workspace = Workspace::with_fixture();
    workspace.scanned();
    let dot = workspace.ok(&["graph", "--format", "dot"]);
    assert!(
        dot.starts_with("digraph ssi {") && dot.contains("Deployment/api") && dot.contains("->")
    );
    let json = workspace.json(&["graph", "--format", "json"]);
    let nodes = json["nodes"].as_array().unwrap();
    assert!(nodes.iter().any(|node| node["kind"] == "credential"));
    assert!(nodes.iter().any(|node| node["kind"] == "occurrence"));
    assert!(!json["edges"].as_array().unwrap().is_empty());

    // One credential, one environment.
    let inventory = workspace.json(&["inventory", "list", "--format", "json"]);
    let id = credential_by_type(&inventory, "password")["id"]
        .as_str()
        .unwrap()
        .to_string();
    let narrow = workspace.json(&["graph", "--format", "json", "--credential", &id]);
    assert_eq!(
        narrow["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|node| node["kind"] == "credential")
            .count(),
        1
    );

    let none = workspace.run(&["graph", "--environment", "development"]);
    assert_eq!(none.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&none.stderr).contains("no credentials match"));
}

// --------------------------------------------------------------- configuring

#[test]
fn sources_declared_in_ssi_yaml_are_used_without_connect() {
    let workspace = Workspace::with_fixture();
    workspace.write(
        "ssi.yaml",
        "policy: team-policy.yaml\nexclude: [\"docs/**\"]\nsources:\n- provider: filesystem\n  name: repo\n  path: .\n",
    );
    workspace.write(
        "team-policy.yaml",
        "api_version: v1\ndescription: Approve everything, require nothing\napproved_storage:\n  development: []\n  testing: []\n  staging: []\n  production: []\n  shared: []\n  unknown: []\nrules:\n  all:\n    require_approved_storage: false\n",
    );
    workspace.ok(&["init"]);

    let list = workspace.json(&["sources", "list", "--json"]);
    assert_eq!(list["sources"][0]["origin"], "config");
    assert_eq!(list["sources"][0]["name"], "repo");

    // Rotation findings are not policy switches, so only critical findings fail the scan here.
    let summary = workspace.json(&["scan", "--json", "--fail-on", "critical"]);
    assert_eq!(
        summary["audit"]["policy_path"], "team-policy.yaml",
        "the policy from ssi.yaml is used"
    );
    let inventory = workspace.json(&["inventory", "list", "--format", "json"]);
    let locations: Vec<String> = inventory["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|credential| credential["occurrences"].as_array().unwrap())
        .map(|occurrence| occurrence["location"].as_str().unwrap().to_string())
        .collect();
    assert!(
        !locations
            .iter()
            .any(|location| location.starts_with("docs/")),
        "excluded paths are skipped"
    );

    let output = workspace.run(&["sources", "disable", "repo"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "declared sources are edited in ssi.yaml"
    );

    workspace.write(
        "ssi.yaml",
        "sources:\n- provider: filesystem\n  name: repo\n  path: .\nbogus_key: 1\n",
    );
    let output = workspace.run(&["sources", "list"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid configuration"));
}

#[test]
fn environment_and_owner_come_from_tags_then_mappings_then_names() {
    let workspace = Workspace::with_fixture();
    workspace.write(
        "ssi.yaml",
        &[
            "environment:",
            "  mappings:",
            "    by_path:",
            "      \"src/*\": shared",
            "sources:",
            "- provider: filesystem",
            "  name: repo",
            "  path: .",
            "",
        ]
        .join("\n"),
    );
    workspace.ok(&["init"]);
    workspace.ok(&["scan", "--no-audit"]);
    let inventory = workspace.json(&["inventory", "list", "--format", "json"]);
    let sources: BTreeMap<String, String> = inventory["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|credential| credential["occurrences"].as_array().unwrap())
        .map(|occurrence| {
            (
                occurrence["location"].as_str().unwrap().to_string(),
                format!(
                    "{} via {}",
                    occurrence["environment"].as_str().unwrap(),
                    occurrence["environment_source"].as_str().unwrap()
                ),
            )
        })
        .collect();
    assert_eq!(sources["src/config.py:1"], "shared via config:by_path");
    assert_eq!(
        sources["k8s/secret.yaml#payments/db"],
        "production via tag:environment"
    );
    let state = sources
        .iter()
        .find(|(location, _)| location.starts_with("terraform.tfstate"))
        .expect("the Terraform state occurrence");
    assert!(
        state.1.starts_with("production via tag:environment"),
        "{}",
        state.1
    );
    assert!(
        sources[".env:2"].starts_with("unknown via none"),
        "no signal stays unknown"
    );
    assert!(
        sources["prod/.env:1"].starts_with("production via heuristic"),
        "names are the last resort"
    );

    // A mapping to something that is not an environment is rejected.
    workspace.write(
        "ssi.yaml",
        "environment:\n  mappings:\n    by_path:\n      \"*\": not-a-place\nsources:\n- provider: filesystem\n  name: repo\n  path: .\n",
    );
    let output = workspace.run(&["sources", "list"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("not-a-place"),
        "the offending value is named"
    );
}

#[test]
fn metadata_only_sources_record_locations_without_reading_values() {
    let workspace = Workspace::with_fixture();
    workspace.ok(&["init"]);
    workspace.ok(&[
        "connect",
        "filesystem",
        ".",
        "--name",
        "repo",
        "--metadata-only",
    ]);
    workspace.ok(&["scan", "--no-audit"]);
    let inventory = workspace.json(&["inventory", "list", "--format", "json"]);

    assert!(
        inventory["credentials"].as_array().unwrap().len() >= 6,
        "one entry per file with credentials"
    );
    for credential in inventory["credentials"].as_array().unwrap() {
        assert_eq!(
            credential["identity_basis"], "resource",
            "values were not fingerprinted"
        );
        assert_eq!(
            credential["occurrence_count"], 1,
            "a file collapses to one entry"
        );
        assert_eq!(credential["occurrences"][0]["kind"], "reference");
    }
    let duplicates = workspace.json(&["inventory", "list", "--duplicates", "--format", "json"]);
    assert!(
        duplicates["credentials"].as_array().unwrap().is_empty(),
        "copies cannot be correlated"
    );
}

// -------------------------------------------------------------- failure modes

#[test]
fn a_failing_source_makes_the_scan_partial_and_a_lone_failure_is_an_error() {
    let workspace = Workspace::with_fixture();
    workspace.ok(&["init"]);
    workspace.ok(&["connect", "filesystem", ".", "--name", "repo"]);
    // Port 9 of the loopback interface: nothing listens there, so the call fails fast.
    workspace
        .ssi()
        .args([
            "connect",
            "github",
            "--owner",
            "acme",
            "--name",
            "ci",
            "--token-env",
            "SSI_TEST_GITHUB_TOKEN",
            "--api-url",
            "http://127.0.0.1:9",
        ])
        .env(
            "SSI_TEST_GITHUB_TOKEN",
            "ghp_not_a_real_token_0000000000000000",
        )
        .output()
        .unwrap();

    let partial = workspace.run(&["scan"]);
    assert_eq!(
        partial.status.code(),
        Some(3),
        "one source failed, the other succeeded"
    );
    let text = String::from_utf8_lossy(&partial.stdout).to_string()
        + &String::from_utf8_lossy(&partial.stderr);
    assert!(text.contains("partial"), "{text}");
    assert!(text.contains("source `ci` failed"), "{text}");

    let failed = workspace.run(&["scan", "--source", "ci"]);
    assert_eq!(
        failed.status.code(),
        Some(2),
        "a scan where every source fails is an error"
    );
    assert!(String::from_utf8_lossy(&failed.stdout).contains("failed"));

    let unknown = workspace.run(&["scan", "--source", "nope"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("nope"));
}

// ------------------------------------------------------------------ security

/// Every byte SSI produced, from every output channel of a full session.
fn session_outputs(workspace: &Workspace) -> Vec<Vec<u8>> {
    let mut outputs = Vec::new();
    let mut record = |output: Output| {
        outputs.push(output.stdout);
        outputs.push(output.stderr);
    };
    for args in [
        &["init"][..],
        &["connect", "filesystem", ".", "--name", "repo"],
        &["scan"],
        &["scan", "--json"],
        &["scan", "-vv"],
        &["sources", "list", "--json"],
        &["sources", "show", "repo"],
        &["inventory", "list"],
        &["inventory", "list", "--format", "json"],
        &["inventory", "list", "--format", "csv"],
        &["inventory", "list", "--include-placeholders", "-v"],
        &["inventory", "stats", "--json"],
        &["inventory", "scans"],
        &["audit"],
        &["audit", "--json"],
        &["audit", "-v"],
        &["diff", "--latest", "--json"],
        &["graph", "--format", "json"],
        &["graph", "--format", "dot"],
        &["export", "--format", "json"],
        &["export", "--format", "csv"],
        &["export", "--format", "sarif"],
        &["export", "--format", "csv", "--what", "findings"],
        &["export", "--format", "json", "--what", "dependencies"],
        &["log"],
        &["log", "--json"],
        &["key", "status"],
    ] {
        record(workspace.run(args));
    }
    let inventory: Value =
        serde_json::from_str(&workspace.ok(&["inventory", "list", "--format", "json"])).unwrap();
    for credential in inventory["credentials"].as_array().unwrap() {
        let id = credential["id"].as_str().unwrap().to_string();
        record(workspace.run(&["inspect", &id, "--json", "-v"]));
    }
    outputs
}

fn assert_no_planted_secret(haystack: &[u8], where_: &str) {
    for secret in PLANTED {
        let utf16: Vec<u8> = secret
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let base64 = base64::engine::general_purpose::STANDARD.encode(secret);
        let hex = secret
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(
            !haystack
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "{where_} holds a plaintext secret"
        );
        assert!(
            !haystack.windows(utf16.len()).any(|window| window == utf16),
            "{where_} holds a UTF-16 secret"
        );
        assert!(
            !contains_ignore_ascii_case(haystack, base64.as_bytes()),
            "{where_} holds a base64 secret"
        );
        assert!(
            !contains_ignore_ascii_case(haystack, hex.as_bytes()),
            "{where_} holds a hex secret"
        );
    }
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    let lower = |byte: u8| byte.to_ascii_lowercase();
    haystack.windows(needle.len()).any(|window| {
        window
            .iter()
            .zip(needle)
            .all(|(a, b)| lower(*a) == lower(*b))
    })
}

#[test]
fn no_plaintext_secret_is_ever_printed_or_stored() {
    let workspace = Workspace::with_fixture();
    let outputs = session_outputs(&workspace);
    assert!(
        outputs.len() >= 60,
        "the session ran a full set of commands"
    );
    for (index, output) in outputs.iter().enumerate() {
        assert_no_planted_secret(output, &format!("output {index}"));
    }

    // The database, its write-ahead log and shared-memory files, and the key file.
    let mut files = 0;
    let mut pending = vec![workspace.data.clone()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else {
                files += 1;
                assert_no_planted_secret(
                    &fs::read(entry.path()).unwrap(),
                    &entry.file_name().to_string_lossy(),
                );
            }
        }
    }
    assert!(files >= 2, "database and key file exist");

    // Files written by `--out` are checked like stdout.
    workspace.ok(&["export", "--format", "json", "--out", "inventory.json"]);
    workspace.ok(&["export", "--format", "sarif", "--out", "findings.sarif"]);
    workspace.ok(&["graph", "--format", "dot", "--out", "graph.dot"]);
    for name in ["inventory.json", "findings.sarif", "graph.dot"] {
        assert_no_planted_secret(&fs::read(workspace.path(name)).unwrap(), name);
    }

    // And the identity of an AWS key pair is only ever shown redacted.
    let inventory = workspace.json(&["inventory", "list", "--format", "json"]);
    let secret_key = credential_by_type(&inventory, "aws_secret_key");
    assert_eq!(secret_key["identity_hint"], "AKIA****DB8K");
}

#[test]
fn scanning_never_changes_the_project() {
    let workspace = Workspace::with_fixture();
    let before = tree_state(&workspace.project);
    workspace.scanned();
    workspace.ok(&["inventory", "list", "--format", "json"]);
    workspace.ok(&["export", "--format", "sarif"]);
    assert_eq!(tree_state(&workspace.project), before, "SSI is read-only");
}

#[test]
fn files_above_the_size_limit_are_skipped_and_reported() {
    let workspace = Workspace::with_fixture();
    const LIMIT: u64 = 2048;
    let big = format!(
        "PASSWORD={}\n{}",
        SHARED_PASSWORD,
        "# padding\n".repeat(600)
    );
    assert!(big.len() as u64 > LIMIT);
    workspace.write("big.env", &big);
    workspace.ok(&["init"]);
    workspace.ok(&["connect", "filesystem", ".", "--name", "repo"]);
    workspace.write("ssi.yaml", &format!("max_file_size: {LIMIT}\n"));

    let summary = workspace.json(&["scan", "--no-audit", "--json"]);
    let found = locations(&summary_view(&workspace));
    assert!(
        !found
            .iter()
            .any(|(location, _)| location.starts_with("big.env")),
        "{found:?}"
    );
    let notes: Vec<&str> = summary["runs"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|run| {
            run["notes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|note| note.as_str().unwrap())
        })
        .collect();
    assert!(
        notes
            .iter()
            .any(|note| note.contains("larger than") && note.contains("not read")),
        "{notes:?}"
    );
}

/// The inventory of the latest snapshot, for assertions about what a scan found.
fn summary_view(workspace: &Workspace) -> Value {
    workspace.json(&["inventory", "list", "--format", "json"])
}
