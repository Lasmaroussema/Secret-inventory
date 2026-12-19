# Secrets Sprawl Inventory (`ssi`)

A local-first, read-only command-line tool that finds the credentials spread across your files,
Terraform state, Kubernetes clusters, AWS and CI/CD systems, correlates the copies of each one, and
tells you which of them break your rules.

```
$ ssi scan
Scan 14 · completed · 2026-12-18T19:48:58Z

Sources
+--------+------------+---------+-------------+--------------+-------+-------+
| SOURCE | PROVIDER   | STATUS  | OCCURRENCES | DEPENDENCIES | TIME  | NOTES |
+============================================================================+
| repo   | filesystem | success | 11          | 1            | 28 ms | -     |
+--------+------------+---------+-------------+--------------+-------+-------+

11 occurrences · 9 credentials (9 new) · 1 duplicated

Policy <default> (d6a51fa99416)
18 findings: 4 critical, 4 high, 10 medium, 0 low, 0 info
```

SSI answers three questions: **where** does each credential live, **who owns it and is it still
fine** (environment, owner, validity, rotation), and **is that acceptable** under your policy. It
never stores, prints or transmits a plaintext secret value, and it never modifies anything it
scans.

- [What it does](#what-it-does)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Commands at a glance](#commands-at-a-glance)
- [Exit codes](#exit-codes)
- [Configuration file](#configuration-file)
- [Policies](#policies)
- [Using SSI in CI](#using-ssi-in-ci)
- [Security model](#security-model)
- [Limitations](#limitations)
- [Project layout](#project-layout)
- [Documentation](#documentation)

## What it does

| Area | What SSI does |
| --- | --- |
| **Discovery** | Scans directories (dotenv files, YAML/JSON/TOML/INI, Terraform state, Kubernetes manifests, private keys, source code, documents) and reads Kubernetes, AWS Secrets Manager, SSM Parameter Store, GitHub Actions, GitLab CI/CD and HashiCorp Vault through their read-only APIs. |
| **Correlation** | Fingerprints every secret value with a keyed HMAC-SHA-256 and groups equal values into one logical *credential*, however many physical *occurrences* it has. |
| **Enrichment** | Derives the environment, the owner, expiry and rotation deadlines, validity and granted permissions of each credential, and records the evidence and confidence behind every derived attribute. |
| **Relationships** | Knows which workload, Compose service or pipeline consumes a secret, from Kubernetes pods, manifests and workflow files. |
| **Governance** | Evaluates a YAML policy (approved storage per environment, ownership and rotation requirements, 12 built-in rules) and scores the risk of each credential. |
| **History** | Keeps every scan as an immutable snapshot and reports what appeared, disappeared or changed between two snapshots. |
| **Output** | Terminal tables, JSON, CSV, SARIF 2.1.0 for code-scanning platforms, and Graphviz DOT graphs. |

## Installation

SSI is a single self-contained executable, `ssi` (`ssi.exe` on Windows). No prebuilt binaries are
published yet, so build it from this directory.

### 1. Prerequisites

| | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Rust toolchain: 1.94.1 or newer | [rustup](https://rustup.rs) | [rustup](https://rustup.rs) | [rustup](https://rustup.rs) or `brew install rustup` |
| C toolchain (to compile the bundled SQLite) | *Visual Studio Build Tools 2022* with the "Desktop development with C++" workload | a C compiler: `sudo apt install build-essential` | `xcode-select --install` |
| Git (optional, to detect files inside a Git working tree) | included with Git for Windows | `git` | `xcode-select --install` or `brew install git` |

SSI was built and tested with Rust 1.97.1. The dependencies pinned in `Cargo.lock` need 1.94.1 (the
AWS SDK), or 1.89 in a build without it; `Cargo.toml` declares 1.94.1. Nothing else is needed at
run time: SQLite is compiled into the executable, and no daemon or service is installed.

### 2. Build

```console
$ cargo build --release
    Finished release [optimized] target(s)

$ ./target/release/ssi --version
ssi 0.1.0
```

The first build downloads and compiles about 280 crates (about 200 without the AWS SDK), which
takes several minutes. Later builds are much faster.

**Without the AWS SDK.** The AWS connector pulls in the AWS SDK for Rust. If you do not need it,
build without it for a smaller binary and a faster build:

```console
$ cargo build --release --no-default-features
```

`ssi providers` then lists `aws` as *not built* and `ssi connect aws` explains that the build does
not include it.

### 3. Install

Put the executable on your `PATH`, either with Cargo:

```console
$ cargo install --path .
    Installed package `secrets-sprawl-inventory v0.1.0` (executable `ssi`)
```

or by copying `target/release/ssi` (`ssi.exe`) to a directory on your `PATH`.

### 4. Verify

```console
$ ssi --version
ssi 0.1.0

$ ssi --help
Secrets Sprawl Inventory (SSI) builds a local, read-only inventory of the credentials spread across
your files, Terraform state, Kubernetes, AWS and CI/CD systems.
...

$ ssi providers
+------------+-----------+----------+----------+--------+-------------+--------------+
| CONNECTOR  | STATUS    | PRIORITY | METADATA | VALUES | PERMISSIONS | DEPENDENCIES |
...
```

### 5. Shell completions (optional)

```console
$ ssi completions bash > /usr/share/bash-completion/completions/ssi      # bash
$ ssi completions fish > ~/.config/fish/completions/ssi.fish             # fish
$ ssi completions zsh  > "${fpath[1]}/_ssi"                               # zsh
$ ssi completions powershell >> $PROFILE                                  # PowerShell
```

### 6. Uninstall

Delete the executable, the data directory (printed by `ssi key status`, by default
`%LOCALAPPDATA%\ssi`, `~/.local/share/ssi` or `~/Library/Application Support/ssi`) and any
`ssi.yaml`, `policies/` and export files you created. SSI writes nothing else.

## Quick start

Run the commands from the directory that holds the code and configuration you want to inventory.

**1. Create the local inventory.** This creates `ssi.db` and a random fingerprint key in the data
directory. Nothing leaves your machine.

```console
$ ssi init
Initialized SSI
data directory   C:\Users\me\AppData\Local\ssi
database         C:\Users\me\AppData\Local\ssi\ssi.db
schema version   1/1
fingerprint key  4f3ac19018474d9f
fingerprinting   HMAC-SHA256 with a local key; secret values are never stored
default policy   built-in; copy it with `ssi policy default --out policies/default.yaml`
```

**2. Register a source.** A source is a place to look. Start with the current directory:

```console
$ ssi connect filesystem . --name repo
Registered source `repo` (filesystem)
  path = .
```

**3. Scan.** Every scan stores a snapshot and evaluates the default policy:

```console
$ ssi scan
...
11 occurrences · 9 credentials (9 new) · 1 duplicated
Policy <default> (d6a51fa99416)
18 findings: 4 critical, 4 high, 10 medium, 0 low, 0 info
```

The command exits with code `1` because findings at or above `high` were found (see
[Exit codes](#exit-codes)). In a script, use `ssi scan --json` to get the same summary as JSON.

**4. Look at the inventory.**

```console
$ ssi inventory list
Snapshot 1 · 9 credentials (9 shown)
+-----------------------+-------------------+---------------+-------+--------+------------+----------+----------+----------------+
| ID                    | TYPE              | ENV           | OWNER | COPIES | SOURCES    | VALIDITY | ROTATION | RISK           |
+================================================================================================================================+
| cred_66e7e2c43ca236dc | password          | production +1 | -     | 3      | filesystem | unknown  | overdue  | critical (100) |
| cred_3ffa8ff84a18afda | api_key           | production    | -     | 1      | filesystem | unknown  | overdue  | critical (100) |
| cred_3fb3e225fe3b9cfd | aws_access_key    | unknown       | -     | 1      | filesystem | unknown  | current  | low (12)        |
+-----------------------+-------------------+---------------+-------+--------+------------+----------+----------+----------------+
```

One password exists in three files: `COPIES 3`. That is the point of the tool: three files, one
credential.

**5. Investigate one credential.** A unique prefix of the id is enough.

```console
$ ssi inspect cred_66e7
Credential cred_66e7e2c43ca236dc in snapshot 1
credential        cred_66e7e2c43ca236dc
type              password
identity          fingerprinted by value: equal values are the same credential
fingerprint       9cee06d3df64…
...
Copies
+-------------+-----------------+------------+-------------+------------+-------+----------+----------+-----------+
| LOCATION    | FIELD           | PROVIDER   | STORAGE     | ENV        | OWNER | VALIDITY | ROTATION | USED BY   |
+==================================================================================================================+
| prod/.env:1 | DB_PASSWORD     | filesystem | dotenv_file | production | -     | unknown  | overdue  |           |
+-------------+-----------------+------------+-------------+------------+-------+----------+----------+-----------+
```

Add `-v` to see the evidence behind every attribute, the granted permissions and the
recommendations.

**6. Compare with the previous scan.**

```console
$ ssi diff --latest
Comparing scan 1 (...) with scan 2 (...)

Added occurrences (1)
...
Credentials: 1 new, 1 no longer present
...
```

**7. Export.**

```console
$ ssi export --format sarif --out findings.sarif
wrote findings.sarif

$ ssi export --format csv --what inventory --out inventory.csv
wrote inventory.csv
```

### Next steps

- Add cloud and CI/CD sources: `ssi connect kubernetes`, `ssi connect aws`,
  `ssi connect github`, `ssi connect gitlab`, `ssi connect vault`. Each asks only for read-only
  access, and reads secret *values* only when you pass `--read-values`. See
  [docs/connectors.md](docs/connectors.md).
- Keep the configuration in version control with a `ssi.yaml` file: see
  [Configuration file](#configuration-file).
- Adapt the policy to your organisation: see [Policies](#policies) and
  [docs/policies.md](docs/policies.md).

## Commands at a glance

| Command | Purpose |
| --- | --- |
| `ssi init` | Create the database and the fingerprint key in the data directory. |
| `ssi connect <provider> ...` | Register a source: `filesystem`, `kubernetes`, `aws`, `github`, `gitlab`, `vault`. |
| `ssi sources list\|show\|test\|enable\|disable\|remove` | Manage registered sources. |
| `ssi providers` | List the connectors, their options, the permissions they need and all storage kinds. |
| `ssi scan` | Discover credentials from every enabled source, store a snapshot, evaluate the policy. |
| `ssi inventory list\|stats\|scans` | Query a snapshot, with filters, as a table, JSON or CSV. |
| `ssi inspect <id>` | One credential: every copy, the evidence, the consumers, the findings. |
| `ssi audit` | Evaluate a policy against a snapshot again (for example after changing the policy). |
| `ssi diff` | Compare two snapshots. |
| `ssi graph` | Credentials, their locations and the workloads that use them, as DOT or JSON. |
| `ssi export` | Inventory, findings or dependencies as JSON, CSV or SARIF. |
| `ssi policy validate\|rules\|default` | Validate a policy file, list the rules, write the default policy to a file. |
| `ssi key status\|rotate` | Show the fingerprint key, or replace it. |
| `ssi log` | The sanitized log of scans, connector calls and key events. |
| `ssi completions <shell>` | Shell completion scripts. |

The complete reference, with the real `--help` output of every command and every option, is in
**[docs/cli-reference.md](docs/cli-reference.md)**. It is generated from the binary by
`scripts/cli-reference.sh`, so it cannot drift from the code.

Global options, accepted by every command:

| Option | Environment variable | Description |
| --- | --- | --- |
| `--data-dir <DIR>` | `SSI_DATA_DIR` | Where `ssi.db` and `fingerprint.key.json` live. Default: `%LOCALAPPDATA%\ssi` (Windows), `~/.local/share/ssi` (Linux), `~/Library/Application Support/ssi` (macOS). |
| `--config <FILE>` | `SSI_CONFIG` | Project configuration file. Default: `./ssi.yaml` or `./ssi.yml`. |
| `-q, --quiet` | | Only results and errors. |
| `-v, --verbose` | | `-v`: notes, evidence and recommendations. `-vv`: debug traces. |
| `--no-color` | `NO_COLOR` | Disable colors (automatic when the output is not a terminal). |

Results go to **stdout** and progress, warnings and hints go to **stderr**, so `ssi inventory list
--format json > inventory.json` produces a clean file.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. For `scan` and `audit`: no finding at or above the threshold. |
| `1` | Policy violations: `scan` or `audit` found findings at or above `--fail-on` (default `high`). |
| `2` | Configuration or execution error: bad arguments, SSI not initialized, invalid policy or configuration file, unknown source, a scan in which **every** source failed. |
| `3` | The scan completed only **partially**: at least one source failed or could not cover its whole scope, while at least one other succeeded. |

```console
$ ssi scan; echo "exit code: $"
...
exit code: 1
```

## Configuration file

SSI works without any configuration file. Add `ssi.yaml` next to the code you scan to keep the
setup of a project in version control. The file must never contain credentials: connector tokens are
always read from environment variables.

```yaml
# Policy used by `ssi scan` and `ssi audit` when --policy is not given.
policy: policies/team.yaml

# Glob patterns excluded from every filesystem source, relative to its root.
exclude:
  - "**/testdata/**"
  - "**/*.min.js"

# Largest file the filesystem connector reads, in bytes (default 2 MiB, range 1 KiB to 64 MiB).
max_file_size: 4194304

environment:
  # Keys of tags, labels and annotations whose value names the environment.
  tag_keys: [environment, env]
  mappings:
    # Matched against the location of the occurrence (path, secret path, repository).
    by_path:
      "staging/*": staging
      "prod/*": production
    # Matched against the provider's resource id (namespace/name, ARN, repository).
    by_resource:
      "payments-*/*": production
    by_namespace:
      "team-*-dev": development
    by_account: {}
    by_cluster: {}

ownership:
  # Keys of tags, labels and annotations that name the owning team.
  tag_keys: [owner, team]
  mappings:
    by_path:
      "services/payments/*": payments-team
    by_namespace: {}
    by_resource: {}
    by_account: {}
    by_cluster: {}

# Sources declared here are used exactly like sources added with `ssi connect`.
sources:
  - provider: filesystem
    name: repo
    path: .
  - provider: kubernetes
    name: production
    context: prod
    namespaces: [payments, platform]
  - provider: aws
    name: main
    region: eu-west-1
    services: [secretsmanager, ssm]
```

| Key | Description |
| --- | --- |
| `policy` | Policy file, relative to the configuration file. Default: the built-in policy. |
| `exclude` | Glob patterns skipped by every filesystem source. |
| `max_file_size` | Largest file read by the filesystem connector. |
| `environment.tag_keys`, `ownership.tag_keys` | Which tags, labels and annotations carry the environment and the owner. |
| `environment.mappings`, `ownership.mappings` | Explicit assignments. They win over tags and naming conventions. |
| `sources` | Sources to scan. Each entry has a `name` and the options documented by `ssi providers`. |

A source declared in `ssi.yaml` replaces a source with the same name added through `ssi connect`;
edit it in the file, not with `ssi sources enable/disable`. Unknown keys are rejected, so a typo is
an error and not a silently ignored setting. The complete reference is in
[docs/configuration.md](docs/configuration.md).

## Policies

A policy is a YAML file with four sections: which storage kinds are approved in each environment,
which requirements apply to which environment, rotation deadlines, and severity overrides.

```yaml
api_version: v1
description: Production credentials live in managed stores and have an owner

approved_storage:
  production: [aws_secrets_manager, hashicorp_vault, kubernetes_secret]
  staging: [aws_secrets_manager, hashicorp_vault, kubernetes_secret]
  development: [aws_secrets_manager, hashicorp_vault, kubernetes_secret, dotenv_file]

rules:
  all:
    require_approved_storage: true
  production:
    forbid_plaintext_files: true
    forbid_git_storage: true
    require_owner: true
    require_expiration_or_rotation_policy: true

rotation_policy:
  warn_before_days: 14
  by_type:
    password: 60
    aws_secret_key: 90

severity:
  unapproved_storage: { default: medium, production: critical }
```

Start from the built-in policy and adjust it:

```console
$ ssi policy default --out policies/default.yaml
$ ssi policy validate policies/default.yaml
Valid policy: policies/default.yaml
```

The twelve rules and how each one decides:

| ID | Rule | Fires when | Default severity (production) |
| --- | --- | --- | --- |
| SSI001 | `unapproved_storage` | A copy is stored in a storage kind that is not approved for its environment. | medium (critical) |
| SSI002 | `plaintext_storage` | A copy is stored in readable form and the environment forbids plaintext files. | high (critical) |
| SSI003 | `git_storage` | A copy sits in a storage kind listed in `storage_classes.git_storage`, or in a file inside a Git working tree when the environment forbids it. | low (high) |
| SSI004 | `missing_owner` | No owner is known and the environment requires one. | low (high) |
| SSI005 | `no_rotation_policy` | Neither an expiry nor a rotation deadline can be derived and the environment requires one. | low (high) |
| SSI006 | `rotation_overdue` | The rotation deadline has passed. | high (high) |
| SSI007 | `obsolete_credential` | An expired or invalid credential is still present. | medium (high) |
| SSI008 | `duplicate_credential` | The same value exists in more than one place. | medium (medium) |
| SSI009 | `cross_environment_duplicate` | The same value exists in more than one environment. | medium (high) |
| SSI010 | `excessive_permissions` | The granted permissions include wildcards or sensitive services. | high (high) |
| SSI011 | `unreferenced_secret` | A secret in a managed store is not used by any discovered workload. | info (info) |
| SSI012 | `conflicting_ownership` | Two sources disagree about the owner. | medium (medium) |

Each credential also gets a **risk score**: critical 40, high 25, medium 12, low 5, info 2 points
per finding, capped at 100, and a level: 80 and above `critical`, 45 `high`, 15 `medium`, 1 `low`.
Details, the full schema and worked examples: [docs/policies.md](docs/policies.md).

## Using SSI in CI

`ssi scan` exits with code `1` when it finds findings at or above `--fail-on`, and `ssi export`
produces SARIF for GitHub Advanced Security and other code-scanning platforms.

```yaml
# .github/workflows/secrets-sprawl.yml
name: secrets-sprawl
on: [pull_request, push]

jobs:
  inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --path .

      # Keep the data directory between runs so that credential ids stay stable.
      - uses: actions/cache@v4
        with:
          path: ~/.local/share/ssi
          key: ssi-data-${{ github.ref_name }}

      - run: ssi init
      - run: ssi connect filesystem . --name repo

      # Fails the job on high or critical findings (exit code 1) ...
      - run: ssi scan --fail-on high --json > scan.json

      # ... so the export must also run after a failed step, to upload them as code-scanning alerts.
      - run: ssi export --format sarif --out ssi.sarif
        if: success() || failure()

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ssi.sarif

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: ssi-inventory
          path: |
            scan.json
            ssi.sarif
```

The fingerprint key is random per data directory. With a fresh directory on every run, credential
ids differ from run to run and `ssi diff` cannot compare by value across runs, which is why the
example caches the data directory. Losing the cache is harmless: run a scan to rebuild the
inventory. The cache holds the fingerprint key too, scoped to the repository and branch by the CI
system; leave the cache step out if that is not acceptable, at the price of unstable ids.

## Security model

- **Plaintext values are never stored, logged or printed.** A value is read, fingerprinted with
  HMAC-SHA-256 under a random local key, and dropped. The database holds fingerprints, locations
  and metadata only. The integration test suite asserts this for every command output and every
  file in the data directory.
- **Read-only by design.** Connectors issue `GET`/`LIST` requests only and never call a write API.
  Scanning a directory never changes it; the tests check that too.
- **No network by default.** The filesystem connector is offline. Remote connectors only talk to
  the endpoints you configure, with a token from an environment variable. `ssi scan --verify`,
  which sends a token to its own issuer to check whether it is still valid, is opt-in.
- **Values are opt-in for remote sources.** Kubernetes, AWS, GitLab and Vault are inventoried from
  metadata by default. `--read-values` is needed to fingerprint the values, and each connector
  documents the extra permission that requires. GitHub never exposes secret values at all.
- **The key stays on the machine.** The fingerprint key is a local file with owner-only permissions
  on POSIX systems. It is never exported, and `ssi key rotate` replaces it.

What SSI does *not* protect against, and the full threat model, are in
[docs/security.md](docs/security.md).

## Limitations

- **Planned connectors.** Azure Key Vault, GCP Secret Manager and Jenkins are listed by
  `ssi providers` as *planned* and are not implemented.
- **Remote connectors were tested against mock APIs, not live systems.** The Kubernetes, AWS,
  GitHub, GitLab and Vault connectors have automated tests against a local mock of each API. They
  have not been run against a real cluster, account or server from this project: try
  `ssi sources test <name>` first and expect to adjust permissions.
- **Detection is heuristic.** An unusual format can be missed and an unusual value can be
  misreported. Use `-vv` to see what was found where, and `ssi sources show` to review exclusions.
- **Rotation from file timestamps is an estimate.** For files, the deadline counts from the last
  modification of the file when no creation or rotation date is known; the evidence says so.
- **Environment and owner are only as good as your tags.** Without tags or explicit mappings they
  stay `unknown` and `none` rather than being guessed.
- **Validity is mostly unknown.** Most providers do not say whether a credential works. Expiry
  metadata proves expiry, not validity, and `--verify` supports GitHub and GitLab tokens only.
- **A snapshot is per data directory.** There is no server and no sharing. Run scans one at a time
  against the same data directory; concurrent scans are not supported.
- **One fingerprint key per data directory.** Rotating it makes earlier snapshots incomparable by
  value.

## Project layout

```
Cargo.toml                 package definition and dependencies
migrations/001_init.sql    SQLite schema (no column may hold a secret value)
policies/default.yaml      the built-in policy, with comments
src/
  main.rs                  entry point and exit code
  cli/                     argument definitions (the --help text) and command handlers
  app.rs, config.rs        application context, ssi.yaml
  connectors/              one module per provider + shared HTTP helpers
  core/                    fingerprinting, detection, normalization, correlation, orchestration
  intelligence/            environment, ownership, expiration, validity, permissions
  governance/              policy loading and the rule engine
  history/                 snapshot comparison and drift
  storage/                 SQLite database and queries
  reporting/               terminal tables, statistics, JSON/CSV/SARIF/graph exports
  models/                  the domain model shared by every layer
tests/cli.rs               end-to-end tests of the binary
scripts/cli-reference.sh   regenerates docs/cli-reference.md from --help
docs/                      architecture, security, connectors, policies, configuration
```

## Documentation

| Document | Contents |
| --- | --- |
| [docs/cli-reference.md](docs/cli-reference.md) | The `--help` output of every command and option. |
| [docs/configuration.md](docs/configuration.md) | `ssi.yaml`, data directory, environment variables, exits codes in scripts. |
| [docs/connectors.md](docs/connectors.md) | Every connector: scope, options, permissions, what is read, limitations. |
| [docs/policies.md](docs/policies.md) | Policy schema, the twelve rules, severity and risk scoring, examples. |
| [docs/security.md](docs/security.md) | What is and is never stored, key management, network behaviour, threat model. |
| [docs/architecture.md](docs/architecture.md) | The scan pipeline, the data model, identity and correlation, snapshots and drift. |

## Testing

```console
$ cargo test
test result: ok. 103 passed; 0 failed   # unit tests: detection, fingerprinting, policies, mock APIs
test result: ok. 24 passed; 0 failed     # end-to-end tests of the binary, including leak checks
```

The end-to-end tests generate a project full of invented credentials, drive the real executable
through every command, and then search every byte of output and every file of the data directory
for those values, in plain, UTF-16, base64 and hex form.

## License

`Cargo.toml` declares `MIT OR Apache-2.0`, the usual Rust-ecosystem choice. No `LICENSE` file is
included: pick the licence (and add its text) before publishing the project.
