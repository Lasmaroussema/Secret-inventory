# Architecture

SSI is one Rust binary built from small modules that each own one concern. This document follows a
scan from the command line to the exit code and explains the ideas behind the data model.

- [Module layout](#module-layout)
- [The scan pipeline](#the-scan-pipeline)
- [Identity: credentials and occurrences](#identity-credentials-and-occurrences)
- [Detection](#detection)
- [Enrichment](#enrichment)
- [Correlation](#correlation)
- [Governance](#governance)
- [Storage and snapshots](#storage-and-snapshots)
- [History and drift](#history-and-drift)
- [Reporting](#reporting)
- [Design decisions](#design-decisions)
- [Writing a connector](#writing-a-connector)

## Module layout

```
src/
├── main.rs              argument parsing, top-level error handling, exit code
├── cli/                 clap definitions (the --help text) and one handler per command
├── app.rs               application context: data directory, configuration, sources, policy
├── config.rs            ssi.yaml
├── error.rs             the error type, hints and exit codes
├── output.rs            stdout/stderr discipline and colours
├── models/              the domain model: enums, occurrences, credentials, scans, findings
├── connectors/          one module per provider, the Connector trait, HTTP helpers
├── core/
│   ├── fingerprint.rs   keyed HMAC fingerprints and the key file
│   ├── detection/       regex rules, key-name classifier, dotenv/YAML/TOML/INI parsers
│   ├── normalization.rs raw discovery → credential + occurrence
│   ├── correlation.rs   occurrences → credential views
│   ├── registry.rs      the provider catalog; builds connectors and validates options
│   └── orchestrator.rs  runs a scan end to end; runs an audit
├── intelligence/        environment, ownership, expiration, validity, permissions
├── governance/          policy loading and validation, the rule engine
├── history/             snapshot comparison and drift
├── storage/             SQLite connection, migrations, queries
└── reporting/           terminal tables, statistics, JSON/CSV/SARIF/graph exports
```

Dependencies go downward: `cli` calls `core`, `core` uses `connectors`, `intelligence` and
`governance`, everything shares `models`. No module below `cli` prints anything; connectors and
the engine return values, and the handlers decide how to show them.

## The scan pipeline

```
 ssi scan
    │
    ├─ 1. load configuration (ssi.yaml) and the policy
    ├─ 2. load the fingerprint key (create it on first use)
    ├─ 3. begin a scan row                       ──────────────┐
    │                                                         │  per source
    ├─ 4. for each source: build the connector                 │
    │      authenticate()          one read-only call          │
    │      discover()              raw occurrences + links     │
    │      normalize()             credential + occurrence     │
    │      store occurrences                                  │
    │                                                         │
    ├─ 5. resolve links        attach relationships to occurrences
    ├─ 6. store dependencies, source runs; finish the scan row
    ├─ 7. audit: correlate → evaluate the policy → score risk → store findings
    └─ 8. exit code: 3 partial · 2 failed · 1 violations · 0
```

**Step 4, per source.** The registry (`core/registry.rs`) validates the options of the source
against the catalog and builds the connector. `authenticate` proves the configuration works with a
single read-only call and returns the identity SSI acted as. `discover` returns:

- `occurrences`: raw observations. Each carries where the credential is (provider, storage kind,
  resource, location, key name), its metadata (tags, timestamps, permissions), its evidence, and
  optionally the plaintext value, which exists only to be fingerprinted;
- `links`: relationships a connector found, expressed as "this workload uses the secret at that
  resource", before it is known whether that resource was discovered;
- `notes` and `audit` events: what was skipped and why, which calls were made;
- `partial`: whether part of the requested scope could not be covered.

Sources run **one after the other**. A failure is recorded for its source and does not stop the
others.

**Normalization** (`core/normalization.rs`) turns a raw occurrence into a `Credential` and an
`Occurrence`, in a fixed order: identity, validity, environment, ownership, rotation, evidence.
The plaintext value is used in the first step and dropped immediately after.

**Step 5: links are resolved after every source has run.** A Kubernetes `Deployment` manifest in a
repository refers to the Secret `payments/db` by name; the live Secret may have been discovered by
the Kubernetes connector in the same scan. Resolving at the end lets a manifest on disk attach to
the live Secret. A link that matches nothing is counted and reported at `-v`.

**Step 7: the scan audits itself.** The snapshot is evaluated immediately, so that `ssi scan` is
the one command that gives a complete answer. `ssi audit` re-evaluates a stored snapshot, which is
how you apply a new policy to yesterday's inventory without rescanning.

## Identity: credentials and occurrences

Two levels, kept apart everywhere:

| Level | Meaning | Identified by |
| --- | --- | --- |
| **Credential** | one logical secret: "the production database password" | `cred_…`, derived from its fingerprint |
| **Occurrence** | one physical copy of it: "line 1 of `prod/.env`" | `occ_…`, derived from provider, resource, location and key name |

A credential with three occurrences is the sprawl SSI is about.

**How identity is established.** Two bases, recorded on every row:

| `identity_basis` | When | Consequence |
| --- | --- | --- |
| `value` | The plaintext was available and fingerprinted. | Equal values have equal fingerprints: copies are correlated with certainty. |
| `resource` | Only metadata was observed (metadata-only mode, GitHub secrets, an unreadable or encrypted value). | The fingerprint identifies the resource, not the secret. It cannot be correlated with other copies, and the inventory says so rather than guessing. |

`kind` says what was observed: `value` (fingerprinted), `reference` (metadata only) or `encrypted`
(exists, cannot be fingerprinted, for example an Ansible Vault file).

The formulas are in [security.md](security.md#fingerprints-and-the-key).

## Detection

Two cooperating components in `core/detection/`:

- **`rules.rs`** holds the regexes for well-known credential formats (AWS keys, GitHub, GitLab,
  Slack, Stripe, OpenAI, Anthropic, SendGrid, Twilio, npm, Vault tokens, JWTs, private keys, URLs
  with credentials, Azure storage keys) plus one *generic* rule for `password = "..."` style
  assignments, which requires a secret-looking key name, entropy and a value that is not a
  placeholder. When a known format and the generic rule overlap, the known format wins.
- **`classifier.rs`** decides, for a key/value pair, whether the value is a credential. The key
  name is the primary signal (`DB_PASSWORD`, `aws_secret_access_key`), with a list of tokens that
  turn a secret-looking key into a reference (`secret_name`, `password_file`, `secretKeyRef`,
  `imagePullSecrets`), and the value format is the second signal. It also recognises templates and
  documented examples, so that `changeme` and `AKIAIOSFODNN7EXAMPLE` are recorded as placeholders
  and never raise a finding.

`structured.rs` and `dotenv.rs` turn YAML, JSON, TOML, INI and dotenv text into one JSON tree, so
the classifier sees every format the same way: a path (`/services/db/environment/DB_PASSWORD`), a
key and a value. `field` is that path in the inventory.

## Enrichment

Every derived attribute comes with **evidence**: its source, a confidence and, when relevant, a
limitation. Nothing is enriched silently.

| Attribute | Resolution order | Recorded as |
| --- | --- | --- |
| **Environment** | explicit mappings in `ssi.yaml` (namespace, account, cluster, resource, path) → tags and labels → naming conventions (`prod/`, `-staging`, namespace) → `unknown` | `environment_source`: `config:by_path`, `tag:environment`, `heuristic:resource-name`, `none` |
| **Owner** | explicit mappings → ownership tags → the context of the provider (the organization behind a repository) → none | `owner_status`: `confirmed`, `inferred`, `conflicting`, `none` |
| **Rotation** | last rotation → creation → last modification of the resource; plus the policy's maximum age for the type and environment | `rotation_due_at`, `rotation_status` |
| **Expiry** | an expiry tag or annotation, the `exp` claim of a JWT | `expires_at` |
| **Validity** | `--verify` (GitHub, GitLab) → expiry metadata → unknown | `validity`, `validity_basis`: `verified`, `metadata`, `none` |
| **Permissions** | IAM policy documents found in Terraform state, attached to the access keys in the same state | `permissions` |

Two principles run through this table:

- **Unknown is a value.** When nothing is known, the attribute is `unknown` or `none`. It is never
  guessed and never defaulted to something comfortable.
- **Metadata is not verification.** An expiry date in the past proves that a credential is
  expired; a date in the future does not prove that it is valid. `validity_basis` records which of
  the two you are looking at.

Ownership distinguishes **confirmed** (a tag or an explicit mapping) from **inferred** (derived
from context): a guess is never shown as an assignment.

## Correlation

`core/correlation.rs` groups the occurrences of a scan by credential and builds a **view** per
credential: its copies, the providers and storage kinds involved, the environments it appears in,
its primary environment (the most sensitive one), its owner (or the conflict between owners), its
validity, its rotation status (the worst among its copies), the number of workloads that depend on
it, and its risk.

A credential is a **duplicate** when its value was fingerprinted and it has more than one real
copy; a **cross-environment duplicate** when those copies sit in more than one known environment.

## Governance

`governance/policy.rs` loads and validates a policy (every problem is reported in one pass).
`governance/risk_engine.rs` evaluates one view at a time:

1. the credential-level rules, using the primary environment;
2. the occurrence-level rules, each copy against its own environment;
3. the risk score: the sum of the weights of the findings, capped at 100.

Each finding carries the policy hash, the rule, the credential and, for occurrence-level rules, the
copy; its id is derived from those, so the same problem has the same id in every audit. The rules
are described in [policies.md](policies.md).

## Storage and snapshots

A SQLite database (`storage/`), with the schema in `migrations/` and the version in
`PRAGMA user_version`:

```
fingerprint_keys ─┐
sources           │
scans ────────────┼─< source_runs
 │                │
 │ ┌──────────────┘
 │ └─< occurrences >── credentials
 │        │
 └─< dependencies (scan, occurrence, consumer)

scans ─< audits ─< findings
audit_log
```

`occurrences` is **append-only**: every scan stores its own complete observation of every copy.
That is what makes a snapshot exact and `ssi diff` reliable: nothing is overwritten, so comparing
two snapshots is comparing two sets of rows. `credentials` holds what stays the same across scans:
the fingerprint and the first and last time the credential was seen.

The database runs in WAL mode with a 5-second busy timeout. SSI is a single-process tool: it does
not try to coordinate concurrent writers.

## History and drift

`ssi diff` loads the two snapshots, compares them on three levels, and separates what changed in
the infrastructure from what changed in the policy:

| Level | Reported as |
| --- | --- |
| Locations | added and removed occurrences |
| Credentials | new credentials, credentials no longer present, new duplicates, changed attributes (environment, owner, validity, permissions), changed approved-storage status |
| Policy | new findings and resolved findings |

When the two snapshots were fingerprinted with different keys, values cannot be compared: the
report says so (`comparable: false`) and falls back to comparing locations only.

## Reporting

| Consumer | Formats |
| --- | --- |
| A human | tables and key/value listings (`reporting/terminal.rs`), coloured by severity, with `-v` evidence and recommendations |
| Scripts | `--json` on every query command; `ssi export --format json` with a `schema` field (`ssi.inventory/v1`, `ssi.findings/v1`, `ssi.dependencies/v1`) |
| Spreadsheets and notebooks | `ssi export --format csv`: one row per occurrence for the inventory, one row per finding for the findings |
| Code-scanning platforms | `ssi export --format sarif`: SARIF 2.1.0 with the rule catalog as `rules`, findings as `results`, mapped to `error`, `warning` and `note` |
| Graphviz | `ssi graph --format dot`: credentials, their copies and the workloads that consume them |

Fingerprints are truncated to 12 characters everywhere unless `--unredacted` is given.

## Design decisions

| Decision | Why |
| --- | --- |
| Plaintext is fingerprinted, never kept | The inventory must be safe to keep, copy and share. |
| Keyed fingerprints (HMAC) instead of plain hashes | Without the key, the database does not allow anyone to confirm a guessed value. |
| Metadata by default for remote sources | Reading every secret value is a large permission to grant; metadata answers most questions. |
| `unknown` rather than a guess | A wrong environment or owner is worse than none: it misroutes the finding. |
| Evidence and confidence on every derived fact | A reader can tell what was read from the provider from what was inferred. |
| Append-only occurrences | Snapshots are exact and drift is a set comparison. |
| Links resolved after all sources ran | Manifests on disk attach to live Secrets. |
| Exit codes that distinguish "violations" from "incomplete" | A CI job must not pass a scan that silently covered half the infrastructure. |
| One binary, no daemon, no server | The tool reads credentials; the smaller its footprint, the better. |

## Writing a connector

A connector is a module in `src/connectors/` implementing two methods:

```rust
#[async_trait]
impl Connector for MyConnector {
    /// Verify configuration and credentials with one read-only call.
    async fn authenticate(&self) -> Result<AuthInfo> { /* ... */ }

    /// Discover credentials. Plaintext values may only live in
    /// `RawOccurrence::secret` of the returned occurrences.
    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> { /* ... */ }
}
```

1. Declare the provider in the catalog in `core/registry.rs`: its name, scope, capabilities,
   options (name, required, description) and the permissions it needs. `ssi providers` prints it.
2. Add the options to `SourceConfig` in `config.rs`, so the provider can be declared in
   `ssi.yaml`, and a variant to `ConnectCommand` in `cli/mod.rs` for `ssi connect <provider>`.
3. In `discover`, build `RawOccurrence` values. Set `provider`, `storage_kind` (add it to
   `storage_kinds` in `models/common.rs`), `resource_type`, `resource_id`, `location`, `field`,
   tags and timestamps. Read values only when the source has `read_values` enabled, and put them
   in `secret`: the normalizer fingerprints and drops them.
4. Respect `ctx.max_resources`, report skipped scope with `discovery.note(...)` and
   `discovery.partial = true`, record API calls with `discovery.event(...)`, and never include a
   response body in an error.
5. Add tests against the mock API in `connectors/test_support.rs`, following `github.rs`.
