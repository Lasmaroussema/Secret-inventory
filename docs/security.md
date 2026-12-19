# Security

SSI reads credentials for a living, so its own behaviour matters as much as what it finds. This
document states what the tool does with a secret value, what it keeps, where it talks to the
network, and what it does not protect against.

- [Guarantees](#guarantees)
- [The life of a secret value](#the-life-of-a-secret-value)
- [Fingerprints and the key](#fingerprints-and-the-key)
- [What the database holds](#what-the-database-holds)
- [Network](#network)
- [Permissions SSI asks for](#permissions-ssi-asks-for)
- [How this is tested](#how-this-is-tested)
- [Threat model](#threat-model)
- [Hardening checklist](#hardening-checklist)

## Guarantees

1. **No plaintext secret value is ever written, printed or logged.** Not to the database, not to
   the WAL or shared-memory files, not to stdout or stderr, not to an export file, not to an error
   message, not in debug traces.
2. **Every remote call is read-only.** Connectors issue `GET` and `LIST` requests only. There is no
   code path that calls a create, update or delete API.
3. **A scan never changes what it scans.** Files are read, never written. The scan does not run,
   for example, `terraform` or `kubectl`.
4. **No network access unless a remote source is configured.** With filesystem sources only, SSI
   opens no connection.
5. **Values of remote secrets are read only on request.** Kubernetes, AWS, GitLab and Vault are
   inventoried from metadata unless `--read-values` is given.
6. **Tokens come from environment variables** named in the configuration, are held in memory for
   the duration of the scan, and are never stored or printed. Error messages carry a status code
   and the name of the call, never a request or response body.
7. **Exports redact fingerprints** (12 characters) unless `--unredacted` is given.

## The life of a secret value

```
 file / API response
        │  read into memory (zeroed on drop)
        ▼
  classifier ──► RawOccurrence.secret        (Zeroizing<String>, in memory only)
        │
        ▼
  normalizer ──► HMAC-SHA-256(value, key) ──► fingerprint
        │        optional: one verification request with --verify
        ▼
     drop(secret)                             (the buffer is overwritten with zeros)
        │
        ▼
  SQLite: fingerprint, location, metadata     (never the value)
```

- The value lives in a `Zeroizing<String>`: a buffer that is overwritten with zeros when it is
  dropped.
- The fingerprint is computed, then the value is dropped explicitly before anything else happens.
- The fingerprint is an HMAC, a one-way function under a random key: the value cannot be recovered
  from it.
- Files are read into a zeroed buffer as well. Decoded values (base64 `data` of a Kubernetes
  Secret, Docker `auth` entries, Terraform `secret_binary`) are decoded into zeroed buffers.
- Nothing is written to a temporary file.

## Fingerprints and the key

| Item | How it is built |
| --- | --- |
| Fingerprint of a value | `hmac-sha256:` + hex of `HMAC-SHA-256(key, "value" ‖ 0x00 ‖ value)` |
| Fingerprint of a resource (value not read) | `hmac-sha256:` + hex of `HMAC-SHA-256(key, "resource" ‖ 0x00 ‖ provider ‖ \| ‖ resource type ‖ \| ‖ resource id ‖ \| ‖ location ‖ \| ‖ field)` |
| Credential id | `cred_` + the first 16 hex characters of `HMAC-SHA-256(key, "credential-id" ‖ 0x00 ‖ fingerprint)` |
| Occurrence key | `occ_` + the first 32 hex characters of SHA-256 of `provider ‖ resource type ‖ resource id ‖ location ‖ field` (no secret involved) |
| Key | 256 random bits, generated on the machine at first use |
| Key id | the first 16 hex characters of SHA-256(key) |

The domain prefixes (`value`, `resource`, `credential-id`) followed by a zero byte keep the three
kinds of input from colliding. Two copies of a value have the same fingerprint only under the same
key, which is why `ssi key rotate` starts a new correlation history.

**Where the key lives.** `fingerprint.key.json` in the data directory, next to the database:

```json
{
  "version": 1,
  "key_id": "4f3ac19018474d9f",
  "created_at": "2026-12-18T19:48:58Z",
  "key": "<base64 of the 32 key bytes>"
}
```

On Linux and macOS the file is created with mode `0600` and the database with `0600` too. On
Windows it inherits the ACLs of the user profile, which means: other administrators of the machine
can read it. `ssi init` warns when the key file is readable by others (POSIX).

**Rotating the key.** `ssi key rotate --confirm` writes a new key, keeps the previous one as
`fingerprint.key.json.bak-<timestamp>` and registers the new key in the database. Earlier snapshots
stay readable, but their values can no longer be compared with later ones: `ssi diff` then compares
locations only and says so. Backups contain the old key: delete them once every source has been
rescanned if you do not need the old correlation.

**What the key is for.** It turns "are these two copies the same secret?" into a comparison of two
hashes without keeping the secret. Without the key, the database does not let anyone confirm a
guessed value: an attacker who has a candidate secret cannot check it against the stored
fingerprints. **With both the database and the key file, they can**: compute the HMAC of the guess
and look it up. Treat the data directory accordingly.

## What the database holds

`ssi.db` is a SQLite database with these tables (`migrations/001_init.sql`):

| Table | Content |
| --- | --- |
| `fingerprint_keys` | Key ids and creation dates. **Not the keys**: the key bytes are only in the key file. |
| `sources` | Registered sources and their options (paths, regions, project ids; never tokens). |
| `scans`, `source_runs` | One row per scan and per source run: status, counts, durations, notes. |
| `credentials` | Fingerprint, key id, type, an optional redacted identity hint (for example `AKIA****DB8K`), first and last seen. |
| `occurrences` | One row per copy per scan: provider, storage kind, location, key name, environment and how it was determined, owner, rotation, validity, permissions, tags, metadata and evidence. |
| `dependencies` | Which workload or pipeline uses which occurrence. |
| `audits`, `findings` | Policy evaluations and their findings, with the policy hash. |
| `audit_log` | Sanitized log of scans, connector calls and key events. |

No column holds a secret value. `tags` and `metadata` are truncated (200 characters per value) so
that a provider cannot smuggle a payload into the inventory through a tag.

**The inventory is itself sensitive.** It is a map of where credentials live, who owns them and
which are expired or overdue: exactly what an attacker wants. Protect the data directory, and treat
exports the same way. A SARIF or CSV export lists file paths and key names, never values, but
still tells a reader where to look.

## Network

| Situation | Connections made |
| --- | --- |
| Filesystem sources only | none |
| `kubernetes` source | the API server of the kubeconfig context (read-only `GET`) |
| `aws` source | AWS API endpoints for the configured region (STS, Secrets Manager, SSM) |
| `github` source | `api.github.com`, or `--api-url` for GitHub Enterprise |
| `gitlab` source | `gitlab.com`, or `--url` |
| `vault` source | `--url` |
| `--verify` | **sends the token to its issuer** to ask whether it is still valid (see below) |
| Nothing else | no telemetry, no update check, no crash reporting, no usage statistics |

Every request has a timeout (20 seconds for verification, 30 seconds for the GitHub, GitLab and
Vault calls, 60 seconds for Vault listing and Kubernetes; the AWS SDK uses its own defaults) and a
10-second limit to connect, and carries the user agent `ssi/<version>`.

Authenticated HTTP endpoints must use HTTPS. SSI permits plain HTTP only for loopback addresses
such as `127.0.0.1` and `::1`, for local development and mock servers. URLs containing embedded
usernames or passwords are rejected. Kubernetes kubeconfigs that disable certificate verification
are rejected before SSI resolves or sends cluster credentials.

### What `--verify` does

`ssi scan --verify` is the only feature that sends a discovered secret value somewhere. For each
value that looks like a GitHub or GitLab token it makes **one** read-only request to that provider:

| Token | Request |
| --- | --- |
| GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, fine-grained `github_pat_`) | `GET {SSI_GITHUB_API_URL or https://api.github.com}/user` with the token as a bearer token |
| GitLab (`glpat-`) | `GET {SSI_GITLAB_URL or https://gitlab.com}/api/v4/user` with the token in the `PRIVATE-TOKEN` header |

HTTP 200 records the credential as `valid`, 401 as `invalid`, anything else leaves it `unknown`.
The token goes to its own issuer over TLS, which is where it would be sent anyway; still, it is a
transmission of a secret, so it is opt-in. Do not use it on a network you do not trust, and set
`SSI_GITHUB_API_URL` / `SSI_GITLAB_URL` for self-hosted instances so that a token is not sent to
the public service by mistake.

Without `--verify`, validity comes from metadata only: an expiry date in the past proves that a
credential is `expired`; nothing else is claimed. A future expiry date does **not** make a
credential `valid`.

## Permissions SSI asks for

| System | Minimum | Notes |
| --- | --- | --- |
| Filesystem | read access to the directory | nothing is executed |
| Kubernetes | `list` on Secrets, `list` on Pods | `get` on Secrets with `--read-values` |
| AWS | `secretsmanager:ListSecrets`, `secretsmanager:DescribeSecret`, `ssm:DescribeParameters`, `ssm:ListTagsForResource`, `sts:GetCallerIdentity` | `secretsmanager:GetSecretValue`, `ssm:GetParameter` with `--read-values` |
| GitHub | `repo` scope | `admin:org` for organization secrets |
| GitLab | `read_api` scope, Reporter role | Maintainer to read values |
| Vault | `list` and `read` on `<mount>/metadata/*`, `read` on `auth/token/lookup-self` | `read` on `<mount>/data/*` with `--read-values` |

Create a dedicated read-only identity for SSI. The examples are in
[connectors.md](connectors.md).

**One thing SSI may execute.** A kubeconfig can name an *exec* credential plugin, such as
`aws eks get-token`, which runs a local command to produce a token. SSI runs it when the source
allows it (the default), because that is how those clusters are reached. Pass `--no-exec` to
forbid it; the source then fails with a clear message if the kubeconfig needs a plugin.

## How this is tested

The guarantees are checked, not just stated. `tests/cli.rs` builds a project full of invented
credentials, drives the real executable through every command (including `-vv` and the JSON
output of every subcommand), and then:

- searches **every byte** of stdout and stderr, of the files written by `--out`, and of **every
  file in the data directory** (database, write-ahead log, shared-memory file, key file, key
  backups) for each invented value, in plain text, UTF-16, base64 and hex;
- checks that the AWS access key id is only shown redacted;
- snapshots sizes and modification times of the whole project before and after a scan and
  compares them.

In the unit tests, the remote connectors run against a local mock of each API, so no real
credential is needed to exercise them, and the fingerprint tests check that equal values collide
and different ones do not.

## Threat model

| Threat | Covered? | How |
| --- | --- | --- |
| A secret leaking through SSI's output or storage | yes | values are never written; asserted by the leak tests |
| A secret leaking through an error message | yes | HTTP errors keep only the status and the call; YAML/TOML parse errors of scanned files report only the position |
| A secret leaking through a log | yes | the audit log stores actions and outcomes only |
| SSI damaging the infrastructure | yes | read-only APIs; no writes anywhere |
| SSI exfiltrating a secret to a third party | yes | no telemetry; connections only to configured endpoints; `--verify` is opt-in |
| A tag or a variable name carrying a huge payload into the database | partly | tag values are truncated to 200 characters |
| Someone reading the inventory | **no** | the data directory is a map of your credentials: protect it with file permissions and disk encryption |
| Someone with the database **and** the key confirming guessed values | **no** | inherent to keyed fingerprints: protect the key file; rotate it if it leaks |
| A malicious file in a scanned directory | partly | files are only read and parsed as text, never executed; the parsers are ordinary Rust parsers and can have bugs like any parser, so do not scan untrusted directories on a machine that holds other secrets |
| A compromised dependency | **no** | dependencies are pinned in `Cargo.lock`; audit them like any other tool you run with read access to secrets |
| A malicious kubeconfig exec plugin | by choice | SSI runs the plugin named in the kubeconfig unless `--no-exec` is given |
| Secrets visible to the SSI process | **no** | SSI reads plaintext values to fingerprint them: it must run as a user allowed to read them, and the values exist in its memory while it runs |
| Another process reading SSI's memory | **no** | out of scope: values are zeroed when dropped, not while in use; do not run SSI on a machine you do not trust, and never enable core dumps for it |
| A remote provider lying about metadata | **no** | SSI records what it is told and says where each fact came from |

## Hardening checklist

- Run SSI as a dedicated, unprivileged user that can read the files and has read-only API roles.
- Keep the data directory on an encrypted disk; `ssi key status` shows where it is.
- Do not commit `ssi.db`, `fingerprint.key.json` or exports. The project's `.gitignore` lists them.
- Use metadata-only mode (`--metadata-only`, and leave `--read-values` off) wherever you do not
  need correlation.
- Use a Reporter token for GitLab: it cannot read variable values, so none are even returned.
- Pass `--no-exec` to the Kubernetes source if kubeconfig plugins should not run. SSI rejects
  kubeconfigs that disable TLS certificate verification.
- Leave `--verify` off unless you accept sending tokens to their issuer.
- After `ssi key rotate`, delete `fingerprint.key.json.bak-*` once every source has been rescanned.
- Treat SARIF uploads like the inventory: they go to the code-scanning platform you configure.
