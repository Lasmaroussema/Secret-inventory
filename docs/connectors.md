# Connectors

A *connector* knows how to read one kind of infrastructure. Each one is listed by `ssi providers`
with its status, its options and the permissions it needs:

```console
$ ssi providers
+------------+-----------+----------+----------+--------+-------------+--------------+
| CONNECTOR  | STATUS    | PRIORITY | METADATA | VALUES | PERMISSIONS | DEPENDENCIES |
+====================================================================+
| filesystem | available | P0       | yes      | yes    | yes         | yes          |
| kubernetes | available | P0       | yes      | yes    | -           | yes          |
| aws        | available | P0       | yes      | yes    | -           | -            |
| github     | available | P1       | yes      | -      | -           | yes          |
| gitlab     | available | P1       | yes      | yes    | -           | yes          |
| vault      | available | P1       | yes      | yes    | -           | -            |
| azure      | planned   | P2       | yes      | -      | -           | -            |
| gcp        | planned   | P2       | yes      | -      | -           | -            |
| jenkins    | planned   | P2       | yes      | -      | -           | -            |
+------------+-----------+----------+----------+--------+-------------+--------------+
```

*METADATA*: names, tags and timestamps are inventoried. *VALUES*: the connector can fingerprint
secret values. *PERMISSIONS*: it can collect the permissions granted to the credential.
*DEPENDENCIES*: it can tell which workload uses the credential.

The `aws` row reads *not built* when the binary was built without the AWS SDK
(`--no-default-features`).

> **Tested against mocks.** The five remote connectors have automated tests that run against a
> local mock of each API. They have **not** been run against a live cluster, AWS account, GitHub,
> GitLab or Vault instance from this project. Run `ssi sources test <name>` first, start with the
> default metadata-only mode, and expect to adjust permissions.

## Rules every connector follows

- **Read-only.** Only `GET` and `LIST` requests. No connector calls a create, update or delete API.
- **Metadata by default.** A remote connector inventories names, tags and timestamps. It calls a
  "get value" API only when the source has `read_values` enabled.
- **Tokens come from the environment.** The name of the variable is configured, never the token.
  A token lives in memory for the duration of the scan and is never written anywhere.
- **Authenticated endpoints use TLS.** Configured remote API URLs must use HTTPS; plain HTTP is
  accepted only for loopback development and tests. Kubernetes endpoints with TLS verification
  disabled are rejected.
- **Errors carry no secrets.** HTTP errors are reduced to a status code and the name of the call.
  Response bodies are never included in errors or logs.
- **Bounded work.** Paging, the number of resources per run (`max_resources`, default 10 000) and
  file sizes are limited, so a scan of a large installation cannot run forever.
- **A failure is scoped.** A source that fails does not abort the scan of the others; the scan is
  reported as *partial* and exits with code `3`.
- **Unreadable scope is reported.** When a connector cannot cover everything it was asked for
  (a denied namespace, a page limit), it says so in the notes of the source run and the scan is
  *partial*.

Register a source with `ssi connect <provider> ...` or in `ssi.yaml`. Check it without scanning:

```console
$ ssi sources test production
Testing source `production` (kubernetes) with a read-only call…
ok source `production`: authenticated as context prod at https://ABC123.gr7.eu-west-1.eks.amazonaws.com
```

- [filesystem](#filesystem)
- [kubernetes](#kubernetes)
- [aws](#aws)
- [github](#github)
- [gitlab](#gitlab)
- [vault](#vault)
- [Planned connectors](#planned-connectors)
- [Storage kinds](#storage-kinds)

## filesystem

Scans a directory tree on the machine where `ssi` runs. This is the connector to start with.

```console
$ ssi connect filesystem ./infrastructure --name repo --exclude "**/testdata/**"
```

| Option | Description |
| --- | --- |
| `<PATH>` (required) | Directory to scan. The path is relative to the working directory, and locations are recorded relative to it. |
| `--name <NAME>` | Unique source name. Default: `filesystem`. |
| `--exclude <GLOB>` (repeatable) | Glob patterns to skip, relative to the path. Combined with `exclude` from `ssi.yaml`. |
| `--metadata-only` | Record that a file contains credentials without reading the values. Copies cannot be correlated. |

Two more options are available when the source is declared in `ssi.yaml`: `read_values: false`
(the same as `--metadata-only`) and `max_file_size` (largest file to read; default from
`max_file_size` in `ssi.yaml`, else 2 MiB; range 1 KiB to 64 MiB).

**What it reads.** A file is matched to a parser by its name:

| File | How it is read | Storage kind |
| --- | --- | --- |
| `.env`, `.env.*`, `*.env`, `.envrc` | Line by line, `KEY=value` | `dotenv_file` |
| `.tfstate`, `.tfstate.json` | Terraform state: secret versions, SecureStrings, random passwords, IAM access keys, Kubernetes Secrets and ConfigMaps; IAM policies are linked to the access keys | `terraform_state` |
| `*.pem`, `*.key`, `*.ppk`, `*.p8`, `id_rsa`, `id_ed25519`, ... | Private key blocks | `private_key_file` |
| `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx` | Not decrypted: recorded as an encrypted bundle | `keystore_file` |
| `$ANSIBLE_VAULT` files | Not decrypted: recorded as encrypted | `ansible_vault` |
| `.netrc`, `_netrc`, `.pgpass` | Parsed per line | `dotenv_file` |
| `*.yaml`, `*.yml` | Parsed as YAML. `kind: Secret` documents are read as Kubernetes Secrets; workloads and Compose files provide relationships | `kubernetes_manifest` for Secrets, `config_file` otherwise |
| `*.json`, `*.toml`, `*.ini`, `.npmrc`, `.pypirc` | Parsed and walked key by key | `config_file` |
| Source files (`.py`, `.js`, `.go`, `.tf`, ...), `Dockerfile`, `Jenkinsfile` | Known credential formats and `password = "..."` style assignments | `source_code` |
| Everything else | Known credential formats in the raw text | `document` |

**What counts as a credential.** Two signals, used alone or together:

1. *The key name.* `DB_PASSWORD`, `aws_secret_access_key`, `client-key-data`: the whole value is
   the secret. Keys that name a reference are excluded: `secret_name`, `password_file`,
   `secretKeyRef`, `imagePullSecrets` hold locations, not secrets.
2. *The value format.* A GitHub or GitLab token, a Slack token, an AWS key, a JWT, a private key, a
   Stripe or OpenAI key, a URL with an embedded password, and similar well-known formats are
   recognized wherever they appear, even in a document.

Values that are templates are **not** reported as credentials: `changeme`, `<your-key>`,
`${DB_PASSWORD}`, `%VAR%`, `xxxx`, and the example keys printed in provider documentation
(`AKIAIOSFODNN7EXAMPLE`). They are kept in the inventory flagged as placeholders, hidden by
default (`--include-placeholders` shows them) and they never raise a finding.

**What is skipped.** `.git`, `node_modules`, `vendor`, `target`, `build`, `dist`, `.terraform`,
`.venv`, `__pycache__`, `.idea`, `.vscode` and similar dependency and build directories; symbolic
links are not followed; binary files and files above the size limit are not read.

**Relationships.** A Kubernetes workload manifest (Deployment, StatefulSet, DaemonSet, Job,
CronJob, Pod) is linked to the Secrets it references through `secretKeyRef`, `secretRef`,
`imagePullSecrets` and secret volumes. A Docker Compose file links each service to its `env_file`
and to the secrets it mounts. A Compose `env_file` that points outside the scan root is ignored.

**Dates.** A file's modification time is recorded. When nothing better is known, the rotation
deadline counts from it, which is the most recent time the value can have changed: the deadline is
then an estimate, and the evidence says so.

**Permissions.** Read access to the directory. Nothing is executed and nothing is modified; the
end-to-end tests verify that a scan leaves the tree byte-for-byte unchanged, timestamps included.

## kubernetes

Lists Secrets through the Kubernetes API and links each one to the workloads that use it.

```console
$ ssi connect kubernetes --context prod --namespace payments --namespace platform --name production
```

| Option | Description |
| --- | --- |
| `--name <NAME>` | Unique source name. Default: `kubernetes`. |
| `--context <CONTEXT>` | kubeconfig context. Default: the current context of the kubeconfig. |
| `--kubeconfig <FILE>` | kubeconfig file. Default: `$KUBECONFIG`, then `~/.kube/config`. |
| `--namespace <NS>` (repeatable) | Namespaces to inspect. Default: every namespace the identity can list. |
| `--read-values` | Read Secret values to fingerprint them. Needs `get` on Secrets. Default: off. |
| `--no-exec` | Do not run kubeconfig *exec* credential plugins such as `aws eks get-token`. Default: they are allowed. |

**Authentication.** Everything a kubeconfig supports: tokens, `tokenFile`, client certificates and
exec credential plugins. The deprecated `auth-provider` (for example `gcp`) configuration is not
supported: use an exec plugin or a token instead. Use `--no-exec` to forbid running plugins if
that matters to you.

**What it reads.** For each Secret: name, namespace, type, the names of its data keys, labels,
annotations (the `kubectl.kubernetes.io/last-applied-configuration` annotation is dropped, since it
contains the values), creation time and an expiry annotation if there is one. Then every pod, to
find which workloads reference which Secrets. With `--read-values`, the values are read to
fingerprint them and to classify each key.

A Secret whose values were not read, or whose keys match no known credential format, is inventoried
from its metadata only. Its identity is then the Secret itself, not its value: it cannot be
correlated with copies found elsewhere, and the inventory says so.

**Permissions (read-only).**

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ssi-readonly
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["list"]
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["list"]
  # Only with --read-values:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
```

Use a Role per namespace instead of a ClusterRole to narrow the scope; SSI adapts when listing
all namespaces is denied and reports the namespaces it could not read.

**Relationships.** Each Secret is linked to the controller of the pods that reference it, for
example `Deployment/api`, through environment variables, `envFrom`, `imagePullSecrets` and
volumes. A Secret that no discovered pod references gets the `unreferenced_secret` rule (info).

## aws

AWS Secrets Manager and Systems Manager Parameter Store (SecureString parameters).

```console
$ ssi connect aws --profile platform --region eu-west-1 --service secretsmanager --service ssm
```

| Option | Description |
| --- | --- |
| `--name <NAME>` | Unique source name. Default: `aws`. |
| `--profile <PROFILE>` | Shared credentials profile. Default: the default provider chain. |
| `--region <REGION>` | AWS region. Default: the configured region. |
| `--service <SERVICE>` (repeatable) | `secretsmanager`, `ssm` or both. Default: both. |
| `--read-values` | Call `GetSecretValue` and `GetParameter` to fingerprint values. Default: off. |

When the source is declared in `ssi.yaml`, `max_resources` (default 10 000) bounds the number of
resources read per run.

**Authentication.** The usual AWS provider chain: environment variables, a shared credentials
profile, an instance or pod role. SSI calls `sts:GetCallerIdentity` once and records the ARN as the
identity of the scan. Temporary credentials from a role are fine; nothing is cached by SSI.

**What it reads.** Secrets Manager: the name, ARN, tags, KMS key, rotation rules and timestamps of
every secret. Parameter Store: the name, type, tags and timestamps of every SecureString parameter.
`String` and `StringList` parameters are ignored, unless the parameter name itself looks like a
credential. With `--read-values`, a secret's payload is read to fingerprint it; a JSON payload is
split key by key, so each entry of a secret is its own credential.

**Permissions (read-only IAM).**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SSIInventory",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:ListSecrets",
        "secretsmanager:DescribeSecret",
        "ssm:DescribeParameters",
        "ssm:ListTagsForResource",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    },
    {
      "Sid": "SSIReadValues",
      "Effect": "Allow",
      "Action": ["secretsmanager:GetSecretValue", "ssm:GetParameter"],
      "Resource": "*"
    }
  ]
}
```

The second statement is needed only with `--read-values`. Narrow `Resource` to the ARN patterns
of the secrets SSI should see.

**An optional part of the binary.** The AWS SDK for Rust is compiled in by default and accounts
for about a third of the crates in a build. `cargo build --release --no-default-features` leaves
it out; `ssi providers` then lists `aws` as *not built`, and an `aws` source is refused with a
message that says so instead of being scanned.

## github

GitHub Actions secrets, for GitHub.com and GitHub Enterprise (GHES).

```console
$ ssi connect github --owner acme --repo payments --token-env GITHUB_TOKEN
$ ssi connect github --owner acme --all-repos --token-env GITHUB_TOKEN --name org
```

| Option | Description |
| --- | --- |
| `--owner <OWNER>` (required) | Organization or user that owns the repositories. |
| `--repo <REPO>` | One repository to inspect. |
| `--all-repos` | Every repository of the owner. Give one of `--repo` or `--all-repos`. |
| `--token-env <VAR>` | Environment variable holding the token. Default: `GITHUB_TOKEN`. |
| `--api-url <URL>` | API base URL for GHES. Default: `https://api.github.com`. |
| `--ca-cert <FILE>` | PEM file with a private certificate authority, for GHES. |

**What it reads.** The name and timestamps of every Actions secret of the repository, of each of
its deployment environments, and of the organization. **GitHub never returns the value of an
Actions secret**, so this connector always works from metadata: identity is the secret itself, and
a GitHub secret can never be correlated with a copy found elsewhere.

**Relationships.** The repository's workflow files are read (up to 50 per repository), and each
secret is linked to the workflows that reference it through `${{ secrets.NAME }}`.

**Permissions.** A fine-grained or classic token with the `repo` scope for repository secrets and
workflow files, and `admin:org` for organization secrets. Missing permissions are reported as
notes and make the scan *partial*; they do not abort it.

## gitlab

CI/CD variables of a GitLab project or group, for gitlab.com and self-managed GitLab.

```console
$ ssi connect gitlab --url https://gitlab.example.com --project-id 42 --token-env GITLAB_TOKEN
$ ssi connect gitlab --group-id 7 --token-env GITLAB_TOKEN --name platform
```

| Option | Description |
| --- | --- |
| `--name <NAME>` | Unique source name. Default: `gitlab`. |
| `--url <URL>` | GitLab base URL. Default: `https://gitlab.com`. |
| `--project-id <ID>` | Numeric project id. Give one of `--project-id` or `--group-id`. |
| `--group-id <ID>` | Numeric group id. |
| `--token-env <VAR>` | Environment variable holding the token. Default: `GITLAB_TOKEN`. |
| `--read-values` | Fingerprint the values of the variables. Default: off. |
| `--ca-cert <FILE>` | PEM file with a private certificate authority. |

**What it reads.** Every CI/CD variable of the project or group: key, environment scope, and
whether GitLab masks, hides or protects it. A variable is inventoried as a credential when its
key looks like one (`DEPLOY_TOKEN`, `DB_PASSWORD`) or when GitLab masks it, since masking is only
possible for values GitLab treats as secret. `APP_NAME` is not a credential.

**About values.** GitLab's API returns the value of every variable to any token with the
Maintainer role, whether or not SSI asks for them. SSI discards them unless `--read-values` is
given. To avoid this, use a token with the Reporter role: it reads metadata and gets no values.

**Relationships.** Each variable is linked to the pipelines it is exposed to: a `pipeline`
dependency whose detail records the variable's environment scope (for example
`environment_scope: production`). SSI does not read `.gitlab-ci.yml`.

**Permissions.** A token with the `read_api` scope. Reporter is enough for metadata; Maintainer is
required to read values.

## vault

HashiCorp Vault, KV v2 engine.

```console
$ ssi connect vault --url https://vault.example.com --mount secret --path payments --token-env VAULT_TOKEN
```

| Option | Description |
| --- | --- |
| `--url <URL>` (required) | Vault address, or the `VAULT_ADDR` environment variable. |
| `--name <NAME>` | Unique source name. Default: `vault`. |
| `--mount <PATH>` | KV v2 mount point. Default: `secret`. |
| `--path <PREFIX>` | Only list secrets below this path. |
| `--namespace <NAME>` | Vault Enterprise namespace. |
| `--token-env <VAR>` | Environment variable holding the token. Default: `VAULT_TOKEN`. |
| `--read-values` | Read secret data to fingerprint values. Default: off. |
| `--ca-cert <FILE>` | PEM file with a private certificate authority. |

**What it reads.** The token is checked with `auth/token/lookup-self`; its display name and the
server address are recorded as the identity of the scan. Secrets are listed recursively through the
metadata endpoint (up to 32 levels deep): creation time, the current version, whether that version
was destroyed, the automatic deletion delay (`delete_version_after`), the version limit and the
custom metadata, which SSI reads as tags (so `environment` and `owner` in custom metadata are
picked up). A destroyed secret is recorded as destroyed and its value is never requested. With
`--read-values`, the data of each secret is read to fingerprint it, key by key.

**Permissions (read-only policy).**

```hcl
path "secret/metadata/*" {
  capabilities = ["list", "read"]
}
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
# Only with --read-values:
path "secret/data/*" {
  capabilities = ["read"]
}
```

Replace `secret` with your mount point, and narrow the paths to what SSI should see.

## Planned connectors

These are listed by `ssi providers` and cannot be registered yet. `ssi connect` refuses them with
a clear error.

| Connector | Scope | Status |
| --- | --- | --- |
| `azure` | Azure Key Vault secrets and keys | planned |
| `gcp` | Google Secret Manager | planned |
| `jenkins` | Jenkins credentials | planned |

A connector is one module in `src/connectors/` that implements two methods, `authenticate` and
`discover`; the registry in `src/core/registry.rs` declares its options and permissions. See
[architecture.md](architecture.md#writing-a-connector).

## Storage kinds

A storage kind describes *how* a copy of a credential is stored. Policies use them in
`approved_storage`. `ssi providers` prints the same list.

| Storage kind | Description |
| --- | --- |
| `dotenv_file` | `.env` style files on disk, including `.netrc` and `.pgpass` |
| `config_file` | YAML, JSON, TOML and INI configuration files |
| `kubernetes_manifest` | Kubernetes Secret manifests checked into files |
| `source_code` | Source code files |
| `document` | Documentation, logs and other free text files |
| `private_key_file` | PEM and raw private key files |
| `keystore_file` | Binary keystores (PKCS#12, JKS) |
| `ansible_vault` | Ansible Vault encrypted files |
| `terraform_state` | Terraform state files |
| `aws_secrets_manager` | AWS Secrets Manager |
| `aws_parameter_store` | AWS Systems Manager Parameter Store (SecureString) |
| `kubernetes_secret` | Kubernetes Secrets |
| `hashicorp_vault` | HashiCorp Vault KV v2 |
| `github_actions_secret` | GitHub Actions secrets |
| `gitlab_ci_variable` | GitLab CI/CD variables |
| `azure_key_vault` | Azure Key Vault (planned connector) |
| `gcp_secret_manager` | GCP Secret Manager (planned connector) |
| `jenkins_credential` | Jenkins credentials (planned connector) |
