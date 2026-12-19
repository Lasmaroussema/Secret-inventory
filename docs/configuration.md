# Configuration

SSI needs no configuration file. This page lists everything that can be configured, where it
lives, and what the defaults are.

- [Configuration file `ssi.yaml`](#configuration-file-ssiyaml)
- [Declaring sources in `ssi.yaml`](#declaring-sources-in-ssiyaml)
- [Data directory](#data-directory)
- [Environment variables](#environment-variables)
- [Exit codes in scripts](#exit-codes-in-scripts)
- [Output streams](#output-streams)

## Configuration file `ssi.yaml`

| | |
| --- | --- |
| Location | `./ssi.yaml` or `./ssi.yml` in the working directory, or the file given with `--config` / `SSI_CONFIG` |
| Format | YAML |
| Purpose | Everything a team wants to keep in version control: declared sources, mappings, exclusions, which policy to apply |
| Must never contain | credentials; connector tokens always come from environment variables |

Unknown keys are rejected with the line and column of the problem, so a typo is an error and not a
setting that is silently ignored.

```yaml
policy: policies/team.yaml

exclude:
  - "**/testdata/**"
  - "**/*.min.js"

max_file_size: 4194304

environment:
  tag_keys: [environment, env]
  mappings:
    by_path:
      "staging/*": staging
      "prod/*": production
    by_resource:
      "payments-*/*": production
    by_namespace:
      "team-*-dev": development
    by_account: {}
    by_cluster: {}

ownership:
  tag_keys: [owner, team]
  mappings:
    by_path:
      "services/payments/*": payments-team
    by_resource: {}
    by_namespace: {}
    by_account: {}
    by_cluster: {}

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

| Key | Default | Description |
| --- | --- | --- |
| `policy` | the built-in policy | Policy file used by `scan` and `audit` when `--policy` is not given. The path is relative to the configuration file. |
| `exclude` | `[]` | Glob patterns skipped by **every** filesystem source, relative to the root of each source. |
| `max_file_size` | `2097152` (2 MiB) | Largest file the filesystem connector reads. Clamped to 1 KiB … 64 MiB. |
| `environment.tag_keys` | `[environment, env]` | Keys of tags, labels and annotations whose value names the environment. Matched case-insensitively. |
| `environment.mappings` | empty | Explicit environment assignments. |
| `ownership.tag_keys` | `[owner, team, business-owner, technical-owner, infra-owner, maintainer, maintainers]` | Keys of tags, labels and annotations that name the owning team. |
| `ownership.mappings` | empty | Explicit ownership assignments. They count as *confirmed* ownership. |
| `sources` | `[]` | Sources to scan, in addition to those added with `ssi connect`. |

### Mappings

A mapping is a glob and a value. Five scopes are available, checked from the most specific to the
least specific:

| Scope | Matched against | Example |
| --- | --- | --- |
| `by_namespace` | the Kubernetes namespace | `"team-*-dev": development` |
| `by_account` | the cloud account or subscription id | `"123456789012": production` |
| `by_cluster` | the Kubernetes API server URL | `"https://*.eks.amazonaws.com": production` |
| `by_resource` | the provider's resource id (`namespace/name`, ARN, `owner/repo`, secret path) | `"prod/*": production` |
| `by_path` | the location of the occurrence (file path and line, secret path) | `"staging/*": staging` |

For environments, the value is one of `development`, `testing`, `staging`, `production`, `shared`,
`unknown`; anything else is rejected with the offending value named. For ownership it is free text,
the name of a team.

An explicit mapping wins over tags and over naming conventions. Use it when the naming of a
project does not follow a convention, or to override a wrong tag.

## Declaring sources in `ssi.yaml`

Each entry under `sources` has a `provider` key that selects the options, a unique `name`, and the
options of the connector. The same options are documented by `ssi providers`.

| Provider | Keys |
| --- | --- |
| `filesystem` | `path` (required), `exclude` (list of globs), `read_values` (default `true`), `max_file_size` |
| `kubernetes` | `context`, `namespaces` (list), `kubeconfig`, `read_values` (default `false`), `allow_exec` (default `true`) |
| `aws` | `profile`, `region`, `services` (list: `secretsmanager`, `ssm`; default both), `read_values` (default `false`), `max_resources` (default 10 000) |
| `github` | `owner` (required), `repo`, `all_repos`, `token_env` (default `GITHUB_TOKEN`), `api_url`, `ca_cert` |
| `gitlab` | `url`, `project_id`, `group_id`, `token_env` (default `GITLAB_TOKEN`), `read_values` (default `false`), `ca_cert` |
| `vault` | `url` (required), `mount` (default `secret`), `path`, `namespace`, `token_env` (default `VAULT_TOKEN`), `read_values` (default `false`), `ca_cert` |

A source name is up to 64 letters, digits, `-`, `_` or `.`, and names must be unique.

**`ssi.yaml` and `ssi connect` together.** Sources from both places are used. A source declared in
`ssi.yaml` replaces a source with the same name that was added with `ssi connect` (SSI prints a
warning when that happens). Such a source cannot be enabled, disabled or removed with `ssi
sources`: edit the file. Paths given in `ssi.yaml` are relative to the working directory, like
paths given on the command line.

**Enable or disable a declared source.** Comment it out, or scan specific sources with
`ssi scan --source <name>`.

## Data directory

| | |
| --- | --- |
| Default | Windows: `%LOCALAPPDATA%\ssi` · Linux: `~/.local/share/ssi` · macOS: `~/Library/Application Support/ssi` |
| Override | `--data-dir <DIR>` or `SSI_DATA_DIR` |
| Contents | `ssi.db` (the inventory), `fingerprint.key.json` (the fingerprint key), and `ssi.db-wal` / `ssi.db-shm` while a command runs |

Use a separate data directory per inventory: for example one for the infrastructure repository and
one for a production cluster, so that their credentials are not correlated and their snapshots are
not mixed. `ssi key status` prints the location of the active data directory.

The data directory is sensitive: see [security.md](security.md). Never commit it.

## Environment variables

| Variable | Used by | Description |
| --- | --- | --- |
| `SSI_DATA_DIR` | every command | Same as `--data-dir`. |
| `SSI_CONFIG` | every command | Same as `--config`. |
| `NO_COLOR` | every command | When set and not empty, same as `--no-color`. Colors are disabled automatically when the output is not a terminal. |
| `GITHUB_TOKEN` | `github` source | The token, unless `token_env` names another variable. |
| `GITLAB_TOKEN` | `gitlab` source | The token, unless `token_env` names another variable. |
| `VAULT_TOKEN` | `vault` source | The token, unless `token_env` names another variable. |
| `VAULT_ADDR` | `vault` source | The Vault address, used when `url` is not given. |
| `KUBECONFIG` | `kubernetes` source | Path to the kubeconfig, used when `kubeconfig` is not given. The first entry is used. |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`, `AWS_REGION`, `AWS_DEFAULT_REGION` | `aws` source | The standard AWS provider chain. SSI adds nothing of its own. |
| `SSI_GITHUB_API_URL` | `--verify` | Where GitHub tokens are sent for verification. Default `https://api.github.com`. |
| `SSI_GITLAB_URL` | `--verify` | Where GitLab tokens are sent for verification. Default `https://gitlab.com`. |

Set a token for one command only:

```console
$ GITHUB_TOKEN=ghp_... ssi sources test org
```

## Exit codes in scripts

| Code | Meaning |
| --- | --- |
| `0` | Success. For `scan` and `audit`: no finding at or above `--fail-on`. |
| `1` | Findings at or above `--fail-on` (default `high`). |
| `2` | Configuration or execution error. |
| `3` | The scan completed only partially. |

A robust wrapper treats `3` as a failure too, since the inventory is incomplete:

```bash
ssi scan --fail-on high
code=$?
case $code in
  0) echo "no violations" ;;
  1) echo "violations found" >&2; exit 1 ;;
  *) echo "ssi could not complete the scan (exit $code)" >&2; exit "$code" ;;
esac
```

```powershell
ssi scan --fail-on high
if ($LASTEXITCODE -ne 0) { throw "ssi scan failed with exit code $LASTEXITCODE" }
```

## Output streams

| Stream | Carries |
| --- | --- |
| stdout | Results: tables, JSON, CSV, DOT. `--quiet` does not affect it. |
| stderr | Progress ("scanning source ..."), warnings, hints after errors, `-v` and `-vv` detail. |

So `ssi inventory list --format json > inventory.json 2> inventory.log` gives a clean JSON file and
a readable log. `--json` outputs are printed with `--quiet` as well.
