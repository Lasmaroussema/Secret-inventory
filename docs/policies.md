# Policies

A policy is a YAML file that says what an acceptable credential looks like in your organisation:
where it may be stored, what must be known about it, how often it must be rotated and how serious
each problem is. `ssi scan` and `ssi audit` evaluate it against a snapshot and produce *findings*.

```console
$ ssi policy default --out policies/default.yaml     # start from the built-in policy
$ ssi policy validate policies/default.yaml          # check a change before using it
$ ssi scan --policy policies/default.yaml            # or point `policy:` in ssi.yaml at it
```

- [Anatomy of a policy](#anatomy-of-a-policy)
- [Approved storage](#approved-storage)
- [Rules per environment](#rules-per-environment)
- [The twelve rules](#the-twelve-rules)
- [Rotation policy](#rotation-policy)
- [Severity overrides](#severity-overrides)
- [Risk score](#risk-score)
- [Findings](#findings)
- [Examples](#examples)

## Anatomy of a policy

```yaml
api_version: v1                      # always v1
description: >-
  Baseline governance. Managed secret stores are approved everywhere, ...

approved_storage:                    # which storage kinds are allowed, per environment
  production: [aws_secrets_manager, hashicorp_vault, kubernetes_secret]
  ...

storage_classes:                     # groups of storage kinds used by the rules
  plaintext_files: [dotenv_file, config_file, ...]
  git_storage: []
  encrypted_stores: [ansible_vault, keystore_file]

rules:                               # which requirements apply, per environment
  all:
    require_approved_storage: true
  production:
    forbid_plaintext_files: true
    ...

rotation_policy:                     # rotation deadlines
  warn_before_days: 14
  default_max_age_days: 180
  by_type: { password: 90, ... }
  by_environment: { production: 90 }

severity:                            # severity per rule, per environment
  unapproved_storage: { default: medium, production: critical }
```

| Key | Required | Description |
| --- | --- | --- |
| `api_version` | yes | Must be `v1`. |
| `description` | no | Free text, shown by `ssi policy validate`. |
| `approved_storage` | yes | A list of storage kinds for every environment (the list may be empty). |
| `storage_classes` | no | Groups of storage kinds. **Empty when omitted**: copy them from the default policy if you use `forbid_plaintext_files`. |
| `rules` | no | Requirement switches per environment. All default to `false`. |
| `rotation_policy` | no | Rotation deadlines. Default: 180 days for everything, warn 14 days before. |
| `severity` | no | Severity overrides. Default: see [the rules table](#the-twelve-rules). |

Unknown keys and unknown values are rejected: `ssi policy validate` reports the location of the
problem and `ssi scan` exits with code `2` instead of running with a policy you did not intend.

List every environment under `approved_storage`. An environment that is missing, or that has an
empty list, cannot be checked: with `require_approved_storage` on, every copy in that environment
gets an `unapproved_storage` finding that says so, so that a missing list is never mistaken for
"anything goes".

## Approved storage

`approved_storage` maps each environment to the storage kinds that are acceptable there. A copy of
a credential is approved when the storage kind it was found in is in the list for **its**
environment. The storage kinds are listed by `ssi providers` and described in
[connectors.md](connectors.md#storage-kinds).

The environment is the one resolved for that *occurrence*, not the primary environment of the
credential. A password found in `prod/.env` (production) and in `config/app.yaml` (unknown) is
checked against the production list for the first copy and against the `unknown` list for the
second.

## Rules per environment

`rules` holds five switches. They can be set for `all` and overridden per environment; a switch
that is not mentioned keeps the value given for `all`.

| Switch | Effect when `true` |
| --- | --- |
| `require_approved_storage` | SSI001 fires for every copy stored in a kind that is not approved for its environment. |
| `forbid_plaintext_files` | SSI002 fires for every copy whose value is readable and whose storage kind is in `storage_classes.plaintext_files`. |
| `forbid_git_storage` | SSI003 fires for every copy inside a Git working tree, or in a storage kind listed in `storage_classes.git_storage`. |
| `require_owner` | SSI004 fires for every credential without an owner. |
| `require_expiration_or_rotation_policy` | SSI005 fires for every credential for which neither an expiry nor a rotation deadline could be derived. |

The other seven rules are not switches: they depend on what was discovered, not on a setting.

```yaml
rules:
  all:
    require_approved_storage: true
  production:
    forbid_plaintext_files: true
    forbid_git_storage: true
    require_owner: true
    require_expiration_or_rotation_policy: true
  staging:
    require_owner: true
```

`storage_classes` has **no built-in defaults**: a policy that omits it has three empty groups, so
`plaintext_storage` cannot fire (the `git_storage` rule still fires through the "inside a Git
working tree" tag). `ssi policy validate` rejects a policy that forbids plaintext files while
`plaintext_files` is empty, because the requirement could never be enforced. The values used by the
default policy:

| Class | Default storage kinds | Used by |
| --- | --- | --- |
| `plaintext_files` | `dotenv_file`, `config_file`, `kubernetes_manifest`, `source_code`, `document`, `private_key_file`, `terraform_state` | SSI002 |
| `git_storage` | *(empty)* | SSI003 |
| `encrypted_stores` | `ansible_vault`, `keystore_file` | information; encrypted stores have no rotation deadline |

## The twelve rules

| ID | Name | Fires when | Default severity |
| --- | --- | --- | --- |
| SSI001 | `unapproved_storage` | The storage kind of a copy is not in `approved_storage` for its environment. | medium; high in staging; critical in production |
| SSI002 | `plaintext_storage` | The environment forbids plaintext files and the copy holds the value in readable form. | high; critical in production |
| SSI003 | `git_storage` | The environment forbids Git storage and the copy is inside a Git working tree or in a `git_storage` kind. Not raised for a copy already reported by SSI002. | low; medium in staging; high in production |
| SSI004 | `missing_owner` | The environment requires an owner and none is known. An *inferred* owner counts as an owner. | low; medium in staging; high in production |
| SSI005 | `no_rotation_policy` | The environment requires a policy and neither an expiry date nor a rotation deadline could be derived. | low; high in production |
| SSI006 | `rotation_overdue` | The rotation deadline has passed. | high |
| SSI007 | `obsolete_credential` | The credential is expired (from expiry metadata) or invalid (from `--verify`) but is still present. | medium; high in production |
| SSI008 | `duplicate_credential` | The same value exists in more than one place. | medium |
| SSI009 | `cross_environment_duplicate` | The same value exists in more than one known environment, which lets a lower environment compromise a higher one. | medium; high in production |
| SSI010 | `excessive_permissions` | Policies attached to the credential grant a full wildcard (`*` or `*:*`) or an entire sensitive service (`iam:*`, `sts:*`, `kms:*`, `secretsmanager:*`, `s3:*`, `ec2:*`, `organizations:*`, `lambda:*`, `cloudformation:*`, `rds:*`, `dynamodb:*`, `eks:*`). Permissions are read from IAM policy documents found in Terraform state. | high |
| SSI011 | `unreferenced_secret` | A Kubernetes Secret is referenced by no pod discovered in its namespace, and the pod scan of that namespace was complete. | info |
| SSI012 | `conflicting_ownership` | Two copies of one credential carry different *confirmed* owners. | medium |

Placeholders never produce findings: examples from templates and from provider documentation are
inventoried, but skipped by the rule engine.

**Which environment a finding is reported for.** The credential-level rules (SSI004 to SSI010,
SSI012) use the credential's primary environment: the most sensitive environment among its copies,
where production > staging > shared > testing > development > unknown. The occurrence-level rules
(SSI001 to SSI003, SSI011) use the environment of the copy itself.

## Rotation policy

A rotation deadline (`rotation_due_at`) is derived for every credential from the first date that is
known:

1. the last rotation reported by the provider (AWS rotation rules, Vault versions, ...);
2. the creation time of the credential or of its resource;
3. the last modification time of the containing file or resource. This is an **estimate**: the
   value was written at or before that moment, so a deadline counted from it only reports
   `overdue` when the credential certainly is. The evidence of the deadline says that it is an
   estimate, with medium confidence.

The deadline is that date plus the maximum age:

```yaml
rotation_policy:
  warn_before_days: 14           # `due_soon` from this many days before the deadline
  default_max_age_days: 180      # when no type or environment rule applies
  by_type:
    aws_access_key: 90
    aws_secret_key: 90
    service_account_token: 90
    jwt: 30
    private_key: 365
    api_key: 365
    token: 90
    connection_string: 180
    password: 90
    generic_secret: 180
  by_environment:
    production: 90               # overrides the type rule for production credentials
```

A provider's own rotation interval (an AWS `automatically_after_days` rule) takes precedence over
the policy. Encrypted values that were not decrypted (Ansible Vault, keystores) get
`not_applicable`.

The resulting `rotation_status` is one of:

| Status | Meaning |
| --- | --- |
| `overdue` | The deadline has passed. SSI006 fires. |
| `due_soon` | The deadline is within `warn_before_days`. |
| `current` | The deadline is further away. |
| `unknown` | No date to count from. SSI005 may fire, when the environment requires a policy. |
| `not_applicable` | The value is encrypted and cannot be assessed. |

Expiry is tracked separately: `expires_at` is when the credential stops working, taken from an
expiry tag or annotation on the resource (`expires`, `expires-at`, `expiry`, `valid-until`, ...) or
from the `exp` claim of a JWT. An expiry date in the past makes the credential `expired` and fires
SSI007. A credential can be perfectly valid and overdue for rotation.

## Severity overrides

Each rule has a default severity per environment. Override it under `severity`, by rule name:

```yaml
severity:
  unapproved_storage: { default: medium, staging: high, production: critical }
  duplicate_credential: { default: low }
  missing_owner: { production: medium }     # other environments keep the default
```

`default` applies to every environment that is not listed. Values are `critical`, `high`, `medium`,
`low`, `info`.

The **exit code** of `scan` and `audit` is driven by severity: the command exits with `1` when at
least one finding is at or above `--fail-on` (default `high`). `ssi scan --fail-on medium` is
stricter, `--fail-on critical` is a gate that only stops on the worst findings.

## Risk score

Every credential gets a risk score, the sum of the weights of its findings, capped at 100:

| Severity | Points |
| --- | --- |
| critical | 40 |
| high | 25 |
| medium | 12 |
| low | 5 |
| info | 2 |

| Score | Risk level |
| --- | --- |
| 80 to 100 | `critical` |
| 45 to 79 | `high` |
| 15 to 44 | `medium` |
| 1 to 14 | `low` |
| 0 | `none` |

`ssi inventory list` sorts by risk, and `--min-risk high` keeps only the credentials at or above a
level.

## Findings

A finding is one rule broken by one credential, or by one copy of it:

```json
{
  "id": "SSI001-a9ecbd8a",
  "rule_id": "SSI001",
  "rule_name": "unapproved_storage",
  "severity": "critical",
  "credential_id": "cred_3ffa8ff84a18afda",
  "occurrence_key": "occ_70869c6d28611f4f18b4d186cd2f274e",
  "environment": "production",
  "confidence": "high",
  "explanation": "api_key credential cred_3ffa8ff84a18afda is stored as dotenv_file at prod/.env:2 ...",
  "recommendation": "Move the credential into an approved store and remove this copy, ...",
  "evidence": [ { "attribute": "policy", "method": "policy:d6a51fa99416:unapproved_storage", ... } ]
}
```

- `id` is derived from the rule, the credential and the copy, so the same problem has the same id
  in every audit. That is what lets `ssi diff` tell new findings from resolved ones.
- `evidence[0]` always names the policy and its SHA-256, so a finding can be traced to the exact
  policy text that produced it.
- `confidence` says how sure the rule is: `high` when the fact was read directly, `medium` or `low`
  when it depends on an estimate (rotation from a file timestamp, pods that could not all be
  listed).
- When several copies of one credential break the same rule, one finding is filed **per copy** for
  SSI001, SSI002, SSI003 and SSI011, and one finding **per credential** for the others.

## Examples

**A strict production policy.** Nothing in files, everything owned and rotated.

```yaml
api_version: v1
description: Strict production
approved_storage:
  production: [aws_secrets_manager, hashicorp_vault, kubernetes_secret]
  staging: [aws_secrets_manager, hashicorp_vault, kubernetes_secret]
  testing: [aws_secrets_manager, hashicorp_vault, kubernetes_secret, dotenv_file]
  development: [aws_secrets_manager, hashicorp_vault, kubernetes_secret, dotenv_file]
  shared: [aws_secrets_manager, hashicorp_vault, kubernetes_secret]
  unknown: [aws_secrets_manager, hashicorp_vault, kubernetes_secret]
rules:
  all:
    require_approved_storage: true
    require_owner: true
    require_expiration_or_rotation_policy: true
  production:
    forbid_plaintext_files: true
    forbid_git_storage: true
rotation_policy:
  warn_before_days: 30
  by_environment: { production: 60 }
severity:
  missing_owner: { default: medium, production: critical }
```

**Only inventory, no gate.** Useful to adopt SSI gradually: every storage kind is approved and
nothing is required, so only duplicates, rotation, validity and permission findings are reported.
Rotation findings are `high` by default, so the scan still exits with `1` when a rotation is
overdue; add `--fail-on critical`, or lower the severity of `rotation_overdue`, to observe without
gating.

```yaml
api_version: v1
description: Observe only
approved_storage:
  development: [dotenv_file, config_file, kubernetes_manifest, source_code, document, private_key_file, keystore_file, ansible_vault, terraform_state]
  testing: [dotenv_file, config_file, kubernetes_manifest, source_code, document, private_key_file, keystore_file, ansible_vault, terraform_state]
  staging: [dotenv_file, config_file, kubernetes_manifest, source_code, document, private_key_file, keystore_file, ansible_vault, terraform_state]
  production: [dotenv_file, config_file, kubernetes_manifest, source_code, document, private_key_file, keystore_file, ansible_vault, terraform_state]
  shared: [dotenv_file, config_file, kubernetes_manifest, source_code, document, private_key_file, keystore_file, ansible_vault, terraform_state]
  unknown: [dotenv_file, config_file, kubernetes_manifest, source_code, document, private_key_file, keystore_file, ansible_vault, terraform_state]
rules:
  all:
    require_approved_storage: false
```

**Treat a team's own encrypted files as approved stores.**

```yaml
storage_classes:
  plaintext_files: [dotenv_file, config_file, kubernetes_manifest, source_code, document, private_key_file, terraform_state]
  git_storage: []
  encrypted_stores: [ansible_vault, keystore_file]
approved_storage:
  production: [hashicorp_vault, kubernetes_secret, ansible_vault]
  # ...
```
