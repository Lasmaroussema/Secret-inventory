# Secrets Sprawl Inventory (`ssi`)

`ssi` is a local-first, read-only CLI that finds credentials spread across files, Terraform state,
Kubernetes, AWS, Azure Key Vault, GCP Secret Manager, GitHub, GitLab, Jenkins and HashiCorp Vault,
groups duplicate copies with keyed HMAC-SHA-256 fingerprints, and flags policy violations. Plaintext
secret values are never stored, printed or transmitted.

## Installation

### Linux & macOS

```sh
curl -fsSL https://raw.githubusercontent.com/Lasmaroussema/Secret-inventory/main/scripts/install.sh | sh
```

Installs to `~/.local/bin/ssi` with SHA-256 verification.

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/Lasmaroussema/Secret-inventory/main/scripts/install.ps1 | iex
```

Installs to `%LOCALAPPDATA%\ssi\bin\ssi.exe` with SHA-256 verification and adds it to your user
`PATH`.

> Prebuilt binaries are published automatically when a `v*` tag is pushed via
> [`.github/workflows/release.yml`](.github/workflows/release.yml). Until a release exists, install
> from source:
>
> ```sh
> git clone https://github.com/Lasmaroussema/Secret-inventory.git
> cd Secret-inventory
> cargo install --path .                        # add --no-default-features to skip AWS (no CMake needed)
> ```
>
> Source prerequisites: Rust 1.94.1+ (`1.89+` without AWS), a C compiler, and CMake (for AWS).

## Usage

```sh
ssi init                              # create the local database and fingerprint key
ssi connect filesystem . --name repo  # register a source to scan
ssi scan                              # scan sources and evaluate the default policy
ssi inventory list                    # list correlated credentials
ssi inspect <id-prefix>               # inspect copies, evidence and findings (-v for details)
ssi diff --latest                     # compare the last two scans
ssi export --format sarif --out findings.sarif
```

Other useful commands: `ssi connect <kubernetes|aws|azure|gcp|github|gitlab|jenkins|vault>`, `ssi sources`,
`ssi providers`, `ssi audit`, `ssi graph`, `ssi policy`, `ssi key`, `ssi log`, and
`ssi completions <bash|zsh|fish|powershell>`. Run `ssi <command> --help` for options.

For deeper documentation, see [docs/](docs/).
