#!/usr/bin/env bash
# Regenerates docs/cli-reference.md from the `--help` output of a built binary.
#
#   scripts/cli-reference.sh path/to/ssi[.exe] > docs/cli-reference.md
#
# The global options (--data-dir, --config, -q, -v, --no-color) are repeated by
# every subcommand; they are listed once in the reference and removed here.
set -euo pipefail

SSI="${1:?usage: scripts/cli-reference.sh path/to/ssi}"
export NO_COLOR=1
VERSION="$("$SSI" --version | awk '{print $2}')"

COMMANDS=(
  "" init
  "connect" "connect filesystem" "connect kubernetes" "connect aws" "connect github" "connect gitlab" "connect vault"
  "sources" "sources list" "sources show" "sources test" "sources enable" "sources disable" "sources remove"
  "providers" "scan"
  "inventory" "inventory list" "inventory stats" "inventory scans"
  "inspect" "audit" "diff" "graph" "export"
  "policy" "policy validate" "policy rules" "policy default"
  "key" "key status" "key rotate" "log" "completions"
)

# Drops the global options from one help text read on stdin.
strip_globals() {
  awk '
    function is_section(line) { return line ~ /^(Usage|Commands|Arguments|Options):/ }
    function is_entry(line) {
      if (section == "Options:") return line ~ /^ {2,6}-/
      if (section == "Arguments:") return line ~ /^  <[A-Z]/
      return 0
    }
    function flush() {
      if (entry != "" && !drop) print entry
      entry = ""; drop = 0
    }
    {
      line = $0
      sub(/\r$/, "", line)
      sub(/[ \t]+$/, "", line)
      if (is_section(line)) { flush(); section = line; print line; next }
      if (section == "Options:" || section == "Arguments:") {
        if (is_entry(line)) {
          flush()
          drop = (line ~ /--data-dir|--config|--quiet|--verbose|--no-color/)
        }
        if (entry == "" && line ~ /^[ \t]*$/) next
        entry = entry == "" ? line : entry "\n" line
        next
      }
      print line
    }
    END { flush() }
  ' | sed '/^[[:space:]]*$/N;/^\n$/D'
}

cat <<EOF
# Command-line reference

Every page below is the output of \`ssi <command> --help\` for SSI ${VERSION}, unchanged except
that the global options are not repeated: every subcommand also accepts \`--data-dir\`,
\`--config\`, \`-q\`, \`-v\` and \`--no-color\`, which are documented once under
[Global options](#global-options).

EOF

echo '## Table of contents'
echo
for command in "${COMMANDS[@]}"; do
  label="ssi ${command}"
  [ -z "$command" ] && label="ssi"
  anchor=$(printf '%s' "${label}" | tr ' ' '-' | tr -d '.')
  echo "- [\`$label\`](#$anchor)"
done
echo

cat <<'EOF'
## Global options

These options are accepted by `ssi` itself and by every subcommand, wherever they appear on the
command line.

| Option | Environment variable | Description |
| --- | --- | --- |
| `--data-dir <DIR>` | `SSI_DATA_DIR` | Directory holding `ssi.db` and `fingerprint.key.json`. Default: the per-user data directory (`%LOCALAPPDATA%\ssi` on Windows, `~/.local/share/ssi` on Linux, `~/Library/Application Support/ssi` on macOS). |
| `--config <FILE>` | `SSI_CONFIG` | Project configuration file. Default: `./ssi.yaml` or `./ssi.yml` when present in the working directory. |
| `-q, --quiet` | | Suppress progress messages and warnings; print only results and errors. |
| `-v, --verbose...` | | `-v` adds notes, evidence and recommendations; `-vv` adds debug traces. |
| `--no-color` | `NO_COLOR` | Disable colored output. Colors are also disabled automatically when the output is not a terminal. |

EOF

for command in "${COMMANDS[@]}"; do
  label="ssi ${command}"
  [ -z "$command" ] && label="ssi"
  if [ -n "$command" ]; then
    # shellcheck disable=SC2086
    help=$("$SSI" $command --help | strip_globals)
  else
    help=$("$SSI" --help)
  fi
  # The summary line(s) become prose; the help itself is kept from `Usage:` on.
  description=$(printf '%s\n' "$help" | sed -n '1,/^\(Usage\|Commands\|Arguments\|Options\):/p' | sed '$d')
  body=$(printf '%s\n' "$help" | awk '/^(Usage|Commands|Arguments|Options):/{started=1} started')
  echo "## \`$label\`"
  echo
  if [ -n "$command" ]; then
    printf '%s\n\n' "$description"
    echo '```text'
    printf '%s\n' "$body"
  else
    echo '```text'
    printf '%s\n' "$help"
  fi
  echo '```'
  echo
done
