#!/usr/bin/env bash
# Prints the CHANGELOG.md section for a version as release notes.
# A pre-release without its own section uses X.Y.Z, then Unreleased.
#
#   .github/scripts/release-notes.sh <version> [CHANGELOG.md]
set -euo pipefail

version=${1:?usage: release-notes.sh <version> [changelog]}
changelog=${2:-CHANGELOG.md}
core=${version%%-*}

section() {
  awk -v want="$1" '
    /^## \[/ {
      name = $0; sub(/^## \[/, "", name); sub(/\].*$/, "", name)
      if (printing) exit
      if (name == want) { printing = 1; next }
    }
    /^\[[^]]+\]: / { if (printing) exit }
    printing { print }
  ' "$changelog"
}

for name in "$version" "$core" Unreleased; do
  notes=$(section "$name")
  if [ -n "${notes//[[:space:]]/}" ]; then
    printf '%s\n' "$notes"
    echo
    echo "Verify downloads with \`sha256sum -c SHA256SUMS\` and"
    echo "\`gh attestation verify <file> --repo \$GITHUB_REPOSITORY\`."
    exit 0
  fi
done
echo "::error::no CHANGELOG.md section for $version" >&2
exit 1
