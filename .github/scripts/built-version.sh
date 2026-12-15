#!/usr/bin/env bash
# Prints the version a build reports (docs/releasing.md), read from the
# built program or library, so that a CI archive's name cannot disagree with
# its content and cross-built programs need not run.
#
#   .github/scripts/built-version.sh <prefix>
set -euo pipefail

prefix=${1:?usage: built-version.sh <prefix>}
base=$(sed -n 's/^[[:space:]]*\.version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' build.zig.zon)
escaped=${base//./\\.}
file=$(find "$prefix" -type f \( -path '*/bin/zopentracker*' -o -name '*.a' -o -name '*.lib' \) ! -name '*.pdb' | LC_ALL=C sort | head -n 1)
if [ -z "$file" ]; then
  echo "::error::no program or library under $prefix" >&2
  exit 1
fi
# X.Y.Z-dev.N+gHASH, X.Y.Z+dev.N.gHASH or X.Y.Z+dirty; a clean release tag is X.Y.Z.
version=$(LC_ALL=C grep -aoE "$escaped(-dev\.[0-9]+\+g[0-9a-f]{12}|\+dev\.[0-9]+\.g[0-9a-f]{12})(\.dirty)?|$escaped\+dirty" "$file" | LC_ALL=C sort -u || true)
if [ -z "$version" ] && LC_ALL=C grep -aqF "$base" "$file"; then version=$base; fi
if [ -z "$version" ] || [ "$(wc -l <<< "$version")" -ne 1 ]; then
  echo "::error::cannot read one version from $file (found: ${version:-none})" >&2
  exit 1
fi
printf '%s\n' "$version"
