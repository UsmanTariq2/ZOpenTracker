#!/usr/bin/env bash
# Checks a release tag against the tree and prints GitHub step outputs:
#   version=<X.Y.Z[-pre]>  prerelease=<true|false>
#
#   .github/scripts/release-verify.sh vX.Y.Z[-pre]
#
# Fails unless: the tag is v + a semantic version without build metadata;
# its X.Y.Z equals build.zig.zon .version; include/zopentracker.h has the
# same ZT_VERSION_* macros; CHANGELOG.md has a "## [X.Y.Z[-pre]] - date"
# section (release candidates may instead use the X.Y.Z section).
set -euo pipefail

tag=${1:?usage: release-verify.sh <tag>}
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if ! [[ $tag =~ $semver ]]; then
  echo "::error::tag '$tag' is not v<semver> (build metadata is not allowed in tags)" >&2
  exit 1
fi
version=${tag#v}
core="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}"
pre=${BASH_REMATCH[4]}

zon=$(sed -n 's/^[[:space:]]*\.version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' build.zig.zon)
if [ "$zon" != "$core" ]; then
  echo "::error::tag $tag does not match build.zig.zon .version \"$zon\"" >&2
  exit 1
fi

for part in MAJOR:"${BASH_REMATCH[1]}" MINOR:"${BASH_REMATCH[2]}" PATCH:"${BASH_REMATCH[3]}"; do
  name=${part%%:*}
  want=${part#*:}
  have=$(sed -n "s/^#define ZT_VERSION_$name \([0-9]*\)$/\1/p" include/zopentracker.h)
  if [ "$have" != "$want" ]; then
    echo "::error::include/zopentracker.h ZT_VERSION_$name is '$have', expected $want" >&2
    exit 1
  fi
done

escaped=${version//./\\.}
core_escaped=${core//./\\.}
if ! grep -Eq "^## \[$escaped\] - [0-9]{4}-[0-9]{2}-[0-9]{2}" CHANGELOG.md; then
  if [ -z "$pre" ] || ! grep -Eq "^## \[($core_escaped|Unreleased)\]" CHANGELOG.md; then
    echo "::error::CHANGELOG.md has no '## [$version] - YYYY-MM-DD' section" >&2
    exit 1
  fi
fi

echo "version=$version"
if [ -n "$pre" ]; then echo "prerelease=true"; else echo "prerelease=false"; fi
