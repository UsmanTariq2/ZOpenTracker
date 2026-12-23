#!/usr/bin/env bash
# Packages one built variant into <dist>/zopentracker-<version>-<target>-<variant>.{tar.gz,zip}
# with the documents a user needs and, in licenses/, the license texts of the
# third-party code in the programs. A missing one stops the packaging.
# Archives are reproducible: sorted entries, fixed owner and the commit time
# as mtime.
#
#   .github/scripts/package.sh <version> <target> <variant> <prefix> <dist>
set -euo pipefail

version=$1 target=$2 variant=$3 prefix=$4 dist=$5
name="zopentracker-$version-$target-$variant"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

fail() {
  echo "::error::package.sh: $*" >&2
  exit 1
}

# Copies a file that must exist and have content.
add() { # <file> <path in the archive>
  [ -s "$1" ] || fail "missing or empty: $1"
  mkdir -p "$(dirname "$stage/$name/$2")"
  cp "$1" "$stage/$name/$2"
}

# License files that live in the vendored trees, and their place in the
# archive. licenses/ in the repository holds the others: Preact and what Zig
# links into the programs.
declare -A vendored=(
  [vendor/libmdbx-0.14.4/LICENSE]=licenses/libmdbx/LICENSE
  [vendor/libmdbx-0.14.4/NOTICE]=licenses/libmdbx/NOTICE
  [vendor/libmdbx-0.14.4/COPYRIGHT]=licenses/libmdbx/COPYRIGHT
  [vendor/mbedtls-4.3.0/LICENSE]=licenses/mbedtls/LICENSE
  [vendor/mbedtls-4.3.0/tf-psa-crypto/LICENSE]=licenses/tf-psa-crypto/LICENSE
  [vendor/nghttp3-1.20.0/COPYING]=licenses/nghttp3/COPYING
  [vendor/nghttp3-1.20.0/lib/sfparse/COPYING]=licenses/nghttp3/sfparse-COPYING
)

# Where links to files outside the archive lead: the release's tag, or the
# commit for a development build, which has no tag.
repository=https://github.com/${GITHUB_REPOSITORY:-UsmanTariq2/ZOpenTracker}
case "$version" in
  *-dev.* | *+*) ref=$(git rev-parse HEAD) || fail "no commit to link to" ;;
  *) ref=v$version ;;
esac

# Relative links in a document keep working offline when their target is in
# the archive; the others become links to the repository at $ref.
fix_links() { # <document>
  local doc=$stage/$name/$1 text link target anchor new kind
  text=$(cat "$doc")
  while IFS= read -r link; do
    link=${link#"]("} link=${link%")"}
    case "$link" in
      '#'* | *://* | mailto:*) continue ;;
    esac
    target=${link%%#*} anchor=
    if [ "$target" != "$link" ]; then anchor=#${link#*#}; fi
    target=${target%/}
    [ -e "$target" ] || fail "$1 links to $target, which does not exist"
    if [ -n "${vendored[$target]:-}" ]; then
      new=${vendored[$target]}
    elif [ -e "$stage/$name/$target" ]; then
      continue
    else
      if [ -d "$target" ]; then kind=tree; else kind=blob; fi
      new=$repository/$kind/$ref/$target$anchor
    fi
    text=${text//"]($link)"/"]($new)"}
  done < <(grep -oE '\]\([^)[:space:]]+\)' "$doc" | LC_ALL=C sort -u)
  printf '%s\n' "$text" > "$doc"
}

mkdir -p "$stage/$name" "$dist"
cp -R "$prefix"/. "$stage/$name/"
# Debug symbols stay out of release archives.
find "$stage/$name" -name '*.pdb' -delete
for doc in README.md CHANGELOG.md THIRD_PARTY_NOTICES.md LICENSE; do
  add "$doc" "$doc"
done
for file in "${!vendored[@]}"; do
  add "$file" "${vendored[$file]}"
done
for file in preact/LICENSE zig/LICENSE zig/LLVM-LICENSE.TXT musl/COPYRIGHT musl/NOTICES.txt \
  glibc/COPYING.LIB glibc/NOTICES.txt mingw-w64/COPYING mingw-w64/NOTICES.txt mingw-w64/WINPTHREADS.txt \
  nghttp3/UTF8-DECODER.txt; do
  add "licenses/$file" "licenses/$file"
done
# The texts for Zig's libraries were collected from one Zig release. A Zig
# update must review them and change the version they name.
zig_version=$(sed -n 's/^[[:space:]]*\.minimum_zig_version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' build.zig.zon)
for file in licenses/{musl,glibc,mingw-w64}/NOTICES.txt; do
  grep -qF "Zig $zig_version " "$file" || fail "$file was not collected from Zig $zig_version"
done
for doc in README.md CHANGELOG.md THIRD_PARTY_NOTICES.md; do
  fix_links "$doc"
done
if [ "$variant" = standard ] || [ "$variant" = minimal ]; then
  cp zopentracker.json "$stage/$name/zopentracker.example.json"
fi

case "$target" in
  *linux*)
    for file in zopentracker.service zopentracker-backup.service zopentracker-backup.timer \
      Containerfile certbot-deploy-hook.sh; do
      add "deploy/$file" "deploy/$file"
    done
    ;;
esac

epoch=$(git log -1 --format=%ct 2>/dev/null || echo 0)
find "$stage/$name" -exec touch -h -d "@$epoch" {} +
dist_abs=$(cd "$dist" && pwd)
case "$target" in
  *windows*)
    (cd "$stage" && find "$name" -print | LC_ALL=C sort | zip -X -q - -@ > "$dist_abs/$name.zip")
    ;;
  *)
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
      -C "$stage" -cf - "$name" | gzip -n -9 > "$dist_abs/$name.tar.gz"
    ;;
esac
ls -l "$dist_abs"/"$name".*
