#!/usr/bin/env bash
# Packages one built variant into <dist>/zopentracker-<version>-<target>-<variant>.{tar.gz,zip}
# with the documents a user needs. Archives are reproducible: sorted
# entries, fixed owner and the commit time as mtime.
#
#   .github/scripts/package.sh <version> <target> <variant> <prefix> <dist>
set -euo pipefail

version=$1 target=$2 variant=$3 prefix=$4 dist=$5
name="zopentracker-$version-$target-$variant"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

mkdir -p "$stage/$name" "$dist"
cp -R "$prefix"/. "$stage/$name/"
# Debug symbols stay out of release archives.
find "$stage/$name" -name '*.pdb' -delete
for doc in README.md CHANGELOG.md THIRD_PARTY_NOTICES.md LICENSE; do
  if [ -f "$doc" ]; then cp "$doc" "$stage/$name/"; fi
done
if [ "$variant" = standard ] || [ "$variant" = minimal ]; then
  cp zopentracker.json "$stage/$name/zopentracker.example.json"
fi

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
