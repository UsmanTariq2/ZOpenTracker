#!/usr/bin/env bash
# Prints a Markdown table of the archives in <dist>, for $GITHUB_STEP_SUMMARY.
#
#   .github/scripts/archive-summary.sh <dist>
set -euo pipefail

dist=${1:?usage: archive-summary.sh <dist>}
echo "### Builds to download"
echo
echo "Listed under **Artifacts** on this page."
echo
echo "| File | Size |"
echo "| --- | ---: |"
for file in "$dist"/*; do
  bytes=$(wc -c < "$file" | tr -d ' ')
  echo "| \`${file##*/}\` | $((bytes / 1024)) KiB |"
done
echo
