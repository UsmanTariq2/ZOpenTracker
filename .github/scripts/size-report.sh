#!/usr/bin/env bash
# Prints a Markdown table of artifact sizes under <out-dir> (laid out as
# <out-dir>/<target>/<variant>/{bin,lib}/...), for $GITHUB_STEP_SUMMARY.
#
#   .github/scripts/size-report.sh <out-dir> [baseline.tsv]
#   .github/scripts/size-report.sh --tsv <out-dir>   # print a new baseline
#
# With a baseline (lines: "<target>/<variant>/<file>\t<bytes>"), each row
# shows the change, and the script exits 1 when an artifact grew by more
# than SIZE_REGRESSION_PCT percent (default: no threshold, report only).
# Artifacts missing from the baseline are reported as "new".
set -euo pipefail

artifacts() {
  find "$1" -type f \( -path '*/bin/*' -o -name '*.a' -o -name '*.lib' \) ! -name '*.pdb' | LC_ALL=C sort
}

if [ "${1:-}" = --tsv ]; then
  out=${2:?usage: size-report.sh --tsv <out-dir>}
  artifacts "$out" | while IFS= read -r file; do
    printf '%s\t%s\n' "${file#"$out"/}" "$(wc -c < "$file" | tr -d ' ')"
  done
  exit 0
fi

out=${1:?usage: size-report.sh <out-dir> [baseline.tsv]}
baseline=${2:-}
threshold=${SIZE_REGRESSION_PCT:-}
failed=0

echo "### Binary sizes"
echo
if [ -n "$baseline" ] && [ -f "$baseline" ]; then
  echo "| Artifact | Bytes | Baseline | Change |"
  echo "| --- | ---: | ---: | ---: |"
else
  echo "| Artifact | Bytes |"
  echo "| --- | ---: |"
  baseline=
fi

while IFS= read -r file; do
  key=${file#"$out"/}
  bytes=$(wc -c < "$file" | tr -d ' ')
  if [ -z "$baseline" ]; then
    echo "| \`$key\` | $bytes |"
    continue
  fi
  base=$(awk -F '\t' -v k="$key" '$1 == k { print $2 }' "$baseline")
  if [ -z "$base" ]; then
    echo "| \`$key\` | $bytes | new | |"
    continue
  fi
  # Percentage change with one decimal, computed in integer arithmetic.
  delta=$((bytes - base))
  permille=$((delta * 1000 / base))
  sign=""
  [ "$permille" -ge 0 ] && sign="+"
  change="$sign$((permille / 10)).$(( (permille < 0 ? -permille : permille) % 10 ))%"
  mark=""
  if [ -n "$threshold" ] && [ "$permille" -gt $((threshold * 10)) ]; then
    mark=" :x: over ${threshold}%"
    failed=1
  fi
  echo "| \`$key\` | $bytes | $base | $change$mark |"
done < <(artifacts "$out")

if [ "$failed" -ne 0 ]; then
  echo
  echo "Size regression above ${threshold}%: update .github/size-baseline.tsv if intended."
  echo "::error title=Binary size::an artifact grew by more than ${threshold}%" >&2
fi
exit "$failed"
