#!/usr/bin/env bash
# Clears <dir> when it holds more than <limit> MiB. Zig never evicts cache
# entries, so without this every run would restore and save a larger cache.
#
#   .github/actions/setup-zig/limit-cache.sh <dir> <limit-mib>
set -euo pipefail

dir=$1 limit_mib=$2
if [ ! -d "$dir" ]; then
  echo "No cache restored."
  exit 0
fi
size_mib=$(($(du -sk "$dir" | cut -f 1) / 1024))
if [ "$size_mib" -gt "$limit_mib" ]; then
  echo "Cache holds $size_mib MiB, over the $limit_mib MiB limit: starting from an empty one."
  rm -rf "$dir"
else
  echo "Cache holds $size_mib MiB (limit $limit_mib MiB)."
fi
