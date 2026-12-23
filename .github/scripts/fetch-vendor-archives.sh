#!/usr/bin/env bash
# Downloads the pinned upstream archives that `zig build verify-vendor`
# compares vendor/ against, and checks each SHA-256 before keeping it.
# Pins match tools/verify_vendor.zig, THIRD_PARTY_NOTICES.md and
# docs/implementation.md; update all of them together.
#
#   .github/scripts/fetch-vendor-archives.sh <dir>
set -euo pipefail

dir=${1:?usage: fetch-vendor-archives.sh <dir>}
mkdir -p "$dir"

fetch() {
  local name=$1 url=$2 sha256=$3
  if [ -f "$dir/$name" ] && echo "$sha256  $dir/$name" | sha256sum -c --status -; then
    echo "cached: $name"
    return
  fi
  curl --fail --silent --show-error --location --retry 3 --proto '=https' \
    --output "$dir/$name.part" "$url"
  echo "$sha256  $dir/$name.part" | sha256sum -c -
  mv "$dir/$name.part" "$dir/$name"
}

fetch libmdbx-v0.14.4.tar.gz \
  https://github.com/Mithril-mine/libmdbx/archive/refs/tags/v0.14.4.tar.gz \
  fb53f23ae6d9ed219b09792b1687b2f48598b95cfd12afb437d9d5e953052c21
fetch mbedtls-4.3.0.tar.bz2 \
  https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.3.0/mbedtls-4.3.0.tar.bz2 \
  1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18
fetch nghttp3-1.20.0.tar.xz \
  https://github.com/ngtcp2/nghttp3/releases/download/v1.20.0/nghttp3-1.20.0.tar.xz \
  f1a1e398cf4351e9f9949165cb8e5051888762e1c69dc0b0d47deb348d1d7864
