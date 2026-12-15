#!/usr/bin/env bash
# Builds one release variant for one target. The single definition of the
# variant flags, used by ci.yml, nightly.yml, release.yml and locally:
#
#   .github/scripts/build-variant.sh <target|native> <variant> <prefix> [extra zig build args]
#
# Variants (docs/ci.md, "Variants"):
#   standard  Full service with WebUI, ReleaseSafe. Native Linux: system
#             OpenSSL 4 (post-quantum TLS) + HTTP/3; every other target:
#             static Mbed TLS, no HTTP/3.
#   minimal   Headless (no WebUI), Mbed TLS TLS 1.3 only, no HTTP/3,
#             ReleaseSmall: the smallest static service binary.
#   embedded  lib/libzopentracker.a + include/zopentracker.h, no WebUI,
#             Mbed TLS, ReleaseSafe.
set -euo pipefail

if [ "$#" -lt 3 ]; then
  echo "usage: $0 <target|native> <standard|minimal|embedded> <prefix> [zig build args...]" >&2
  exit 2
fi
target=$1
variant=$2
prefix=$3
shift 3

# A native build would otherwise use every CPU feature of the build machine
# (AVX-512 on some runners) and crash on older CPUs. Cross builds already
# use the baseline CPU of their architecture.
target_args=(-Dcpu=baseline)
if [ "$target" != native ]; then
  target_args=("-Dtarget=$target")
fi

case "$variant" in
  standard)
    if [ "$target" = native ] && [ "$(uname -s)" = Linux ]; then
      tls=(-Dtls-backend=openssl -Dhttp3=true)
    else
      tls=(-Dtls-backend=mbedtls -Dhttp3=false)
    fi
    flags=(-Doptimize=safe -Dprofile=standalone -Dwebui=true -Dtls12=true "${tls[@]}")
    ;;
  minimal)
    flags=(-Doptimize=small -Dprofile=standalone -Dwebui=false -Dtls12=false
      -Dtls-backend=mbedtls -Dhttp3=false)
    ;;
  embedded)
    flags=(-Doptimize=safe -Dprofile=embedded -Dtls12=true
      -Dtls-backend=mbedtls -Dhttp3=false)
    ;;
  *)
    echo "unknown variant: $variant" >&2
    exit 2
    ;;
esac

set -x
zig build "${target_args[@]}" "${flags[@]}" "$@" --prefix "$prefix"
