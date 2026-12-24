#!/usr/bin/env bash
# Reports the runner's kernel, io_uring availability and OpenSSL to the job
# summary, and notes when the kernel is older than the 7.3 target
# (docs/ci.md, "Platform requirements"). 7.3 is the recommended kernel, not
# a minimum: UDP uses recvmmsg/sendmmsg by default, and io_uring-specific
# tests skip when the features are absent. This makes that visible.
set -euo pipefail

min_major=7 # target, not a minimum
min_minor=3
kernel=$(uname -r)
major=${kernel%%.*}
rest=${kernel#*.}
minor=${rest%%.*}
minor=${minor%%[!0-9]*}

uring=unknown
if [ -r /proc/sys/kernel/io_uring_disabled ]; then
  case "$(cat /proc/sys/kernel/io_uring_disabled)" in
    0) uring=enabled ;;
    1) uring="restricted to io_uring_group" ;;
    2) uring=disabled ;;
  esac
fi
openssl_version=$(openssl version 2>/dev/null || echo "not installed")

{
  echo "### Platform"
  echo
  echo "| | |"
  echo "| --- | --- |"
  echo "| Kernel | \`$kernel\` |"
  echo "| io_uring sysctl | $uring |"
  echo "| OpenSSL | $openssl_version |"
  echo "| Zig | $(zig version 2>/dev/null || echo missing) |"
} >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"

if [ "$major" -lt "$min_major" ] || { [ "$major" -eq "$min_major" ] && [ "$minor" -lt "$min_minor" ]; }; then
  echo "::notice title=Kernel below the 7.3 target::runner kernel $kernel is older than the recommended $min_major.$min_minor; UDP uses recvmmsg/sendmmsg by default, io_uring-specific tests skip if the features are absent, and the kernel VM job of nightly.yml covers the target kernel"
fi
