#!/usr/bin/env bash
# Installs the pinned Zig on a GitHub Actions runner (Linux or Windows, x64
# or Arm64, container jobs included) and puts it on PATH. Run from the
# workspace root; action.yml is the caller.
#
# To update Zig, change the version and the four checksums together, from
# https://ziglang.org/download/index.json ("shasum").
set -euo pipefail

version=0.17.1
case "${RUNNER_OS:?}-${RUNNER_ARCH:?}" in
  Linux-X64)
    host=x86_64-linux ext=tar.xz
    sha256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
    ;;
  Linux-ARM64)
    host=aarch64-linux ext=tar.xz
    sha256=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795
    ;;
  Windows-X64)
    host=x86_64-windows ext=zip
    sha256=b03f477a1943673e02aca0f570e8030dffd536ce1f45cbc4d3326ec31159562e
    ;;
  Windows-ARM64)
    host=aarch64-windows ext=zip
    sha256=4789895bdb1e312a2ea73b2a7c0a0cc8d2ab62ba6976e834a7c54cf443377c15
    ;;
  *)
    echo "::error::no pinned Zig archive for $RUNNER_OS $RUNNER_ARCH" >&2
    exit 1
    ;;
esac
name="zig-$host-$version"
archive="$name.$ext"
download_dir=.zig-toolchain # cached by action.yml

# Actions environment files and Windows programs need native paths.
native_path() {
  if [ "$RUNNER_OS" = Windows ]; then cygpath -w "$1"; else printf '%s\n' "$1"; fi
}

fetch() { # <url> <file> <seconds>
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --speed-limit 200000 --speed-time 15 --max-time "$3" \
    --output "$2" "$1"
}

verified() {
  [ -f "$download_dir/$archive" ] &&
    printf '%s  %s\n' "$sha256" "$download_dir/$archive" | sha256sum -c - > /dev/null 2>&1
}

# Follows https://ziglang.org/download/community-mirrors/: automated
# downloads try the community mirrors in random order and ziglang.org last.
# Mirrors are not trusted. The checksum pinned above, which comes from
# ziglang.org, decides for every source, so it also does the job of the
# minisign signature.
download() {
  local list mirrors=() url i j swap
  list=$(mktemp)
  if fetch https://ziglang.org/download/community-mirrors.txt "$list" 20; then
    while IFS= read -r url; do
      if [[ $url =~ ^https://[A-Za-z0-9./_-]+$ ]]; then mirrors+=("$url"); fi
    done < "$list"
  fi
  rm -f "$list"
  if [ "${#mirrors[@]}" -eq 0 ]; then
    # ziglang.org is unreachable: some mirrors of the list on 2026-12-15.
    mirrors=(https://pkg.hexops.org/zig https://zigmirror.hryx.net/zig https://zig.linus.dev/zig
      https://ziglang.freetls.fastly.net https://pkg.earth/zig)
  fi
  for ((i = ${#mirrors[@]} - 1; i > 0; i--)); do
    j=$((RANDOM % (i + 1)))
    swap=${mirrors[i]} mirrors[i]=${mirrors[j]} mirrors[j]=$swap
  done

  for url in "${mirrors[@]}" "https://ziglang.org/download/$version"; do
    echo "Downloading $url/$archive"
    if ! fetch "$url/$archive?source=github-actions-setup-zig" "$download_dir/$archive" 180; then
      continue
    fi
    if verified; then return 0; fi
    echo "::warning::wrong SHA-256 for $archive from $url, trying the next source"
  done
  rm -f "$download_dir/$archive"
  echo "::error::could not download $archive from any source" >&2
  return 1
}

mkdir -p "$download_dir"
if verified; then
  echo "Using the cached $archive (SHA-256 checked)"
else
  download
fi

# Extract outside the workspace, so the cached directory is only the archive.
temp=$RUNNER_TEMP
if [ "$RUNNER_OS" = Windows ]; then temp=$(cygpath -u "$temp"); fi
rm -rf "${temp:?}/$name"
if [ "$ext" = zip ]; then
  # Windows' own tar (bsdtar) reads zip; the tar of Git Bash does not.
  "$(cygpath -u "$SYSTEMROOT")/System32/tar.exe" -xf "$(cygpath -w "$download_dir/$archive")" \
    -C "$(cygpath -w "$temp")"
else
  tar -xJf "$download_dir/$archive" -C "$temp"
fi

installed=$("$temp/$name/zig" version)
if [ "$installed" != "$version" ]; then
  echo "::error::expected Zig $version, the archive contains $installed" >&2
  exit 1
fi

native_path "$temp/$name" >> "$GITHUB_PATH"
workspace=$GITHUB_WORKSPACE
if [ "$RUNNER_OS" = Windows ]; then workspace=$(cygpath -u "$workspace"); fi
cache=$(native_path "$workspace/.zig-cache") # the directory action.yml caches
{
  echo "ZIG_GLOBAL_CACHE_DIR=$cache"
  echo "ZIG_LOCAL_CACHE_DIR=$cache"
} >> "$GITHUB_ENV"
echo "version=$version" >> "$GITHUB_OUTPUT"
echo "Installed Zig $version ($host)"
