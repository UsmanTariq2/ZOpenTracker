# Versioning and releasing

ZOpenTracker follows [Semantic Versioning 2.0.0](https://semver.org/).
This page covers where the version comes from, what each part means for
the service, the embedded library and the on-disk formats, and how to cut
a release. [CI](ci.md) describes the workflows that check it.

## One source of truth

`build.zig.zon` `.version` is the only place the release version is
written. It is always a plain `X.Y.Z`. build.zig reads it with
`@import("build.zig.zon")`, resolves the full version of the build and
passes it to the code as the `build_version` options module, which
[`src/version.zig`](../src/version.zig) parses with
`std.SemanticVersion` at compile time.

| Build | Reported version | Example |
| --- | --- | --- |
| Clean checkout of tag `vX.Y.Z` (equal to build.zig.zon) | `X.Y.Z` | `0.3.0` |
| Commits after the last release tag, build.zig.zon already bumped | `X.Y.Z-dev.N+gHASH` | `0.3.0-dev.12+gec3dfc3dc892` |
| Commits after tag `vX.Y.Z` while build.zig.zon still says `X.Y.Z` | `X.Y.Z+dev.N.gHASH` | `0.3.0+dev.2.g1a2b3c4d5e6f` |
| No release tag in the history yet | `X.Y.Z-dev.N+gHASH`, N = commits since the root | |
| Uncommitted changes to tracked files | `.dirty` appended to the build metadata | `0.3.0-dev.12+gec3dfc3dc892.dirty` |
| No git (source archive, Zig package cache, a parent repository) | `X.Y.Z` from build.zig.zon | |
| `-Dversion=...` | exactly that string | `0.3.0-rc.1`, `0.3.0+ci.4711` |

Rules:

- `-Dversion` must be a valid semantic version whose `X.Y.Z` equals
  build.zig.zon. It can add a pre-release (`-rc.1`) or build metadata
  (`+ci.42`), never change the release number: the build stops with
  "must keep build.zig.zon's X.Y.Z; bump build.zig.zon instead". Release
  builds pass the tag (`-Dversion=0.3.0`), so the artifacts do not depend
  on the checkout's git state. Packagers building from a source archive
  can pass it too.
- `-dev.N` is a pre-release, so `0.3.0-dev.12 < 0.3.0` as semver
  requires. N counts commits since the last `vX.Y.Z` tag, so later
  development builds sort higher.
- git is only consulted when the build root is the top of its own
  repository (`git rev-parse --show-prefix` is empty), so a host project
  that vendors ZOpenTracker never leaks its own commit into the version.
- CI checks out with `fetch-depth: 0` so `git describe` sees the tags. Its
  [downloadable builds](ci.md#downloading-the-builds-of-a-run) carry the
  development version in their names.

### Where the version is reported

| Surface | What it shows |
| --- | --- |
| Start-up log | `Starting ZOpenTracker 0.3.0-dev.12+gec3dfc3dc892` |
| `GET /admin/v1/status` | `"version"`, `"commit"`, `"config_format"`, `"storage_format"` |
| WebUI | Overview: Version card |
| Metrics | `zopentracker_version_info{version}` and `zopentracker_build_info{version,major,minor,patch,commit,zig,tls_backend,http3,webui,config_format,storage_format} 1` |
| Zig (embedded) | `zopentracker.version` (also `zopentracker.host.version`): `string`, `c_string`, `semantic`, `major`, `minor`, `patch`, `commit`, `zig`, `config_format`, `storage_format` |
| C (embedded) | `ZT_VERSION_MAJOR`, `ZT_VERSION_MINOR`, `ZT_VERSION_PATCH`, `ZT_VERSION_STRING` (header) and `const char *zt_version(void)` (library) |

## What the version numbers promise

The project is pre-1.0. Under semver, anything may change in `0.y`; this
project narrows that:

- **Patch (`0.3.Z`)**: fixes only. No configuration, storage, API, C ABI
  or command-line change. Safe to roll forward and back within the minor.
- **Minor (`0.Y.0`)**: may break any of the contracts below. The
  CHANGELOG lists each break under **Breaking** with the migration.
- **From 1.0.0**: breaking changes require a major release; minor
  releases add features compatibly.

The contracts covered by the version:

1. the configuration file (`zopentracker.json`),
2. the control-store format on disk,
3. the management HTTP API (`/admin/v1/*`), the WebUI's backend,
4. the embedded Zig API (`zopentracker-core`, `zopentracker.host`),
5. the embedded C API and ABI (`zopentracker.h`, `libzopentracker`),
6. tracker wire behaviour (BEP 3/15/23/41/48 responses) and metrics names.

### Configuration file version

`zopentracker.json` carries its own integer `"version"`
(`version.config_format`, currently **2**). It is independent of the
release version and changes only when the schema changes incompatibly:

- Adding an optional field with a default does not bump it (minor or
  patch release, the old file stays valid).
- Removing or renaming a field, or changing a meaning, bumps
  `config_format`. The loader rejects other versions
  (`UnsupportedVersion`), so this is a breaking release (minor while 0.x,
  major from 1.0). The release notes give the conversion.

### Storage format version

The control store records its format (`version.storage_format`, from
`src/storage/store.zig` `current_format`, currently **2**; 0.3 had 1):

- The tracker converts an older format into a new file at its first start and
  keeps the old file ([Storage](storage.md#format-versions-and-migration)). The
  conversion ships in the release that introduces the new format, which is at
  least a minor release, because older programs cannot open the new file. Going
  back means going back to the old file and losing what happened since.
- A format that cannot be migrated (like the SQLite to libmdbx change in
  0.3.0, refused with `LegacySqliteDatabase`) is a breaking release and
  says so in the CHANGELOG.
- Patch releases never change the storage format.

Both numbers are exported in `/admin/v1/status` and
`zopentracker_build_info`, so monitoring can see them.

### Embedded library: API and ABI policy

`libzopentracker.a` is a static library, so the ABI matters when a host
compiles against one header and links another library build.

- **Compatibility rule**: a library is compatible with a header when
  `ZT_VERSION_MAJOR` matches and, while major is 0, `ZT_VERSION_MINOR`
  matches as well. Patch releases keep the C ABI and API identical.
- Breaking changes (removing or changing a function, changing a struct
  layout, enum value or ownership rule) happen only in a minor release
  while 0.x, and a major release from 1.0.
- Additions (a new function, a new `zt_status` code that callers already
  treat as an error) may come in minor releases. Hosts must treat unknown
  negative status codes as errors.
- The header is hand-written. Its `ZT_VERSION_*` macros are checked
  against build.zig.zon at compile time (`examples/host_c_abi.zig`, part
  of `zig build check` and `test-embedded`), and the release workflow
  checks them again. At run time a host can compare `zt_version()` with
  `ZT_VERSION_STRING`:

  ```c
  /* strictest form: refuse any library other than this header's release */
  if (strncmp(zt_version(), ZT_VERSION_STRING, strlen(ZT_VERSION_STRING)) != 0) abort();
  ```

- The Zig modules follow the same rule: `zopentracker.version.major` and
  `minor` identify the API level. Zig consumers pin the package by hash in
  their `build.zig.zon`.
- The management API is versioned separately by its URL (`/admin/v1`); a
  breaking change would add `/admin/v2` and keep v1 for at least one minor
  release.

### Supported targets

Releases cover 64-bit targets only: x86_64, aarch64 and riscv64 Linux, and
x86_64 and aarch64 Windows. All 32-bit targets (x86, x32, armv7, x86
Windows) are unsupported; adding one would be a minor release with its
own CI coverage ([CI](ci.md#32-bit-targets)).

## Changelog

[CHANGELOG.md](../CHANGELOG.md) uses [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Every user-visible change adds a line under `## [Unreleased]` in the same
pull request (Added, Changed, Deprecated, Removed, Fixed, Security). Mark
breaking items with **Breaking:**. The release workflow publishes the
release's section as the GitHub release notes.

## Release procedure

Releases are cut from `main`. Example: releasing 0.3.0.

1. **Prepare** (pull request to main):
   - In CHANGELOG.md rename `## [Unreleased]` to `## [0.3.0] - YYYY-MM-DD`,
     add an empty `## [Unreleased]` above it and update the compare links
     at the bottom.
   - build.zig.zon `.version` already says `0.3.0` (it was bumped after
     the previous release, see step 4). If the changes since then are
     larger than planned (for example a break in what was meant to be a
     patch), raise it now, and keep `include/zopentracker.h`
     `ZT_VERSION_*` equal to it. `zig build check` fails otherwise.
   - On the Actions page, start **CI** and **Before a release** by hand
     (**Run workflow**) on the release branch, and correct what fails. Tag only
     when both are green for the commit that is released.
   - Merge when CI is green.
2. **Tag** the merge commit on main, signed:

   ```sh
   git switch main && git pull --ff-only
   git tag -s v0.3.0 -m "ZOpenTracker 0.3.0"
   git push origin v0.3.0
   ```

   For a release candidate use `v0.3.0-rc.1`; it is published as a
   GitHub pre-release and its notes come from the `0.3.0` section (or
   Unreleased).
3. **Release workflow** (`.github/workflows/release.yml`) runs on the tag:
   - verifies the tag equals build.zig.zon plus an optional pre-release,
     the header macros match, CHANGELOG.md has the section, and the
     commit is on main;
   - builds every target and variant with `-Dversion=<tag>` without any
     cache ([Zig setup](ci.md#zig-setup)), runs the unit tests and the embedded asset scan, and packages
     reproducible `zopentracker-<version>-<target>-<variant>.tar.gz`
     (`.zip` for Windows). Each contains the third-party license texts in
     `licenses/`, and its documents link to this repository at the tag;
   - writes `SHA256SUMS`, creates a signed SLSA build provenance
     attestation for every archive, and creates the GitHub release.

   Users verify with `sha256sum -c SHA256SUMS` and
   `gh attestation verify <archive> --repo UsmanTariq2/ZOpenTracker`.
4. **Open the next cycle** (pull request): bump build.zig.zon `.version`
   and the header macros to the next planned version (`0.4.0`, or `0.3.1`
   for a fix-only branch). From then on development builds report
   `0.4.0-dev.N`. If this step is skipped, builds report
   `0.3.0+dev.N.gHASH` instead, which is correct but less informative.

### Fixing a released version

Branch `release/0.3` from `v0.3.0`, cherry-pick the fixes, set
build.zig.zon and the header to `0.3.1`, add a `## [0.3.1]` section, tag
`v0.3.1` on that branch. The workflow requires tags to be on main, so
merge the release branch back into main first (or relax the "Tagged
commit is on main" step for that run).

### Historical tags

The history predates tagging. The commits that set each version are:

| Version | Last commit of the version |
| --- | --- |
| 0.1.0 | `88772c3` (2026-07-26) |
| 0.2.0 | `d9ff63d` (2026-07-27) |

Tagging them (`git tag -s v0.1.0 88772c3`, `git tag -s v0.2.0 d9ff63d`)
makes the CHANGELOG compare links work and makes development builds
count commits since 0.2.0 instead of since the root commit. Pushing
those tags does not run release.yml, because those commits do not contain
it (GitHub runs the workflow files of the tagged commit); it does run that
commit's old ci.yml.
