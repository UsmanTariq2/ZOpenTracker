#!/usr/bin/env python3
"""Verify bundled source bytes against pinned upstream archives, offline."""

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile

VENDOR = Path(__file__).resolve().parents[1] / "vendor"
LIBMDBX = "libmdbx-0.14.4"
MBEDTLS = "mbedtls-4.3.0"
# Tag archive of the amalgamated libmdbx release, from
# https://github.com/Mithril-mine/libmdbx/archive/refs/tags/v0.14.4.tar.gz
# (mirror of https://sourcecraft.dev/dqdkfa/libmdbx); see docs/storage.md.
LIBMDBX_ARCHIVE = "libmdbx-v0.14.4.tar.gz"
LIBMDBX_SHA256 = "fb53f23ae6d9ed219b09792b1687b2f48598b95cfd12afb437d9d5e953052c21"
LIBMDBX_FILES = ("mdbx.c", "mdbx.h", "mdbx-internals.h",
                 "LICENSE", "NOTICE", "COPYRIGHT", "VERSION.json")
# VERSION.json must name the reviewed upstream commit.
LIBMDBX_COMMIT = "716ce9d5ae5458fa1de44097dc6e8f80ed1e4809"
MBEDTLS_SHA256 = "1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18"


def verified(path, digest, expected):
    data = path.read_bytes()
    if digest(data).hexdigest() != expected:
        raise SystemExit(f"Unexpected archive digest for {path}")
    return io.BytesIO(data)


def tls_source(name):
    if name in {"LICENSE", "tf-psa-crypto/LICENSE"}:
        return True
    if name.startswith(("include/", "library/", "tf-psa-crypto/drivers/pqcp/include/")):
        return name.endswith((".c", ".h"))
    return name.startswith("tf-psa-crypto/") and name.split("/")[1] in {
        "include", "core", "dispatch", "extras", "platform", "utilities", "drivers"
    } and "/pqcp/" not in name and name.endswith((".c", ".h"))


def verify_tree(package, sources, install):
    root = VENDOR / package
    if install:
        root.mkdir(exist_ok=False)
    expected = set()
    for name, data in sources:
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or "\\" in name:
            raise SystemExit(f"Invalid member {name}")
        target = root / path
        expected.add(target)
        if install:
            target.parent.mkdir(exist_ok=True, parents=True)
            with target.open("xb") as dest:
                dest.write(data)
        if target.is_symlink() or not target.is_file() or target.read_bytes() != data:
            raise SystemExit(f"Missing or modified upstream source {target}")
    extra = {item for item in root.rglob("*") if not item.is_dir()} - expected
    if extra or not expected:
        raise SystemExit(f"Unexpected contents in {root}: {sorted(extra)}")
    print(f"{package} verified {len(expected)} files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    parser.add_argument("--install", action="store_true",
                        help="create the pinned directories, refusing existing destinations")
    args = parser.parse_args()
    mdbx = verified(args.archives / LIBMDBX_ARCHIVE, hashlib.sha256, LIBMDBX_SHA256)
    tls = verified(args.archives / f"{MBEDTLS}.tar.bz2", hashlib.sha256, MBEDTLS_SHA256)
    if args.install and any((VENDOR / name).exists() for name in (LIBMDBX, MBEDTLS)):
        raise SystemExit("Refusing to replace existing vendor files")
    with tarfile.open(fileobj=mdbx, mode="r:gz") as archive:
        members = {name: archive.extractfile(f"{LIBMDBX}/{name}").read()
                   for name in LIBMDBX_FILES}
    if json.loads(members["VERSION.json"])["git_commit"] != LIBMDBX_COMMIT:
        raise SystemExit("libmdbx VERSION.json names an unreviewed commit")
    verify_tree(LIBMDBX, members.items(), args.install)
    with tarfile.open(fileobj=tls, mode="r:bz2") as archive:
        verify_tree(MBEDTLS, ((member.name.split("/", 1)[1], archive.extractfile(member).read())
                             for member in archive if member.isfile()
                             and member.name.startswith(f"{MBEDTLS}/")
                             and tls_source(member.name.split("/", 1)[1])), args.install)


if __name__ == "__main__":
    main()
