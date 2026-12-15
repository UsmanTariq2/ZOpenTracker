# Third-party notices

ZOpenTracker's own code is released under the [MIT License](LICENSE). That
license does not apply to the third-party components below, which keep their
own licenses. Every release archive contains all the license texts in its
`licenses/` directory, also those of parts that its program does not use.

| Component | License | Where it is used |
| --- | --- | --- |
| libmdbx 0.14.4 | Apache 2.0 | All builds |
| Mbed TLS 4.3.0 and TF-PSA-Crypto 1.3.0 | Apache 2.0 (chosen from Apache 2.0 or GPL 2.0 or later) | All builds except `linux-gnu-standard` |
| nghttp3 1.19.0 with sfparse | MIT | `linux-gnu-standard`, for HTTP/3 |
| Preact 11.3.0 | MIT | The browser console, in the `standard` builds |
| Zig 0.17.1 standard library and runtime | MIT, with parts from LLVM and musl | All builds |
| musl | MIT, with parts under other permissive licenses | `linux-musl` builds |
| GNU C Library (glibc) startup code | LGPL 2.1 or later, mostly with a linking permission | `linux-gnu-standard` |
| mingw-w64 with winpthreads | Zope Public License 2.1, with parts under other permissive licenses | `windows-gnu` programs |

## libmdbx 0.14.4

[`vendor/libmdbx-0.14.4`](vendor/libmdbx-0.14.4) contains the amalgamated
libmdbx source (`mdbx.c`, `mdbx.h`, `mdbx-internals.h`) and its `LICENSE`,
`NOTICE`, `COPYRIGHT` and `VERSION.json`, unmodified, from the `v0.14.4`
release (<https://sourcecraft.dev/dqdkfa/libmdbx>, mirrored at
<https://github.com/Mithril-mine/libmdbx>).

Copyright 2015-2026 Leonid Yuriev. Licensed under the
[Apache License 2.0](vendor/libmdbx-0.14.4/LICENSE); see
[`NOTICE`](vendor/libmdbx-0.14.4/NOTICE) and
[`COPYRIGHT`](vendor/libmdbx-0.14.4/COPYRIGHT), which also records its
derivation from LMDB by Howard Chu. These three texts must accompany a
distributed binary.

Archive SHA-256 for `libmdbx-v0.14.4.tar.gz` is
`fb53f23ae6d9ed219b09792b1687b2f48598b95cfd12afb437d9d5e953052c21`.
See [Storage](docs/storage.md) for provenance and the update procedure.

## Mbed TLS 4.3.0 and TF-PSA-Crypto 1.3.0

The native TLS backend uses a source subset from the
[official Mbed TLS release](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.3.0),
including its bundled TF-PSA-Crypto release.

Archive SHA-256 for `mbedtls-4.3.0.tar.bz2` is
`1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18`.

ZOpenTracker uses the Apache License 2.0 option for
[Mbed TLS](vendor/mbedtls-4.3.0/LICENSE) and
[TF-PSA-Crypto](vendor/mbedtls-4.3.0/tf-psa-crypto/LICENSE).
The included Everest and HACL sources retain the copyright notices of
INRIA and Microsoft Corporation under Apache 2.0. Per-file notices are
preserved in the upstream sources. The license texts must accompany a
distributed binary. See the
[implementation guide](docs/implementation.md) for the verified source
selection and refresh procedure.

## Preact 11.3.0

Part of the browser console. The same text is in
[`licenses/preact/LICENSE`](licenses/preact/LICENSE).

The MIT License (MIT)

Copyright (c) 2015-present Jason Miller

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Zig 0.17.1 standard library and runtime

The programs and libraries are compiled with [Zig](https://ziglang.org/) and
contain parts of its standard library and its runtime (`compiler_rt`), under
Zig's [MIT license](licenses/zig/LICENSE). Some of that code is ported from
other projects:

- Mathematical functions come from musl. See the next section.
- Some `compiler_rt` functions come from LLVM's compiler-rt, under the
  [Apache License 2.0 with LLVM exceptions](licenses/zig/LLVM-LICENSE.TXT),
  or the older LLVM license at the end of that file.

## musl in the Linux musl builds

The `linux-musl` programs are statically linked with the musl C library that
comes with Zig 0.17.1. musl as a whole is under the MIT license, Copyright
© 2005-2020 Rich Felker, et al. Its [`COPYRIGHT`](licenses/musl/COPYRIGHT)
file names the authors and the parts with other terms, such as mathematical
functions from Sun Microsystems, FreeBSD and Arm, and the regular expression
code of TRE. [`NOTICES.txt`](licenses/musl/NOTICES.txt) has the notices from
those source files.

## glibc startup code in the Linux gnu builds

The `linux-gnu-standard` programs load the system's GNU C Library when they
start; the library itself is not in the archives. Zig 0.17.1 also compiles a
small amount of glibc code into these programs: the startup code and a few
functions that glibc always links statically, such as `atexit`. This code is
under the [GNU Lesser General Public License](licenses/glibc/COPYING.LIB),
version 2.1 or later.

- Most of these files add permission to distribute programs linked with them
  without restriction.
- Two files do not: `csu/init.c`, a single constant in both programs, and
  `sysdeps/aarch64/start-2.33.S`, the entry point of the
  `aarch64-linux-gnu-standard` program.

[`NOTICES.txt`](licenses/glibc/NOTICES.txt) has the notices of these files. The
source is in `lib/libc/glibc` of [Zig 0.17.1](https://ziglang.org/download/) and
in [glibc](https://sourceware.org/glibc/). All of ZOpenTracker's source is in
[this repository](https://github.com/UsmanTariq2/ZOpenTracker), so anyone can
change the glibc code and rebuild or relink the program:
[`build-variant.sh`](.github/scripts/build-variant.sh) has the release's build
options, and `zig build --zig-lib=<path>` selects a modified copy of Zig's `lib`
directory.

The `linux-gnu-embedded` libraries contain no glibc code. The `linux-musl` and
Windows builds do not use glibc.

## mingw-w64 in the Windows builds

The Windows programs are linked with startup and library code from the
mingw-w64 that comes with Zig 0.17.1. mingw-w64 as a whole is under the
[Zope Public License 2.1](licenses/mingw-w64/COPYING). Parts have other terms,
such as David M. Gay's number conversion code, Copyright Lucent Technologies.
[`NOTICES.txt`](licenses/mingw-w64/NOTICES.txt) has the notices from those
source files.

Its threading library, winpthreads, is under the MIT license, with parts under
the BSD license of Lockless Inc. See
[`WINPTHREADS.txt`](licenses/mingw-w64/WINPTHREADS.txt).

## nghttp3 1.19.0, system OpenSSL

The optional HTTP/3 transport builds the library sources and public headers
from [nghttp3 1.19.0](https://github.com/ngtcp2/nghttp3/releases/tag/v1.19.0)
under the [MIT license](vendor/nghttp3-1.19.0/COPYING). They include
[sfparse](vendor/nghttp3-1.19.0/lib/sfparse), which has its own
[MIT license](vendor/nghttp3-1.19.0/lib/sfparse/COPYING) with the same terms
and contains a
[UTF-8 decoder by Bjoern Hoehrmann](licenses/nghttp3/UTF8-DECODER.txt), also
under the MIT license.
The upstream archive `nghttp3-1.19.0.tar.xz` has SHA-256
`228e17f5cc3d4de7bfced9912bd09de30e7f45741cc47503cf88d3fa9209e155`.
The transport links the system [OpenSSL](https://openssl-library.org/)
libraries under [Apache 2.0](https://github.com/openssl/openssl/blob/master/LICENSE.txt).
They are loaded from the system when the program starts and are not in the
archives.

The license text of nghttp3 and sfparse:

The MIT License

Copyright (c) 2019 nghttp3 contributors

Copyright (c) 2023 sfparse contributors

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
