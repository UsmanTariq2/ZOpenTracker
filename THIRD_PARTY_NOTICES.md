# Third-party notices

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
derivation from LMDB by Howard Chu. Include the license, NOTICE and COPYRIGHT
texts when distributing a binary.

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
preserved in the upstream sources. Include the license texts and notices
when distributing the standalone binary. See the
[implementation guide](docs/implementation.md) for the verified source
selection and refresh procedure.

## Project license

The ZOpenTracker project's own license requires an explicit owner choice and
has not been inferred from dependency licenses.

## Preact 11.3.0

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

## Winpthreads in the Windows GNU build

Zig 0.17.1 provides the MinGW-w64 threading runtime. The following
notices come from its pthread header and mutex implementation.

```text
/*
   Copyright (c) 2011-2016 mingw-w64 project
   Copyright (c) 2011, 2014 mingw-w64 project
   Copyright (c) 2015 Intel Corporation

   Permission is hereby granted, free of charge, to any person obtaining a
   copy of this software and associated documentation files (the "Software"),
   to deal in the Software without restriction, including without limitation
   the rights to use, copy, modify, merge, publish, distribute, sublicense,
   and/or sell copies of the Software, and to permit persons to whom the
   Software is furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included in
   all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
   FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
   DEALINGS IN THE SOFTWARE.
*/

/*
 * Parts of this library are derived by:
 *
 * Posix Threads library for Microsoft Windows
 *
 * Use at own risk, there is no implied warranty to this code.
 * It uses undocumented features of Microsoft Windows that can change
 * at any time in the future.
 *
 * (C) 2010 Lockless Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 *
 *  * Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *  * Neither the name of Lockless Inc. nor the names of its contributors may be
 *    used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AN
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 */
```

## nghttp3 1.19.0 and system OpenSSL

The optional HTTP/3 transport builds the library sources and public headers
from [nghttp3 1.19.0](https://github.com/ngtcp2/nghttp3/releases/tag/v1.19.0)
under the [MIT license](vendor/nghttp3-1.19.0/COPYING).
The upstream archive `nghttp3-1.19.0.tar.xz` has SHA-256
`228e17f5cc3d4de7bfced9912bd09de30e7f45741cc47503cf88d3fa9209e155`.
The transport links the system [OpenSSL](https://openssl-library.org/)
libraries under [Apache 2.0](https://github.com/openssl/openssl/blob/master/LICENSE.txt).
