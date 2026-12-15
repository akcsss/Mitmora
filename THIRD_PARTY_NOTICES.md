# Third-Party Notices

Mitmora is released under the MIT License (see `LICENSE`). It ports behaviour from, and reuses
code of, the projects below. Their copyright notices and license texts are reproduced here as
required by their licenses.

Third-party Rust crates and npm packages pulled in as dependencies keep their own license files;
`cargo deny check licenses` enforces the allowed set (see `deny.toml`).

## mitmproxy

- Project: https://github.com/mitmproxy/mitmproxy
- Used for: reference behaviour (proxy layers, TLS decisions, options, filter syntax, file formats),
  ported to Rust. Baseline version 12.2.x.
- License: MIT

```
Copyright (c) 2013, Aldo Cortesi. All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## mitmproxy_rs

- Project: https://github.com/mitmproxy/mitmproxy_rs
- Used for: WireGuard, local process capture and user-space network stack, as a Git dependency of
  `mitmora-capture` (from milestone M8). Pinned version 0.12.16.
- License: MIT

```
Copyright (c) 2022, Fabio Valentini and Maximilian Hils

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
```

## BoringTun

- Project: [Cloudflare BoringTun](https://crates.io/crates/boringtun/0.7.1).
- Used for the WireGuard tunnel through mitmproxy_rs 0.12.16.
- License: BSD-3-Clause.

```
Copyright (c) 2019 Cloudflare, Inc. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
    3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Windows redirector and WinDivert

- Binaries: the original [mitmproxy-windows 0.12.16 wheel](https://pypi.org/project/mitmproxy-windows/0.12.16/).
- Redirector source: [mitmproxy_rs v0.12.16](https://github.com/mitmproxy/mitmproxy_rs/tree/v0.12.16/mitmproxy-windows).
  License: LGPL-3.0-or-later.
- Driver and DLL source: [WinDivert 2.2.2](https://github.com/basil00/WinDivert/tree/v2.2.2).
  The upstream distribution includes the driver and its license texts. Mitmora extracts these
  originals with the standalone redirector, and Windows releases include the upstream license
  bundle as `WINDOWS-REDIRECTOR-LICENSE.txt`.
