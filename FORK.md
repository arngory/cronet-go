# arngory/cronet-go

A fork of [SagerNet/cronet-go](https://github.com/SagerNet/cronet-go), the Go bindings of naiveproxy's libcronet, for
the naive client of [Niko](https://github.com/arngory/niko). The library itself is built from
[arngory/naiveproxy](https://github.com/arngory/naiveproxy) (the `naiveproxy` submodule, from its permanent branch
`niko`): the naive stack moved onto Chromium 158, see its FORK.md.

## Branches

| Branch | What |
|---|---|
| `niko-main` | the source and the default branch: upstream `main` up to `e265295` and the changes below. That merge was squashed (arngory/cronet-go#7, `80d2cee`), so git does not know upstream's commits are here: the next sync takes `e265295..upstream/main`, not what `git merge-base` gives. Pull requests go here; a push runs Build (`naive-build.yml`), and Publish runs from here only. Not `niko`: git cannot hold a branch `niko` beside the `niko/*` ones |
| `claude/clever-feynman-w0e2v1` | the source until 2026-11-18 (`41d0e10`, where `niko-main` starts); no longer built |
| `go-158` | the Go module Niko takes: the source with the built libcronet in `lib/` (Android arm, arm64, 386 and amd64, Linux amd64, Windows amd64 and arm64). Build writes it on request (`publish`) and replaces it each time |
| `niko/go-158-20261118` | the `go-158` commit Niko pins now (`747109c`, the first with `NOTICE.chromium.txt`) |
| `niko/go-158-pins` | the commit Niko pinned before (`4fe4c13`; the same libraries, without the notice), kept for the builds that took it |
| `niko/go-154-pins`, `niko/quic-local-roots` | the Chromium 154 line, for Niko's earlier builds |
| `go-158-20261114`, `-2` … `-5` | earlier states of `go-158`. Four of them hold what Niko's releases 1.48.0 to 1.56.0 pin (see below); `-3` (`84acd91`) no release took |
| `main`, `go`, `dev`, `go_dev` | upstream's |

`niko/*` and `go-158-2*` branches are never moved, rewritten or deleted: a pin on a commit that is gone no longer
builds, and the release that took it loses its source. A new pin gets a branch of its own (`niko/go-158-<YYYYMMDD>`).

## What differs from upstream

- **Chromium 158**: the submodule is arngory/naiveproxy, the naive stack ported from klzgrad's Chromium 154 onto 158.
  Upstream's moves of its own submodule (SagerNet/naiveproxy `cronet-go*` branches) are not taken with its merges;
  what they bring goes to arngory/naiveproxy first, then the submodule moves here. Up to `e265295` all of it is in:
  the custom socket factory dials off the network thread, on a Cronet thread pool worker (`c9c1d9d`, `e265295`;
  SagerNet/naiveproxy `d10b212`, `467414d`, in arngory/naiveproxy#4), and the eMudhra blocklist (`2e12f39`;
  SagerNet/naiveproxy `728f5e7`) came with the Chromium 158 import.
- **Datagram streams** for naive's UDP over HTTP/3 (connect-udp, raycontrol `docs/spec/naive-udp-v1.md`):
  `DatagramStream`, `DatagramConn` (`datagram_*.go`), with their errors and counters.
- **Certificate pins** for the node's certificate (raycontrol `docs/spec/cert-pin-v1.md`, `niko-pin`): exact server certificates
  (`exact_server_certificates*`) and public key pins with the trust anchors of the Chrome Root Store
  (`chrome_root_store*.go`); an option for QUIC to take a locally trusted root.
- **CONNECT header fields per stream** and `ConnectError` with the status and fields of a refusal
  (`DialEarlyWithHeaders`, `DialContextWithHeaders`; raycontrol `docs/spec/app-attest-v1.md`).
- **Half-close**: `CloseWrite` on `BidirectionalConn` and `NaiveConn` ends the request's side of a stream (an empty
  write with the end of the stream: END_STREAM over HTTP/2, the stream's FIN over HTTP/3) and leaves the response's
  open, where `Close` cancels the stream. A naive server half-closes the destination on it, as on a client's FIN,
  and the CONNECT of a tunnel that is ended before anything was written still leaves. `NaiveConn` gains the method:
  another implementation of the interface needs it too.
  `NaiveClientOptions.HalfCloseLinger` (`BidirectionalConn.SetHalfCloseLinger`; zero, the default: none) bounds how
  long such a stream may stay with nothing coming: a half-closed stream whose `Read` waits that long with no byte
  coming is reset and the `Read` fails with `ErrHalfCloseLinger`. The time runs only while a `Read` waits: what the
  server sent while nobody read stays in the library's buffers for the next `Read`, so an app slow to read is not
  taken for a silent server; a stream that was never half-closed is not touched. Without it a destination that takes
  the FIN and neither answers nor closes keeps the stream, one of the session's concurrent streams with it, and the
  session from going idle.
- **Windows** amd64 and arm64 libraries; `libcronet.dll` is loaded from the executable's directory only, not `PATH`.
- **Desktop options**: `DenyLoad(reason)`
  stops the purego loader for good after a host's own check refuses the library; `NaiveClientOptions` gains
  `NoPostQuantum` (the library's option `no_post_quantum`: no post-quantum group among the ClientHello's supported
  groups, where X25519MLKEM768 is otherwise),
  `NegotiatePaddingType` (`padding-type-request: 1, 0` on the CONNECT of a blocking dial, and an unpadded tunnel on
  `padding-type-reply: 0`; a reply to a dial that did not ask changes nothing), `QUICIdleTimeout`, `QUICVersion`,
  `QUICDisableTLSZeroRTT` and `StoragePath`. Two changes of behaviour come with it, for every caller:
  - as root (euid 0) the purego loader on Linux and macOS no longer searches `LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`
    or `/usr/local/lib`: only the executable's directory and `/usr/lib`;
  - `ExtraHeaders` that are invalid (not a token, a bad value) or reserved (pseudo-headers, `-` control fields,
    `Proxy-Authorization`, `Padding`, `Padding-Type-*`, `fastopen`, `Host`, `Content-Length`, connection-specific
    fields) are dropped silently, where `DialEarlyWithHeaders` refuses the same fields with an error.

  `cmd/build-naive` builds and packages `libcronet.dylib` for macOS (arm64, amd64), and the library builds
  `shared_library("cronet")` there; that target is unbuilt and untested (no macOS runner yet), so Build runs it only
  on a dispatch with `macos` and Publish never takes it. `linux/arm64` is out of Build and Publish: no runner could
  run its tests; it returns when one can.
- **Licenses next to the library**: each `lib/<os>_<arch>` module carries `NOTICE.chromium.txt`, the licenses of
  Chromium and of each third-party component shipped in it (`Shipped` not `no` in its `README.chromium`), as plain
  text. The minimized tree has no `tools/licenses`, so `cmd/build-naive` makes it from those files when it packages
  the libraries.
- **CI** (`naive-build.yml`): Go unit tests and purego cross-builds, the libraries for the platforms above, the test
  module (`test/`: datagram streams against a quic-go server, certificates, roots, CONNECT fields, post-quantum
  groups, padding negotiation) on Linux and Windows; publishing to `go-158` on request. A dispatch with
  `skip_android_windows` builds and tests Linux alone, to check a change quickly; Publish does not run then.

## Who pins it

| Where | Pin |
|---|---|
| Niko `libcore/go.mod` and its core fork `arngory/sing-box` (branch `niko`, `go.mod`) | `replace` of `github.com/sagernet/cronet-go` and its `lib/*` modules to this fork, `v0.0.0-20261118091355-747109c6b573`: `go-158` at `747109c`, kept by `niko/go-158-20261118`. Niko's build checks that the two replaces match |

Niko's releases, by the commit their `libcore/go.mod` takes and the branch that keeps it:

| Niko | Commit | Branch |
|---|---|---|
| 1.59.0 | `747109c` | `niko/go-158-20261118` |
| 1.57.0, 1.58.0 | `4fe4c13` | `niko/go-158-pins` |
| 1.51.0 to 1.56.0 | `5f3ef3f` | `go-158-20261114-5` |
| 1.50.0 | `5c103a3` | `go-158-20261114-4` |
| 1.49.0 | `d5ec437` | `go-158-20261114-2` |
| 1.48.0 | `036584d` | `go-158-20261114` |
| 1.46.0, 1.47.0 | `0b682fc` | `niko/go-154-pins` |
| 1.29.0 to 1.45.0 | upstream's `0d28acc`, no `replace` | SagerNet/cronet-go |

## Working on it

- A change goes to the source branch by a pull request from a branch of its own, with a test; Build on the merge
  (10 to 20 minutes) runs the tests and builds the libraries. A change to the library itself goes to
  arngory/naiveproxy first, then the submodule moves here ("Update naiveproxy").
- Publishing: Actions → Build → Run workflow with `publish`. It replaces `go-158` with "Build from <source commit>";
  Before Niko moves its pin to the new commit, that commit gets its `niko/go-158-<YYYYMMDD>` branch; the old pin's
  branch stays.
- Checks (`.github/workflows/checks.yml`): "Commit messages" (no bare `#N`; in a fork GitHub links a bare `#N` to
  upstream's issues, so write `arngory/cronet-go#N`) and "Secrets" (gitleaks, rules in `.gitleaks.toml`). Both take
  only the pull request's own line, not upstream's commits.
- A pull request that changes the checks themselves is merged by the owner.
- The rules shared with raycontrol, niko-server and Niko: raycontrol's
  [CONTRIBUTING.md](https://github.com/arngory/raycontrol/blob/main/CONTRIBUTING.md).
