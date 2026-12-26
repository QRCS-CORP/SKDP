# SKDP native protocol regression tests

`skdpsessiontest.c` is an independent executable with
directly invoked named tests, synthetic credentials, individual PASS/FAIL
diagnostics and a summary. Success returns 0; failure returns 1. No
persistent operational logs are created.

## Console behavior

Native test runners use QSC `consoleutils` for test diagnostics and summaries.
When input and output are both connected to an interactive terminal, completion
prints `Press any key to exit...` and waits through `qsc_consoleutils_get_wait()`.
Redirected or captured output, redirected input, and a nonempty `CI` or
`SKDP_TEST_NO_PAUSE` environment variable disable the pause. Exit codes are
unchanged. Automated test scripts can set `SKDP_TEST_NO_PAUSE=1` explicitly.

## Build and execute

Use the root CMake project (see [repository README](../../README.md)).
The Visual Studio solution also includes a separate
`SKDP.Session.Tests` console project.

For a direct Linux GCC build, use matching QSC headers and library:

```sh
gcc -std=c11 -D_DEFAULT_SOURCE -DNDEBUG -O2 -Wall -Wextra -Wpedantic -Werror \
    -I"$QSC_DIR" -ISKDP SKDP/skdp.c SKDP/skdpclient.c SKDP/skdpserver.c \
    SKDP/skdpplatform.c Tests/skdpsessiontest.c "$QSC_LIB" -pthread -lm \
    -o skdpsessiontest
./skdpsessiontest
```

Repeat with the following profiles. Use matching definitions for every
native SKDP translation unit and the test, and a matching QSC architecture
and CPU-feature build.

| CMake profile | Native wire profile | Additional definitions | Named tests |
|---|---|---|---:|
| AES256 | r04-skdp-aes256-keccak256 | None | 8 |
| RCS256 | r05-skdp-rcs256-keccak256 | SKDP_USE_RCS_ENCRYPTION | 7 |
| RCS512 | r06-skdp-rcs512-keccak512 | SKDP_USE_RCS_ENCRYPTION, SKDP_PROTOCOL_SEC512 | 7 |

## Coverage

The regression runner exercises stable serialized credential fixtures,
ordered hello transcript binding, authenticated wrapping and replay rejection,
both secret token contributions to both directions, repeated bidirectional
records (including zero-length and maximum-length messages), authenticated
headers, and sequence exhaustion. The AES-specific eighth test compares two
records with independently generated AES-GCM vectors and rejects nonce reuse.

## Engineering qualification

The engineering review was accepted on 25 December 2026. The accepted native
revision is [567b67f](https://github.com/QRCS-CORP/SKDP/commit/567b67f0cef66d1a2fdb5b21519d9aa7cec6e53d),
using QSC revision `9f152147ba5cec62b443753dad9df3e1886da880`.
The four source-file changes restore the repository license notice without
changing executable source. The build and public regression sources are unchanged.

| Evidence | Result |
|---|---|
| [Hosted native baseline](https://github.com/QRCS-CORP/SKDP/actions/runs/47919560068) | 9/9 platform/profile jobs passed |
| [Hosted CodeQL baseline](https://github.com/QRCS-CORP/SKDP/actions/runs/50577741946) | 3/3 profile analyses passed |
| Local Linux x64 GCC 14.2 regression | 22/22 named tests passed (8 AES256, 7 RCS256, 7 RCS512) |
| [Hosted repair native qualification](https://github.com/QRCS-CORP/SKDP/actions/runs/51854375785) | 7/9 jobs passed: all Linux and Windows profiles and macOS AES256 |
| [Hosted repair CodeQL](https://github.com/QRCS-CORP/SKDP/actions/runs/51854375882) | 3/3 analyses completed successfully |

The two remaining macOS profiles (RCS256 and RCS512) were not acquired by
hosted runners. Their exact-revision executions remain outstanding. The
engineering integration was authorized on the verified baseline, current
regression evidence and unchanged executable source.

The integrated revision was verified against the repair Git tree
`145bfc0c7d1e17af53e6be4029980afa14b0c227`.
[Post-integration native qualification](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528)
and [post-integration CodeQL](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840456)
were dispatched automatically on integration. At the closure observation,
all six Linux and Windows native jobs passed; macOS and CodeQL jobs were
still outstanding. The linked runs provide their subsequent execution status.

The scope of this review is the public native implementation and regression
harness. Engineering acceptance does not change the repository distribution
terms.
