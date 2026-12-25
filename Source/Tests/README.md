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

The tests establish behavior of the candidate under the tested configuration;
they do not constitute a formal cryptographic proof or production
certification. Windows execution remains to be qualified.

## Repository separation verification

On 4 December 2026, fresh Linux x64 scalar CMake builds of the reorganized
repository passed all three profile test executions (22 named tests total).
The library/test build is independent of SKDP Extended. Visual Studio
project references and source lists were inspected, not built or executed
on Windows.
