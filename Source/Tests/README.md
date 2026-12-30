# SKDP native protocol regression tests

`skdpsessiontest.c` is an independent executable with
directly invoked named tests, synthetic credentials, individual PASS/FAIL
diagnostics and a summary. Success returns 0; failure returns 1. No
persistent operational logs are created.

## Console behavior

The `skdpsessiontest` runner uses QSC `consoleutils` for diagnostics and summaries.
When input and output are both connected to an interactive terminal, completion
prints `Press any key to exit...` and waits through `qsc_consoleutils_get_wait()`.
Redirected or captured output, redirected input, and a nonempty `CI` or
`SKDP_TEST_NO_PAUSE` environment variable disable the pause. Exit codes are
unchanged. Automated test scripts can set `SKDP_TEST_NO_PAUSE=1` explicitly.

## Build and execute

Use the root CMake project (see [repository README](../../README.md)).
The Visual Studio solution includes a separate `SKDP.Session.Tests` console project. See [QSC project paths for sibling checkouts](../Documentation/API-INDEX.md#visual-studio-paths-for-sibling-checkouts).

For a direct Linux GCC build, set `QSC_DIR` and `QSC_LIB` to the absolute paths of the matching QSC header directory and static library. From the repository root, run the following commands.

```sh
cd Source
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

The [public assurance register](../../Assurance/README.md) reconciles the December 25 engineering decision with the completed job logs. The [accepted engineering tree](https://github.com/QRCS-CORP/SKDP/commit/567b67f0cef66d1a2fdb5b21519d9aa7cec6e53d) restored four source notices. The native executable statements, build recipes and regression sources stayed unchanged.

All nine platform and profile combinations have passing suite evidence. Eight come from the [integration run](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528). The equivalent [repair job for macOS AES256](https://github.com/QRCS-CORP/SKDP/actions/runs/51854375785/job/160314426377) completes the matrix. Both runs contain cancellations. The [results ledger](../../Assurance/Components/SKDP/Results/README.md) identifies every selected job and the earlier [baseline](https://github.com/QRCS-CORP/SKDP/actions/runs/47919560068).

The record tests initialize the client and server traffic states directly. The separate [SKDP public interoperability workflow](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-interop.yml) starts both roles in separate processes for a complete exchange. It runs only on manual dispatch.
