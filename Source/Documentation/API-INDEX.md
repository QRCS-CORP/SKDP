# SKDP native API reference

The public evaluation edition provides the three native wire profiles documented in the [repository README](../../README.md).

| Interface | Reference |
|---|---|
| Protocol and credential types | [skdp.h](../SKDP/skdp.h) |
| Client | [skdpclient.h](../SKDP/skdpclient.h) |
| Server | [skdpserver.h](../SKDP/skdpserver.h) |
| Common configuration | [skdpcommon.h](../SKDP/skdpcommon.h) |
| Platform services | [skdpplatform.h](../SKDP/skdpplatform.h) |
| Protocol overview | [doxymain.h](../SKDP/doxymain.h) |
| Regression testing | [Test guide](../Tests/README.md) |
| Public assurance | [Engineering review, qualification evidence and open requirements](../../Assurance/README.md) |

## Evidence for callers

A provisioned SKDP device and server use the native API to establish a session and protect application data in both directions. The [two-process checks](../../Assurance/Components/SKDP/Results/README.md#manual-endpoint-check) completed all six profile and address-family combinations. The [three lifecycle jobs](../../Assurance/Components/SKDP/Results/README.md#manual-session-lifecycle-checks) each established a second IPv4 session with the same caller-owned storage.

Treat a successful server send as local completion. The device can still reject the returned challenge digest. The [confirmation check](../../Assurance/Components/SKDP/Results/README.md#native-decisions) recorded that distinction. The [isolated refusal check](../../Assurance/Components/SKDP/Results/README.md#isolated-at-12-verification) confirmed cleanup on r04 IPv4. These results support the [reviewed native contracts](../../Assurance/README.md#security-contract) within their recorded scope.

## Public API scope

The key identity contains four master bytes, eight server bytes and four terminal bytes. The server prefix occupies the first 12 bytes. The client computes the peer hello digest locally. Credential expiry is checked during establishment. Each mutable session has one owner, who serializes access and stops other users before close.

The default regression suite initializes traffic states in memory. The [two-process results](../../Assurance/Components/SKDP/Results/README.md#manual-endpoint-check) cover the complete public connection.

### Contract clarifications

- The client computes its server hello digest from the received frame. Credential expiry applies at setup. The exchange reset clears the stored expiry. Applications enforce any ongoing session lifetime policy.
- Both decrypt operations use caller-owned output storage with an explicit capacity. A valid output length pointer receives zero on error. A failed cipher check clears the attempted plaintext and retires both traffic directions. Stop using that session and close it.
- The legacy names `SKDP_DID_SIZE` and `SKDP_TID_SIZE` have values 12 and 4. The current layout uses a 12-byte server prefix and four terminal bytes. Use the public typedef `skdp_keep_alive_state` for the legacy keepalive state.
- The external helper `client_connect_request` forwards to the profile-specific implementation. It has no public declaration. The supported connection entry points are in [skdpclient.h](../SKDP/skdpclient.h).

## Visual Studio paths for sibling checkouts

At the [QSC revision used by the public build](https://github.com/QRCS-CORP/QSC/tree/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC), the project resides under `Source/QSC`. The checked-in SKDP solution expects a nested `SKDP/QSC/QSC` directory. For separate SKDP and QSC repositories in the same parent directory, use these local project paths.

| Reference | Sibling checkout path |
|---|---|
| QSC project relative to `Source/SKDP.sln` | `..\..\QSC\Source\QSC\QSC.vcxproj` |
| Additional QSC include directory for both SKDP projects | `$(SolutionDir)..\..\QSC\Source\QSC` |
| QSC project relative to `Source/Tests/SKDP.Session.Tests.vcxproj` | `..\..\..\QSC\Source\QSC\QSC.vcxproj` |

The [CMake build](../../README.md#cross-platform-cmake-windows-macos-linux) accepts the QSC checkout root directly.

## Generated reference

Run these commands from the repository root.

```sh
cd Source
doxygen Doxyfile
```

Open `build/doxygen/html/index.html` relative to the repository root. Generated HTML is a build artifact.
