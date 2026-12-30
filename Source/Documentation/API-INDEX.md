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

## Public API scope

The key identity contains four master bytes, eight server bytes and four terminal bytes. The server prefix occupies the first 12 bytes. The client computes the peer hello digest locally. Credential expiry is checked during establishment. Each mutable session has one owner, who serializes access and stops other users before close.

The default regression suite initializes traffic states in memory. Use the [manual two-process workflow](../../Assurance/Components/SKDP/Results/README.md#manual-endpoint-check) to exercise a complete public connection.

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
