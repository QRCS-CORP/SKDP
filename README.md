# SKDP: Symmetric Key Distribution Protocol

[![Build](https://github.com/QRCS-CORP/SKDP/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/SKDP/actions/workflows/build.yml)
[![CodeQL](https://github.com/QRCS-CORP/SKDP/actions/workflows/codeql-analysis.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/SKDP/actions/workflows/codeql-analysis.yml)
[![CodeFactor](https://www.codefactor.io/repository/github/qrcs-corp/skdp/badge)](https://www.codefactor.io/repository/github/qrcs-corp/skdp)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-blue)](#building-skdp)
[![docs](https://img.shields.io/badge/docs-online-brightgreen)](#documentation)
[![Security Policy](https://img.shields.io/badge/security-policy-blue)](https://github.com/QRCS-CORP/SKDP/security/policy)
[![License: QRCS-PREL](https://img.shields.io/badge/License-QRCS--PREL-blue.svg)](License.txt)
[![Language](https://img.shields.io/badge/Language-C%2011%2F17-blue)](#building-skdp)
[![GitHub release](https://img.shields.io/github/v/release/QRCS-CORP/SKDP?sort=date)](https://github.com/QRCS-CORP/SKDP/releases)
[![GitHub Last Commit](https://img.shields.io/github/last-commit/QRCS-CORP/SKDP/main)](https://github.com/QRCS-CORP/SKDP/commits/main)
[![Custom: Standard](https://img.shields.io/badge/Security%20Standard-MISRA--adjacent-blue)](https://misra.org.uk/)
[![Custom: Target](https://img.shields.io/static/v1?label=Target%20Industry&message=Financial&color=brightgreen)](#applications)

**All 15 [public qualification jobs](Assurance/Components/SKDP/Results/README.md#manual-qualification) passed** across AES256, RCS256 and RCS512. The checks cover authenticated IPv4 and IPv6 loopback, serialization, wire layouts and session restart. The [assurance package](Assurance/README.md) documents the measured configurations, claims and evidence.

**A symmetric-only, post-quantum-oriented key distribution protocol with hierarchical credential derivation, mutual authentication and fresh, independent directional session keys — no certificates or public-key infrastructure required.**

---

## Public proof of concept and commercial SDK

> **This is the public SKDP proof-of-concept repository.** It contains the native C protocol library and standalone regression tests for non-commercial research, cryptographic analysis, interoperability testing and evaluation. It is not the commercial SDK, is not a production implementation, and is not licensed for operational deployment. Public source availability does not confer commercial or patent rights.

### SKDP Extended (SKDPE) — licensable SDK

**SKDP Extended** is the separately distributed, private commercial SDK edition of SKDP. It builds upon the same hardened symmetric protocol core and extends it with the APIs, credential lifecycle, administration, integration and qualification facilities needed to evaluate and integrate SKDP into a controlled deployment. The SDK is available only through QRCS Corporation under the applicable written agreement.

The SDK includes:

| Capability | SKDP Extended |
|---|---|
| Native session API | One-shot session ownership, independent IPv4/IPv6 listeners, authenticated data, ping/pong, close and error records, bounded I/O and handshake deadlines, idle and lifetime limits, cooperative cancellation |
| Credential lifecycle | Master, scoped server and device credential issuance, validation, expiration, authenticated sealed credential envelopes and protected storage-provider callbacks |
| Device admission and inventory | Deny-by-default scoped registry, enrollment, generation-based rotation, permanent retirement, active-session reservations, authenticated snapshots and transactional persistence with an independent trusted revision anchor |
| Offline administration | Separate provisioning executable for controlled authority operations, credential import/rewrap, enrollment, rotation, retirement and prepared inventory publication; interfaces for protected custody and authoritative activation |
| Stable native consumer boundary | ABI 1.0, 48 exported functions and three callback signatures, opaque handles, fixed-width result and metadata fields, explicit ownership and capability/profile checks; shared or static library |
| Language bindings | C++17, C#/.NET, Rust, Python, Java and Go wrappers over the same native ABI; no independent cryptographic reimplementation |
| Embedded platform adaptation | Hosted Linux and ARM64 build configurations, bounded native stream transport callbacks, custom entropy/UTC/monotonic-clock port, resource-size queries and cross-architecture qualification material |
| Reference applications | Native C and six-language device/service examples, synthetic IoT telemetry, concurrent sensor gateway, machine-to-machine status inquiry and offline lifecycle examples |
| SDK qualification | Native protocol and session suites, credential and registry tests, C/C++ ABI, provisioning, embedded and interoperability tests, wrapper and example tests, and extended negative/fault-injection, fuzz, load and cross-platform qualification tooling |
| Integration materials | Documented native/ABI APIs, SDK integration and operational guidance, example build instructions and qualification records, provided through authorized distribution channels |

These capabilities introduce the SDK-specific r07/r08/r09 wire profiles. The public evaluation profiles r04/r05/r06 and the SDK profiles are deliberately distinct: the public proof of concept cannot act as an SDK wire peer. The commercial SDK is a separate release candidate/distribution; access does not itself imply completed platform qualification, certification, or licensing for production. Deployment requires a suitable security architecture, trusted storage/rollback anchors and key custody, release qualification and an executed QRCS agreement.

**Commercial licensing, supported implementations and integration inquiries:** [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca?subject=SKDP%20Extended%20SDK%20licensing%20inquiry) · [QRCS Corporation](https://www.qrcscorp.ca) · [General inquiries](mailto:contact@qrcscorp.ca).

---

## Table of Contents

- [Public proof of concept and commercial SDK](#public-proof-of-concept-and-commercial-sdk)
- [Overview](#overview)
- [Why SKDP](#why-skdp)
- [How It Works](#how-it-works)
- [Key Hierarchy](#key-hierarchy)
- [Protocol Profiles](#protocol-profiles)
- [Documentation](#documentation)
- [Repository Layout](#repository-layout)
- [Quick Start](#quick-start)
- [Building SKDP](#building-skdp)
- [Testing and Qualification](#testing-and-qualification)
- [Applications](#applications)
- [Security](#security)
- [License](#license)

---

## Overview

SKDP establishes authenticated, encrypted duplex channels using only symmetric cryptographic primitives and pre-provisioned derivation keys. It is designed for environments where certificate infrastructure is impractical, computationally expensive, or a long-term governance liability — such as embedded fleets, payment systems, industrial control networks and enterprise service meshes.

A three-stage handshake binds both parties to a shared transcript, protects the exchanged secret tokens, derives independent transmit and receive session keys from both token contributions, and mutually confirms traffic keys before protected application traffic is accepted. This reduces reliance on a single static traffic key while preserving a hierarchical symmetric trust architecture.

The hardened native protocol authenticates the complete canonical header of encrypted records and binds exchange messages to the ordered connection transcript. Connection headers use zero sequence and UTC values; their authenticity is established by later transcript-bound exchange verification. The legacy demonstration profiles retain unauthenticated keepalive, termination and error control frames. SKDPE adds authenticated control records and explicit session and credential lifecycle controls.

Because SKDP avoids public-key operations entirely, the cryptographic design relies on the security of its selected symmetric primitives, key lengths, key custody and protocol composition. It avoids the public-key migration problem inherent in conventional public-key-only key establishment, but does not confer immunity to quantum attacks, side-channel resistance, or certified security.

## Why SKDP

Different trust and key-establishment models have different operational and security trade-offs. SKDP targets environments with a trusted provisioning path and a controlled symmetric hierarchy.

| Consideration | Flat pre-shared key system | Certificate-based TLS | SKDP |
|---|---|---|---|
| Scope of long-term compromise | Depends on reuse/scope of PSK | Depends on credential and exchange configuration | Device compromise scoped to that device; server/master compromise affects descendants |
| Fresh session keys | Depends on protocol | Supported | Both secret token contributions feed two independent directional states |
| Forward secrecy against later long-term credential compromise | Depends on key establishment | Available with qualified ephemeral key establishment | Not provided by symmetric-only SKDP; captured handshakes may be decrypted after compromise |
| Certificate lifecycle overhead | None | Certificate issuance, validation, renewal/revocation | None; requires trusted symmetric credential provisioning and lifecycle |
| Quantum-resistance strategy | Depends on algorithms and key lengths | Depends on negotiated algorithms | Symmetric-only AES or RCS with SHA-3-family derivation |
| Constrained systems | Implementation dependent | Implementation and suite dependent | Compact fixed-format symmetric exchanges; suitable for evaluation on constrained platforms |
| Large device fleets | Unique PSKs require managed issuance/storage | Depends on PKI architecture | Scoped deterministic derivation from master and server keys; SDK adds admission inventory |

---

## How It Works

SKDP completes a three-stage handshake before application traffic flows. This conceptual sequence describes the revised native protocol; see the technical specification for the canonical byte-level encoding and verification rules.

```text
Device (client)                                  Server
  |                                                 |
  |---- Connect Request (CH) ---------------------->|  KID, profile, client nonce
  |                                                 |  Validate scope and configuration
  |<--- Connect Response (SH) ----------------------|  server identity/profile/nonce
  |                                                 |
  |    Both: T = H("SKDP-v2-transcript" || H(CH) || H(SH))
  |                                                 |
  |---- Exchange Request -------------------------->|  masked DTK || KMAC
  |                                                 |  Derive DDK, verify tag, unmask DTK
  |<--- Exchange Response --------------------------|  masked STK || KMAC
  |    Verify tag, unmask STK                       |
  |                                                 |
  |    Both: derive C2S and S2C key/nonce material
  |          from DTK || STK and T (separate labels)
  |                                                 |
  |---- Establish Request ------------------------->|  Authenticated random challenge
  |<--- Establish Response -------------------------|  Authenticated hash(challenge)
  |    Verify returned hash                         |
  |                                                 |
  |<=========== Authenticated duplex data =========>|
  |              Independent directional states     |
```

- The connection frames use a canonical 21-byte little-endian header (flag, payload length, sequence and UTC) and an exact 26-byte zero-padded configuration field. SHA3-256 or SHA3-512 hashes the ordered connection frames; the transcript binds their contents and the wire profile to subsequent exchange authentication.
- cSHAKE provides domain-separated expansion of the device derivation key (DDK) to distinct directional token masks and MAC keys. KMAC authenticates the canonical exchange header and masked token before unmasking. Both fresh secret tokens (DTK and STK) enter the derivation of *both* traffic states.
- Application records use **AES-256-GCM** (default) or the QRCS **RCS-256/512** authenticated cipher with profile-specific SHA-3-family derivation. The header is authenticated as associated data. AES-GCM uses a one-shot context per record with a derived four-byte nonce prefix and the little-endian 64-bit record sequence; RCS uses a derived initial nonce and continuous authenticated cipher state.
- Established records enforce sequence and freshness checks. The AES directional sequence limit is `0x00FFFFFF`; the RCS limit is `0xFFFFFFFE`. A fresh exchange is required before exhaustion; there is no automatic rekey. Authentication failure invalidates both directions and clears failed plaintext.
- The public profiles are intended for protocol research, not an operational session-management policy. For authenticated PING/PONG, CLOSE and ERROR events, bounded session lifetimes, registry admission and lifecycle enforcement, evaluate the SKDPE SDK profiles.

## Key Hierarchy

A trusted offline master key can derive large fleets of scoped server and device keys without requiring a server to retain all device secrets.

```text
Master Key  (MID: 4-byte prefix)
    |
    +-- Server Key  (MID || SID: 12-byte prefix)
    |       |
    |       +-- Device Key (MID || SID || DID: 16 bytes)
    |               |
    |               +-- Fresh independent directional session keys
    |
    +-- Server Key  (different SID) ...
```

The canonical KID is 16 bytes: a four-byte master component, eight-byte server component and four-byte device component. Master and server identities use zero for unused suffixes.

- The master credential can be kept offline; provision scoped server credentials independently.
- A compromised device derivation key can expose sessions for that device, including recorded sessions, but does not normally reveal the server derivation key or independently derived peer device keys.
- A compromised server derivation key affects its descendant devices; compromise of a master key affects its entire hierarchy.
- Session-specific key derivation and erasure help isolate traffic-state compromise. **SKDP does not provide forward secrecy against subsequent compromise of a long-term derivation credential.** A separately specified and qualified forward-secret establishment mechanism would be required.
- Provisioning, key storage, identity allocation, credential expiration and retirement are distinct operational concerns. Private SKDPE supplies lifecycle and admission tools; an authoritative enrollment inventory and independently protected rollback anchor are still required.

## Protocol Profiles

| CMake selection | Public SKDP wire profile | SKDPE wire profile | Native compile definitions |
|---|---|---|---|
| AES256 (default) | `r04-skdp-aes256-keccak256` | `r07-skdp-aes256-keccak256` | None |
| RCS256 | `r05-skdp-rcs256-keccak256` | `r08-skdp-rcs256-keccak256` | `SKDP_USE_RCS_ENCRYPTION` |
| RCS512 | `r06-skdp-rcs512-keccak512` | `r09-skdp-rcs512-keccak512` | `SKDP_USE_RCS_ENCRYPTION`, `SKDP_PROTOCOL_SEC512` |

Select one profile at compile time. Both peers must use the identical wire profile; no automatic negotiation or fallback is provided. The r01/r02/r03 labels remain the corresponding credential derivation labels, not supported public wire peers. The protocol and credential identifiers describe different contracts.

---

## Documentation

The current protocol publications are maintained on the QRCS corporate website rather than as PDF copies in this repository.

| Document | Description |
|---|---|
| [Executive Summary](https://qrcscorp.ca/documents/summary/skdp_summary.pdf) | High-level protocol overview, intended markets and use cases |
| [Technical Specification](https://qrcscorp.ca/documents/specification/skdp_specification.pdf) | Message formats, canonical headers, key derivation, cipher suites and protocol semantics |
| [Formal Analysis](https://qrcscorp.ca/documents/analysis/skdp_formal.pdf) | Security model, authentication, confidentiality, key separation and limitations |
| [Native API Index](Source/Documentation/API-INDEX.md) | In-tree source reference for this proof-of-concept version |
| [Native Protocol Reference](Source/SKDP/doxymain.h) | Doxygen overview and revised profile behavior |
| [Test Guide](Source/Tests/README.md) | Independent regression test coverage, profiles and build recipes |

Generate the searchable API reference locally with `doxygen Doxyfile` from the `Source/` directory. Generated HTML is a build artifact, not an authoritative copy of the published protocol documents. Contact [QRCS licensing](mailto:licensing@qrcscorp.ca) for authorized commercial SDK integration and operational documentation.

## Repository Layout

The public native library and tests are under `Source/`. Run CMake from the repository root.

| Path | Contents |
|---|---|
| `Source/SKDP/` | Native C protocol, client/server interfaces, common internals and platform services |
| `Source/Tests/` | Independent standalone protocol/session regression runner |
| `Source/SKDP.sln` | Visual Studio native library and separate test project |
| `CMakeLists.txt` | Native static library and CTest build |
| `cmake/QSCDependency.cmake` | External QSC source/prebuilt static library selection |
| `.github/workflows/` | Build, CodeQL and public qualification workflows |
| [Assurance/](Assurance/README.md) | Scope, design review, results and supporting records |
| `Source/Doxyfile` | Local native API reference generation |
| `License.txt` | QRCS-PREL evaluation license |

The public repository does not contain or depend on SKDPE, the legacy Server/Client console demonstrations, language wrappers, commercial provisioning tools or SDK reference applications.

## Quick Start

The regression runner initializes traffic states in memory and checks records using disposable synthetic credentials. It requires no provisioned files or network services. The [six separate-process jobs](Assurance/Components/SKDP/Results/README.md#manual-endpoint-check) exercise the complete public handshake, authenticated data transfer and close.

### Windows — Visual Studio

1. Obtain the corresponding QSC library source and place it alongside SKDP as described below.
2. Open `Source/SKDP.sln` in Visual Studio 2022 and build the **SKDP** native library and **SKDP.Session.Tests** executable using the same solution configuration.
3. Set **SKDP.Session.Tests** as the startup project and run it.
4. Inspect the named PASS/FAIL results and summary. On an interactive console, press any key at the completion prompt; CI and redirected executions do not wait.

### macOS / Linux — CMake

Use the matching QSC dependency and root CMake build in [Building SKDP](#building-skdp). CTest runs the appropriate test executable with non-interactive completion; failures return a nonzero exit status.

The former Server/Client demonstration workflow is included in the separately distributed SKDPE repository for compatibility evaluation. Do not use its raw key files in production. Real SDK deployments require offline issuance, controlled custody, admission inventory and protected activation; contact QRCS for the integration materials.

---

## Building SKDP

SKDP depends on the [QSC cryptographic library](https://github.com/QRCS-CORP/QSC). QSC is external and is not bundled here.

### Prerequisites

| Requirement | Build baseline |
|---|---|
| CMake | 3.20 or later |
| Windows | Visual Studio 2022 with the C/C++ toolchain (C17) |
| macOS | Clang via Xcode command-line tools |
| Linux | GCC 11+ or Clang 14+ supporting C11 |
| QSC | Matching headers and source/static library, compiler, architecture, CPU features and configuration |
| Doxygen | Optional, for the local API reference |

### Windows (Visual Studio)

1. Place the SKDP and [pinned QSC](https://github.com/QRCS-CORP/QSC/tree/9f152147ba5cec62b443753dad9df3e1886da880) repositories in the same parent directory. The QSC project is `QSC/Source/QSC/QSC.vcxproj`.
2. The checked-in solution expects a nested QSC checkout. For sibling checkouts, use the [solution, include and test project paths](Source/Documentation/API-INDEX.md#visual-studio-paths-for-sibling-checkouts) in the native API guide.
3. Open `Source/SKDP.sln`, select x64 or x86 and Debug or Release, and use matching architecture, CPU features and runtime settings for all three projects.
4. Build **QSC**, **SKDP** and **SKDP.Session.Tests** in order. AES256 is the default. Apply the same profile definitions to the library and tests for RCS256 or RCS512.

### Cross-platform CMake (Windows, macOS, Linux)

From the SKDP repository root, select a trusted compatible QSC checkout. The CI workflows use QSC revision [9f152147ba5cec62b443753dad9df3e1886da880](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880). Use an explicit revision rather than an unreviewed moving dependency for repeatable results.

```sh
cmake -S . -B build/aes -DCMAKE_BUILD_TYPE=Release \
  -DQSC_ROOT=/absolute/path/to/QSC \
  -DSKDP_PROFILE=AES256
cmake --build build/aes --config Release --parallel
ctest --test-dir build/aes -C Release --output-on-failure
```

The source-build option compiles only the explicit QSC modules needed by SKDP; it neither downloads nor modifies QSC and is not a replacement for building the full QSC library. It recognizes the public `Source/QSC` and native `QSC` source layouts or the source directory itself.

Alternatively, supply matching prebuilt headers and a static library (use the appropriate `.lib` path on Windows):

```sh
cmake -S . -B build/aes-prebuilt -DCMAKE_BUILD_TYPE=Release \
  -DQSC_INCLUDE_DIR=/absolute/path/to/QSC/sources \
  -DQSC_LIBRARY=/absolute/path/to/libqsc.a \
  -DSKDP_PROFILE=AES256
cmake --build build/aes-prebuilt --config Release --parallel
ctest --test-dir build/aes-prebuilt -C Release --output-on-failure
```

Repeat in separate build directories for `RCS256` and `RCS512`. Set `-DBUILD_TESTING=OFF` for only the native library. The CMake targets are `SKDP` (static library) and `skdpsessiontest` (test executable). When using an independently built QSC archive, match the architecture, SIMD configuration, compiler and runtime settings exactly. When consuming the static SKDP library outside this build, link the matching QSC library and applicable platform dependencies as well.

### macOS / Linux (Eclipse IDE)

An Eclipse CDT workspace may use the same explicit CMake configuration or equivalent native project settings. Create/import separate QSC, SKDP and test projects and point them at the actual native sources and matching QSC headers and archive. Build in order QSC → SKDP → tests. The current public source layout does not require or ship the old Eclipse demo project files.

### Compiler Flags Reference

Select SIMD features only when supported by the target CPU, compiler and QSC configuration. Examples for GCC/Clang x86-64:

| Flag set | Target requirements |
|---|---|
| Default toolchain flags | Portable baseline; no explicit AVX/AES-NI request |
| `-msse2 -mavx -maes -mpclmul -mrdrnd -mbmi2` | CPU supporting **all** listed features, including BMI2 |
| `-msse2 -mavx -mavx2 -maes -mpclmul -mrdrnd -mbmi2` | CPU supporting AVX2, AES-NI and all other flags |
| `-msse2 -mavx -mavx2 -mavx512f -mavx512bw -mvaes -mpclmul -maes -mrdrnd -mbmi2` | CPU supporting AVX-512 and VAES plus all remaining features |

Use the same flags and feature macros for QSC, SKDP and dependent native translation units (for CMake, set matching `CMAKE_C_FLAGS`). Never assume features from a CPU family name alone. Mismatched compile-time state layouts can cause corruption; unsupported instructions can fault. ARM64 builds use appropriate ARM compiler and QSC feature settings, not x86 flags.

## Testing and Qualification

The public [test runner](Source/Tests/README.md) covers stable serialized credential fixtures, ordered transcript binding, authenticated token wrapping and replay rejection, both secret token contributions, repeated bidirectional records including zero/max lengths, header authentication and sequence exhaustion. The AES case also compares independent AES-GCM vectors and checks nonce reuse rejection.

The [native matrix](Assurance/Components/SKDP/Results/README.md#earlier-native-regression) identifies nine passing operating system and profile combinations on Linux, macOS and Windows. All 15 [earlier Ubuntu jobs](Assurance/Components/SKDP/Results/qualification.json) passed. In the separate [PA-04 dispatch](Assurance/Components/SKDP/Results/README.md#pa-04-public-dispatch), both RCS jobs passed. The original AES256 job failed at the resource-limit check. After the fixture correction, [AT-12 passed in isolation](Assurance/Components/SKDP/Results/at12.json). Both endpoints reset and released their socket objects after simulated descriptor refusal. The formal job was cancelled and full qualification remains open. The [diagnostics record](Assurance/Components/SKDP/Analysis/findings.json) distinguishes completed CodeQL uploads from reviewed analyzer results.

Tests use QSC console utilities and a named result summary. Set `SKDP_TEST_NO_PAUSE=1` or a nonempty `CI` variable for non-interactive runs. The tests contain no production credentials. The full SDK qualification suite and extended results are separately distributed; production validation and cryptographic review remain separate obligations.

---

## Applications

SKDP is designed for environments where symmetric trust can be established at manufacture or enrollment time and where public-key infrastructure overhead is a liability. Suitable evaluation and licensed integration targets include:

- **Finance and payments** — controlled symmetric key distribution for card networks, POS terminals and HSM-based infrastructure.
- **IoT and embedded fleets** — device identities provisioned at manufacture; controlled key renewal, retirement and device admission rather than certificate lifecycle management.
- **Industrial control and SCADA** — authenticated command and telemetry channels in constrained or isolated networks.
- **Enterprise service mesh** — internal service-to-service authentication under a unified symmetric trust model without a certificate dependency.
- **Government and critical infrastructure** — sovereign key control and auditability under a carefully governed hierarchy.

These are intended application areas, not claims of regulatory approval or deployment suitability. Evaluate commercial SKDPE under an authorized agreement and qualify each operational environment.

## Security

Report vulnerabilities privately to [contact@qrcscorp.ca](mailto:contact@qrcscorp.ca). Do not put keys, sensitive fixtures or exploitable details into a public issue. See the [Security Policy](.github/SECURITY.md). QRCS engineering follows its MISRA-adjacent coding and review standard; no MISRA or FIPS certification is asserted by this README.

---

## License

**INVESTMENT INQUIRIES:** QRCS is currently seeking a corporate investor for this technology. Parties interested in licensing or investment should contact [contact@qrcscorp.ca](mailto:contact@qrcscorp.ca) or visit [qrcscorp.ca](https://www.qrcscorp.ca) for a full inventory of products and services.

**PATENT NOTICE:** One or more patent applications (provisional and/or non-provisional) covering aspects of this software have been filed with the United States Patent and Trademark Office (USPTO). Unauthorized use may result in patent infringement liability.

This repository is published under the **Quantum Resistant Cryptographic Solutions Public Research and Evaluation License (QRCS-PREL), 2025–2026**. Read the complete [license terms](License.txt).

This license permits **non-commercial evaluation, academic research, cryptographic analysis, interoperability testing and feasibility assessment only**. It does not permit commercial redistribution, production deployment, operational use, or incorporation into any commercial product or service without a separate written agreement executed with QRCS. No patent license is granted.

For commercial licensing, supported implementations or integration inquiries, contact [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca) or visit [QRCS Corporation](https://www.qrcscorp.ca).

_© 2026 Quantum Resistant Cryptographic Solutions Corporation. All rights reserved._
