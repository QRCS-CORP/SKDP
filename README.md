# SKDP | Symmetric Key Distribution Protocol

SKDP connects a device to a server using symmetric credentials issued before deployment. Each peer contributes fresh key material. The native C library establishes a separate traffic state for each direction and authenticates the header and contents of each application data record.

**QRCS accepted the public implementation for the reviewed scope on 31 December 2026.** All 15 original qualification jobs passed. A later test of socket refusal passed with a corrected fixture. The [assurance report](Assurance/README.md) explains the limits of that decision, including the incomplete key-exchange analysis and the measured coverage.

[Quick start](#quick-start) · [Build instructions](#building-skdp) · [API guide](Source/Documentation/API-INDEX.md) · [Test results](#testing-and-qualification) · [License](License.txt)

## Public proof of concept and commercial SDK

This public distribution contains the native C library, regression suite and assurance fixtures. [QRCS-PREL](License.txt) permits non-commercial research and evaluation. Production use and commercial distribution require a separate written agreement.

### SKDP Extended (SKDPE) — licensable SDK

SKDP Extended adds credential management, admission controls, session APIs and consumer bindings. Its r07, r08 and r09 session profiles use a different wire contract from the public r04, r05 and r06 profiles. A public endpoint cannot act as an SDK session peer.

| Capability | SKDP Extended |
|---|---|
| Native session API | One-shot session ownership, independent IPv4/IPv6 listeners, authenticated data, ping/pong, close and error records, bounded I/O and handshake deadlines, idle and lifetime limits, cooperative cancellation |
| Credential lifecycle | Master, scoped server and device credential issuance, validation, expiration, authenticated sealed credential envelopes and protected storage-provider callbacks |
| Device admission and inventory | Deny-by-default scoped registry, enrolment, generation-based rotation, permanent retirement, active-session reservations, authenticated snapshots and transactional persistence with an independent trusted revision anchor |
| Offline administration | Separate provisioning executable for controlled authority operations, credential import/rewrap, enrolment, rotation, retirement and prepared inventory publication; interfaces for protected custody and authoritative activation |
| Stable native consumer boundary | ABI 1.0, 48 exported functions and three callback signatures, opaque handles, fixed-width result and metadata fields, explicit ownership and capability/profile checks; shared or static library |
| Language bindings | C++17, C#/.NET, Rust, Python, Java and Go wrappers over the same native ABI; no independent cryptographic reimplementation |
| Embedded platform adaptation | Hosted Linux and ARM64 build configurations, bounded native stream transport callbacks, custom entropy/UTC/monotonic-clock port, resource-size queries and cross-architecture qualification material |
| Reference applications | Native C and six-language device/service examples, synthetic IoT telemetry, concurrent sensor gateway, machine-to-machine status inquiry and offline lifecycle examples |
| SDK qualification | Native protocol and session suites, credential and registry tests, C/C++ ABI, provisioning, embedded and interoperability tests, wrapper and example tests, and extended negative/fault-injection, fuzz, load and cross-platform qualification tooling |
| Integration materials | Documented native/ABI APIs, SDK integration and operational guidance, example build instructions and qualification records, provided through authorized distribution channels |

Deployment requires protected key custody, an independent rollback anchor, target qualification and an executed QRCS agreement. Contact [QRCS licensing](mailto:licensing@qrcscorp.ca?subject=SKDP%20Extended%20SDK%20licensing%20inquiry) for SDK integration and distribution terms.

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

A trusted provisioner assigns identities and derives scoped credentials for each server and device. The endpoints use these credentials to authenticate fresh token contributions. Both tokens and the ordered connection transcript contribute to the two directional traffic states.

The server verifies the client's challenge and completes its part of the exchange when it sends the protected response. The client completes after verifying the returned digest. The server receives no final acknowledgement of that verification. The [implementation review](Assurance/Components/SKDP/README.md#design-correspondence) maps these steps to the protocol specification and analysis.

The public profiles authenticate the header of each encrypted data record. Legacy keepalive, termination and error frames are unauthenticated. Applications supply admission policy, transport deadlines, reliable time and exclusive access to mutable connection state.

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

The exchange has three request and response pairs. Both endpoints must select the same [wire profile](#protocol-profiles) at build time.

| Stage | Device | Server |
|---|---|---|
| Connect | Sends the key identity, profile and client nonce. | Checks the requested scope and returns the server identity, profile and nonce. |
| Exchange | Sends its protected token and verifies the server token. | Verifies the device token and returns its own protected contribution. |
| Establish | Sends a protected challenge and verifies the returned digest. | Verifies the challenge and sends its protected digest. |

- The connection frames use a canonical 21-byte little-endian header (flag, payload length, sequence and UTC) and an exact 26-byte zero-padded configuration field. SHA3-256 or SHA3-512 hashes the ordered connection frames; the transcript binds their contents and the wire profile to subsequent exchange authentication.
- cSHAKE provides domain-separated expansion of the device derivation key (DDK) to distinct directional token masks and MAC keys. KMAC authenticates the canonical exchange header and masked token before unmasking. Both fresh secret tokens (DTK and STK) enter the derivation of *both* traffic states.
- Application records use **AES-256-GCM** (default) or the QRCS **RCS-256/512** authenticated cipher with profile-specific SHA-3-family derivation. The header is authenticated as associated data. AES-GCM uses a one-shot context per record with a derived four-byte nonce prefix and the little-endian 64-bit record sequence; RCS uses a derived initial nonce and continuous authenticated cipher state.
- Established records enforce sequence and freshness checks. The AES directional sequence limit is `0x00FFFFFF`; the RCS limit is `0xFFFFFFFE`. A fresh exchange is required before exhaustion; there is no automatic rekey. Authentication failure invalidates both directions and clears failed plaintext.
- The public profiles are intended for protocol research, not an operational session-management policy. For authenticated PING/PONG, CLOSE and ERROR events, bounded session lifetimes, registry admission and lifecycle enforcement, evaluate the SKDPE SDK profiles.

## Key Hierarchy

A 16-byte key identifier (KID) contains a four-byte master component, an eight-byte server component and a four-byte device component. A master identity uses the first four bytes and a server identity uses the first twelve. Unused suffix bytes are zero. Each server can derive credentials for its assigned devices.

- The master credential can be kept offline; provision scoped server credentials independently.
- A compromised device derivation key can expose sessions for that device, including recorded sessions, but does not normally reveal the server derivation key or independently derived peer device keys.
- A compromised server derivation key affects its descendant devices; compromise of a master key affects its entire hierarchy.
- Session-specific key derivation and erasure help isolate traffic-state compromise. **SKDP does not provide forward secrecy against subsequent compromise of a long-term derivation credential.** A separately specified and qualified forward-secret establishment mechanism would be required.
- Provisioning, key storage, identity allocation, credential expiration and retirement are distinct operational concerns. Private SKDPE supplies lifecycle and admission tools; an authoritative enrolment inventory and independently protected rollback anchor are still required.

## Protocol Profiles

| CMake selection | Public SKDP wire profile | SKDPE wire profile | Native compile definitions |
|---|---|---|---|
| AES256 (default) | `r04-skdp-aes256-keccak256` | `r07-skdp-aes256-keccak256` | None |
| RCS256 | `r05-skdp-rcs256-keccak256` | `r08-skdp-rcs256-keccak256` | `SKDP_USE_RCS_ENCRYPTION` |
| RCS512 | `r06-skdp-rcs512-keccak512` | `r09-skdp-rcs512-keccak512` | `SKDP_USE_RCS_ENCRYPTION`, `SKDP_PROTOCOL_SEC512` |

The peers must use identical wire profiles. SKDP has no automatic negotiation or fallback. The labels r01, r02 and r03 identify credential derivation formats. They do not select a wire profile.

---

## Documentation

The current protocol publications are maintained on the QRCS corporate website rather than as PDF copies in this repository.

| Document | Description |
|---|---|
| [Executive Summary](https://qrcscorp.ca/documents/summary/skdp_summary.pdf) | High-level protocol overview, intended markets and use cases |
| [Technical Specification](https://qrcscorp.ca/documents/specification/skdp_specification.pdf) | Message formats, canonical headers, key derivation, cipher suites and protocol semantics |
| [Formal Analysis](https://qrcscorp.ca/documents/analysis/skdp_formal.pdf) | Security model, authentication, confidentiality, key separation and limitations |
| [Native API Index](Source/Documentation/API-INDEX.md) | In-tree source reference for this proof-of-concept version |
| [Native Protocol Reference](Source/SKDP/doxymain.h) | Doxygen overview and revised profile behaviour |
| [Test Guide](Source/Tests/README.md) | Independent regression test coverage, profiles and build recipes |

Generate the searchable API reference locally with `doxygen Doxyfile` from the `Source/` directory. Generated HTML is a build artifact, not an authoritative copy of the published protocol documents. Contact [QRCS licensing](mailto:licensing@qrcscorp.ca) for authorized commercial SDK integration and operational documentation.

## Repository Layout

The public native library and tests are under `Source/`. Run CMake from the repository root.

| Path | Contents |
|---|---|
| `Source/SKDP/` | Native C protocol, client/server interfaces, common internals and platform services |
| `Source/Tests/` | Standalone native protocol and session regression runner |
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

Can a provisioned device complete an exchange, send and receive the intended bytes, then connect again using the same application storage? QRCS examined these operations in the public AES256 (r04), RCS256 (r05) and RCS512 (r06) builds. Each build uses one wire profile.

| Question | What the test did | Recorded result |
|---|---|---|
| Do records behave consistently across platforms? | The [native runner](Source/Tests/README.md) set up both traffic states in memory. It checked empty and maximum-length messages, repeated transfers, header changes, replay and sequence limits. AES256 also used independent AES-GCM record vectors. | [Nine selected suites passed](Assurance/Components/SKDP/Results/README.md#earlier-native-regression), one per profile on Linux, macOS and Windows. Three cancelled jobs contributed no results. |
| Can two endpoints complete a session? | Separate device and server processes on one host performed the exchange over IPv4 and IPv6. Each sent a distinct message for its peer to check. | [Six of six passed](Assurance/Components/SKDP/Results/README.md#manual-endpoint-check). Both processes used SKDP. |
| Are stored credentials and wire bytes stable? | The fixtures encoded and decoded the three credential types, compared a connection request with known bytes and checked the remaining handshake layouts and two data length boundaries. | [Three serialization](Assurance/Components/SKDP/Results/README.md#manual-serialization-checks) and [three layout](Assurance/Components/SKDP/Results/README.md#manual-wire-layout-checks) jobs passed. Layout checks treated protected fields as opaque bytes. |
| Can the application reuse its storage? | The peers closed an IPv4 session and established a second session using the same caller-owned storage. | [Three of three passed](Assurance/Components/SKDP/Results/README.md#manual-session-lifecycle-checks). |
| Do endpoints handle rejection and resource failures? | The [PA-04 checks](Assurance/Components/SKDP/Results/README.md#native-decisions) included malformed input, incorrect profile labels and unavailable resources. | Both RCS jobs passed 7/7. AES256 matched 8/9 and failed at AT-12. The [corrected AT-12 check](Assurance/Components/SKDP/Results/README.md#isolated-at-12-verification) passed separately on r04 IPv4. |
| Did the model establish the key-exchange properties? | The model job was to produce a reachable exchange and an individual decision for each statement. | [Cancelled](Assurance/Components/SKDP/Results/README.md#formal-evidence). All 16 statements remain inconclusive. |

The endpoint, byte-format and storage checks account for all **15 original first-attempt passes** on Ubuntu 24.04. The platform suites, later failure checks and model have separate records. The corrected fixture excluded its own probe from the count of refused sockets. Both endpoints then reported failure, reset their state and released their socket objects. The earlier AES256 job still carries its original failed verdict.

**Conclusion.** The [13 applicable functional properties](Assurance/applicability.json) have support within the measured configurations. QRCS accepted [claims C01–C14](Assurance/claims.json) with the [EVD-01 diagnostic limits](Assurance/Components/SKDP/Results/README.md#diagnostic-review). Line and branch coverage fell below the targets for every profile. [Full protocol qualification remains open](Assurance/README.md#full-qualification). The [evidence catalogue](Assurance/index.json) identifies the source revisions, measurements and decisions.

The local runner prints a result for each named test and a final summary. Set `SKDP_TEST_NO_PAUSE=1` or a nonempty `CI` variable for non-interactive use. Test fixtures use disposable credentials.

---

## Applications

SKDP is designed for environments where symmetric trust can be established at manufacture or enrolment time and where public-key infrastructure overhead is a liability. Suitable evaluation and licensed integration targets include:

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
