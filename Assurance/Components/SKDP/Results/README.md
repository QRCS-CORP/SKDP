# SKDP execution evidence

## Manual qualification

**15 of 15 jobs passed on 30 December 2026.** The [coordinator](https://github.com/QRCS-CORP/SKDP/actions/runs/52856217414) dispatched each registered workflow once at [14586f3](https://github.com/QRCS-CORP/SKDP/tree/14586f392bb14bd76341f04450d5ecb397ed2d4a) with [QSC 9f15214](https://github.com/QRCS-CORP/QSC/tree/9f152147ba5cec62b443753dad9df3e1886da880). Every linked job completed on its first attempt with its original ZIP verified and retained.

| Workflow | AES256 · r04 | RCS256 · r05 | RCS512 · r06 |
|---|---|---|---|
| [Interoperability · IPv4](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352) | [Pass · 163626116721](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352/job/163626116721) | [Pass · 163626116519](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352/job/163626116519) | [Pass · 163626116189](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352/job/163626116189) |
| [Interoperability · IPv6](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352) | [Pass · 163626116532](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352/job/163626116532) | [Pass · 163626116448](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352/job/163626116448) | [Pass · 163626116506](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352/job/163626116506) |
| [Serialization](https://github.com/QRCS-CORP/SKDP/actions/runs/52856242643) | [Pass · 163626129707](https://github.com/QRCS-CORP/SKDP/actions/runs/52856242643/job/163626129707) | [Pass · 163626129748](https://github.com/QRCS-CORP/SKDP/actions/runs/52856242643/job/163626129748) | [Pass · 163626129466](https://github.com/QRCS-CORP/SKDP/actions/runs/52856242643/job/163626129466) |
| [Wire layout](https://github.com/QRCS-CORP/SKDP/actions/runs/52856246733) | [Pass · 163626143056](https://github.com/QRCS-CORP/SKDP/actions/runs/52856246733/job/163626143056) | [Pass · 163626142599](https://github.com/QRCS-CORP/SKDP/actions/runs/52856246733/job/163626142599) | [Pass · 163626142961](https://github.com/QRCS-CORP/SKDP/actions/runs/52856246733/job/163626142961) |
| [Session lifecycle](https://github.com/QRCS-CORP/SKDP/actions/runs/52856251207) | [Pass · 163626159042](https://github.com/QRCS-CORP/SKDP/actions/runs/52856251207/job/163626159042) | [Pass · 163626158656](https://github.com/QRCS-CORP/SKDP/actions/runs/52856251207/job/163626158656) | [Pass · 163626159025](https://github.com/QRCS-CORP/SKDP/actions/runs/52856251207/job/163626159025) |

The [qualification ledger](qualification.json) ties each [manifest entry](../../../campaign.json) to its job ID, run and attempt, environment, executable digest, exit codes, verdict lines and artifact record. Both dispatch steps are administrative. The 15 jobs used 267 runner-seconds in total, with at most 12 product jobs active at once.

All 15 ZIP digests and sizes matched the GitHub metadata and upload logs. Each archive contains a checksum manifest. The 123 checksums covered all other files, including the logs, results and raw coverage reports. The original ZIPs, decoded Actions logs and matching metadata are retained outside Git. The campaign register records the bundle digest. The preflight entries describe the earlier compile-only checks. All hosted jobs in this set are complete. Their workflows enforce the original file digests. Keep the original run records with the measured revision.

## Manual endpoint check

The [interoperability run](https://github.com/QRCS-CORP/SKDP/actions/runs/52856238352) passed all six combinations of profile and loopback family. Each [process pair](../Harness/interop.c) established the session with counters at 3, authenticated a distinct binary payload in both directions at sequence 4, compared the plaintext and checked local cleanup. All twelve role logs matched the expected profile, family and summary. Both roles exited zero in every job.

These results [resolve EVD-02](interop.json) for separate processes running the same public implementation. The original in-memory regression suite initializes established states directly.

## Manual serialization checks

The [serialization run](https://github.com/QRCS-CORP/SKDP/actions/runs/52856242643) passed all four [fixture checks](../Harness/serialization.c) per profile. Each master, server and device credential decoded to the expected fields and encoded to the exact fixture bytes. The connect request matched the expected header, profile, payload and length.

| Profile | AT-13 bytes per credential | AT-15 connect request bytes | Result |
|---|---:|---:|---:|
| AES256 · r04 | 56 | 95 | 4/4 |
| RCS256 · r05 | 56 | 95 | 4/4 |
| RCS512 · r06 | 88 | 127 | 4/4 |

## Manual wire layout checks

The [wire run](https://github.com/QRCS-CORP/SKDP/actions/runs/52856246733) passed all seven [layout checks](../Harness/wire.c) per profile. The five remaining handshake frames and both data boundaries matched the expected encoding.

| Profile | Connect response | Each exchange and establish frame | Empty data frame | Maximum data frame | Result |
|---|---:|---:|---:|---:|---:|
| AES256 · r04 | 95 | 69 | 37 | 1,061 | 7/7 |
| RCS256 · r05 | 95 | 85 | 53 | 1,077 | 7/7 |
| RCS512 · r06 | 127 | 149 | 85 | 1,109 | 7/7 |

Lengths are bytes and include the 21-byte header. The two data layouts represent zero and 1,024 plaintext bytes plus the profile tag. Protected fields are opaque in the layout fixtures. The live endpoint jobs supply the evidence for authentication during exchange.

## Manual session lifecycle checks

The [lifecycle run](https://github.com/QRCS-CORP/SKDP/actions/runs/52856251207) passed all three profiles. Each [process pair](../Harness/lifecycle.c) reused its caller-owned storage for two successive IPv4 loopback connections. Each client and server reported both sessions in order, a 1/1 summary and a zero exit.

| Requirement | Verified behavior |
|---|---|
| AT-07 | Each connection delivered its own session and direction markers for records 4 and 5. |
| AT-12 | Each endpoint released its descriptor and cleared traffic state at both closes. |
| AT-14 | The next connection restarted the counters and exchanged its first application record at sequence 4. The original suite covers the counter limit separately. |

The [property matrix](../../../applicability.json) distinguishes ordinary close and restart from resource exhaustion, interrupted I/O and cross-session message handling.

## Instrumentation and diagnostics

The nine serialization, wire layout and lifecycle jobs used GCC 13.3.0 with AddressSanitizer, UndefinedBehaviorSanitizer, leak detection enabled and gcov. Their logs show no sanitizer diagnostic. The 36 raw gcov reports include four C files per job and the inline code emitted from `skdpinternal.h`.

| Public profile | Executed lines | Branches taken |
|---|---:|---:|
| AES256 · r04 | 763 / 977 (78.10%) | 194 / 452 (42.92%) |
| RCS256 · r05 | 749 / 963 (77.78%) | 189 / 442 (42.76%) |
| RCS512 · r06 | 749 / 963 (77.78%) | 189 / 442 (42.76%) |

The [coverage record](coverage.json) combines matching source locations within each profile. Each line or branch counts once, including header locations shared by client and server. The three workloads cover credential and frame conversion, establishment, record processing, normal close and restart. The six optimized interoperability jobs supplied no counters. Their successful IPv6 observations remain valid.

The raw results are below the 95% line and 90% branch targets. No locations have been excluded. Feasibility decisions remain open. The [ledger](qualification.json) preserves the original per-job counts, ZIP digests and executable identities.

Each build reported the same unused `read` result in [QSC socketbase.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/socketbase.c#L2507). [EVD-01](../Analysis/findings.json) groups repeated observations by source and distinguishes compiler messages from the outstanding CodeQL and Clang analyzer reports.

## Earlier native regression

Nine independent CTest job records cover the three public profiles on Linux, Windows and macOS. These earlier jobs are separate from the 15 public qualification jobs above.

| Environment | AES256 | RCS256 | RCS512 |
|---|---|---|---|
| Ubuntu 26.04, GCC 15.2 | [160406019700](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406019700) | [160406020017](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020017) | [160406019997](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406019997) |
| Windows, MSVC 19.52.37032 | [160406020176](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020176) | [160406020081](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020081) | [160406020074](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020074) |
| macOS 26 ARM64, Apple Clang 21 | [160314426377](https://github.com/QRCS-CORP/SKDP/actions/runs/51854375785/job/160314426377) | [160406020079](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020079) | [160406020116](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020116) |

The [integration run](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528) passed eight jobs. Its macOS AES256 job was cancelled. The [repair run](https://github.com/QRCS-CORP/SKDP/actions/runs/51854375785) passed seven jobs, including that combination. Its two macOS RCS jobs were cancelled. Both workflows concluded with failure. All three cancelled jobs have zero executed steps. The [comparison](https://github.com/QRCS-CORP/SKDP/compare/567b67f0cef66d1a2fdb5b21519d9aa7cec6e53d...92996034204616cf76bc63af579d2827ca97c51c) shows no file differences between the integrated revision and the repair merge. The other six overlapping passes and the historical baseline add no new matrix entries.

### Historical logs and named checks

[Hosted evidence](hosted.json) records ten runs, 48 jobs and 45 log extracts. Each executed job refers to its environment, commands, log digest and verdict lines. Those runs listed no downloadable Actions artifacts. The archived lines preserve the verdicts independently of GitHub log retention.

The [runner](../../../../Source/Tests/skdpsessiontest.c#L694-L803) requires seven checks in every profile and an eighth AES record-vector check. The exit code requires all expected checks to pass. CTest suppresses successful console output. The [R01 named extracts](named.json) preserve 22 group and profile combinations from an earlier Linux run. Each profile list appears twice in the original log. One copy is retained here.

The [scheduled CodeQL run](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389) used CLI 2.27.7 and the C/C++ query pack 1.10.2. Each of the three logs lists the same 61 interpreted queries, including 50 problem or path queries, three diagnostics and eight metrics. Query counts describe the analysis performed. Alert counts are unknown. All three uploads completed. The [five public annotations](../Analysis/findings.json#L182) describe two unavailable cache reservations and three full database fallbacks. The reviewed SARIF or equivalent Code Scanning records and the matching Clang report remain unavailable.

The [warning reconciliation](../Analysis/findings.json#L226) uses one build record per job. The three selected Linux CTest builds and three CodeQL builds each report all three warnings. The 15 qualification builds add one socket warning apiece.

| QSC diagnostic | Earlier builds | Qualification builds | Provider evidence |
|---|---:|---:|---|
| [consoleutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/consoleutils.c#L27) · feature macro redefinition | 6 | 0 | Individual disposition missing |
| [socketbase.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/socketbase.c#L2507) · unused read result | 6 | 15 | [Partial review](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Networking/Analysis/supplemental-review.json#L275) on a matching file |
| [stringutils.c](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/stringutils.c#L1116) · discarded qualifier | 6 | 0 | Individual disposition missing |

The [QSC result](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Networking/Results/Tests/QSA-14B-S03.json) covers ordinary POSIX wake and timeout. Interrupted reads, failed reads and simultaneous wait and wake remain outside that observation. The SKDP adapters use blocking I/O. This result contributes no additional SKDP execution.

GCC 15.2.0 produced the six earlier sets of warnings. The [QSC utilities archive](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/SystemUtilities/Results/Archives/github-actions-artifact-16830043301.zip) used GCC 13.3.0 on matching source. The absence of the two utility warnings under that configuration does not establish a correction. The [QSC networking archive](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Networking/Results/Archives/github-actions-artifact-16829692570.zip) reproduces the socket warning. The three later SKDP compile-only observations are recorded separately in [runner preparation](../../../campaign.json#L1917).

[Return to the assurance summary](../../../README.md)
