# SKDP execution evidence

A device and server running the public Symmetric Key Distribution Protocol (SKDP) establish a session with credentials provisioned in advance. The records below distinguish tests of individual operations in memory from tests in which the peers opened sockets and completed the exchange. The profile identifiers are AES256 r04, RCS256 r05 and RCS512 r06.

## Results at a glance

| Evidence in order of execution | Unit counted | Recorded outcome |
|---|---|---|
| [Native regression](#earlier-native-regression) | One suite per operating system and profile | Nine distinct passing combinations. The two workflows also contain cancellations. |
| [Original qualification](#manual-qualification) | One job per selected profile and task | All 15 passed on their first attempt. The selection job contributed no test result. |
| [Additional native checks](#native-decisions) | One expected response per assigned case and profile | 22 of 23 matched. The AES256 job failed at AT-12. Both RCS jobs passed. |
| [Key-exchange analysis](#formal-evidence) | One decision per model statement | The job was cancelled. None of the 16 statements has a verdict. |
| [Isolated AT-12](#isolated-at-12-verification) | One corrected fixture on r04 IPv4 | Passed. Both endpoints reported connection failure and released their resources. |

Inspection of the original AT-12 preflight build found that the compiler had omitted both endpoint calls. The hosted executable had a different digest. Its log alone cannot establish which calls ran. The separate result answers the cleanup question for the measured path. It leaves the first exit status and the missing AES256 coverage from that job intact.

## PA-04 public dispatch

The [four-job workflow](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124) ran once at [20b0e9c](https://github.com/QRCS-CORP/SKDP/tree/20b0e9cfc84f5c05cda987ce7d66c8170c12afb0) with [QSC 9f15214](https://github.com/QRCS-CORP/QSC/tree/9f152147ba5cec62b443753dad9df3e1886da880). The [ledger](residual.json) records each job, compares expected and observed values and identifies missing formal evidence. The [retention record](../../../campaign.json#L2210) gives the archive bundle name and digest.

| Job | Hosted result | Duration | ZIP artifact ID | Verified files |
|---|---|---:|---:|---:|
| [RES-AES256](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067938) | Failed · 8 of 9 matched | 17 s | [18304626640](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/artifacts/18304626640) | 6 |
| [RES-RCS256](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067869) | Passed · 7 of 7 matched | 23 s | [18304313913](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/artifacts/18304313913) | 12 |
| [RES-RCS512](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067834) | Passed · 7 of 7 matched | 29 s | [18303848457](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/artifacts/18303848457) | 12 |
| [RES-KEX](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067661) | Cancelled | 1941 s | None | — |

All three native ZIP files match their GitHub upload receipts, byte counts and SHA-256 digests. All 30 listed member hashes match. The retained bundle includes those original archives, three decoded job logs, run and job metadata, and the formal job's cancellation record. The public ledger stores the executable digests reported by the runners. The archives contain no executables.

### Native decisions

The three native jobs used GCC 13.3.0 and the frozen sanitizer flags on Ubuntu 24.04 x86-64. Each sanitizer log was empty. Each build reported the same existing QSC socket warning. The AES256 executable exited 1. The two RCS executables exited 0.

| Property | Matched / assigned | Scope of the observation |
|---|---:|---|
| AT-02 | 3 / 3 | Four invalid frame extents rejected, metadata reset and destination intact |
| AT-03 | 3 / 3 | Expiry rejected before write. Failed confirmation left the client down with no plaintext. The server completed after its final write. |
| AT-04 | 3 / 3 | Unexpected initial phase rejected without a reply. Both endpoints reset. |
| AT-05 | 3 / 3 | A request one second beyond tolerance was rejected with both endpoints reset. |
| AT-06 | 3 / 3 | Alternate labels r04 → r05, r05 → r06 and r06 → r04 rejected within their respective builds |
| AT-07 | 3 / 3 | The unrelated context released nothing. The intended context accepted five bytes. |
| AT-09 | 1 / 1 | Shared blocking I/O on r04 handled scripted partial transfers, interruptions, EOF and disconnect. |
| AT-10 | 3 / 3 | Entropy refusal for 32, 32 and 64 bytes. Shared clock and short-write checks ran only on r04. |
| AT-12 | 0 / 1 | The resource-limit fixture missed its required result. The original job supplied no endpoint confirmation. See the [isolated verification](#isolated-at-12-verification). |

The [original fixture](https://github.com/QRCS-CORP/SKDP/blob/20b0e9cfc84f5c05cda987ce7d66c8170c12afb0/Assurance/Components/SKDP/Harness/residual.c#L988-L1020) expected two denied socket calls, two status codes of 5, reset and release. It recorded one denial, two initial values of 16 and neither indicator. The [preflight inspection](../Analysis/findings.json#L539) found that the compiler had removed both endpoint calls. The counter changed inside the socket wrapper, which the linker substituted after compilation. The original guard could therefore miss the change. The preflight and hosted compiler commands match after path normalization, but the executable hashes differ. The hosted record alone cannot establish which instructions ran or whether endpoint cleanup succeeded.

The [corrected fixture](../Harness/residual.c#L969-L1038) preserves reads of the main-thread counter. It captures the probe result, error and count before calling either endpoint. An invalid probe reports `HOLD` with zero endpoint calls and earns no pass. A valid probe is excluded from the denial count. The original endpoint expectations and cleanup checks remain unchanged.

The [driver](../Harness/residual.py#L219-L239) saved every named result before checking the process exit. It stopped before collecting AES256 coverage. All eight matching r04 vectors agree with the saved case file. The r04 job still fails the frozen aggregate requirements. The [property matrix](../../../applicability.json) distinguishes the matching functional observations from that job decision.

### Isolated AT-12 verification

**[Job 163808024965](https://github.com/QRCS-CORP/SKDP/actions/runs/52910958888/job/163808024965) passed 1 of 1 on attempt 1.** The [one-use workflow](https://github.com/QRCS-CORP/SKDP/blob/8d25370e8cc35d321adb547ad57798e8b0eb8e69/.github/workflows/skdp-at12.yml) selected only `residual_limit_test()` in a disposable copy of the [reviewed fixture](https://github.com/QRCS-CORP/SKDP/blob/8778041110bfbee07e78ff44bb7cccbddeb7695d/Assurance/Components/SKDP/Harness/residual.c#L969-L1038). The fixture body, endpoint code, QSC revision, build command and sanitizer settings matched their reviewed inputs. The original four-job workflow stayed unchanged. The branch trigger was [retired](https://github.com/QRCS-CORP/SKDP/commit/5ae37db2d3d43e9d6bfdb8ee95291292896b3a3d).

| Measured condition | Expected | Observed |
|---|---|---|
| Endpoint refusals after the probe | 2 | 2 |
| Client and server errors | 5 and 5 | 5 and 5 |
| Both states reset | Yes | Yes |
| Both socket objects released | Yes | Yes |
| Process exit and sanitizer output | 0 and empty | 0 and empty |

The [case receipt](at12.json) records three wrapper entries including the probe, one client connect and one server listen. State and socket checks preceded teardown. The simulation did not change the host descriptor limit. The result covers the shared r04 IPv4 path. Ordinary close and restart remain supported by the three earlier lifecycle jobs.

The [original ZIP](https://github.com/QRCS-CORP/SKDP/actions/runs/52910958888/artifacts/18307965831) matched the recorded byte count and GitHub digest. All 16 inner checksums matched, including the binary, selected fixture, build and runtime logs, four SKDP coverage reports and fixture counters. The [retained bundle](../../../campaign.json#L2357) also includes the decoded job log, inputs, GitHub metadata and the reconciled receipt.

### Coverage after PA-04

| Profile | Executed lines | Taken branches | New hits, lines / branches |
|---|---:|---:|---:|
| AES256 | 771 / 977 (78.92%) | 198 / 452 (43.81%) | 8 / 4 |
| RCS256 | 766 / 963 (79.54%) | 218 / 442 (49.32%) | 17 / 29 |
| RCS512 | 766 / 963 (79.54%) | 218 / 442 (49.32%) | 17 / 29 |

The [AES256 review](at12.json) matched 12 earlier reports against four from AT-12. The [RCS review](residual.json) matched 24 earlier reports and eight from the original PA-04 run. Both reviews matched source locations, functions and ordered branch positions after aligning the documentation edits. Shared inline locations count once per profile. No counters came from the failed AES256 group or another profile. All raw results remain below 95% lines and 90% branches. No exclusions or adjusted denominators were approved.

### Formal evidence

GitHub recorded cancellation by the repository account after 32 minutes 21 seconds. The last recorded step was collecting the assigned observations. The upload step remained pending. The job-log request returned HTTP 404 with BlobNotFound. The run contained no KEX archive. Neither proof execution for a particular statement nor a process exit could be verified. The [16 assigned statements](../Formal/objectives.json) remain inconclusive. The property review maps each observation to its original scope. FP-01 lacks a reachable model witness. The other 15 statements have no verified verdict. FP-19, FP-07, FP-04 and FP-03 are marked for reuse in the model, but none has a reusable result. The sequence-limit and ordinary restart checks remain separate from FP-20 initialization.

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

| Requirement | Verified behaviour |
|---|---|
| AT-07 | Each connection delivered its own session and direction markers for records 4 and 5. |
| AT-12 | Each endpoint released its descriptor and cleared traffic state at both closes. |
| AT-14 | The next connection restarted the counters and exchanged its first application record at sequence 4. The original suite covers the counter limit separately. |

The [property matrix](../../../applicability.json) distinguishes ordinary close and restart from resource exhaustion, interrupted I/O and cross-session message handling.

## Instrumentation and diagnostics

The following counts cover the earlier 15-job set. See [coverage after PA-04](#coverage-after-pa-04) for the updated profile totals.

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

## Diagnostic review

[EVD-01](../Analysis/findings.json#L63) accounts for **37 compiler messages in 25 selected builds**. Each of the three selected Linux CTest builds and three CodeQL builds reported all three messages. The 15 earlier qualification jobs, three original PA-04 native jobs and isolated AT-12 job each reported the socket warning once. The [retained log inventory](../Analysis/findings.json#L340) excludes duplicate logs, three compile-only preparations and separate provider controls.

| QSC site | Six earlier builds | 15 qualification builds | Four PA-04 builds | Total | SKDP assessment |
|---|---:|---:|---:|---:|---|
| [consoleutils.c:27](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/consoleutils.c#L27) | 6 | 0 | 0 | 6 | The console module redefined `_XOPEN_SOURCE`. The native core has no direct console call. Keep the recorded harness outputs and exits within their tested configurations. |
| [socketbase.c:2507](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/socketbase.c#L2507) | 6 | 15 | 4 | 25 | The event loop ignores a wake read result. The SKDP observations concern blocking I/O. AT-12 exercised socket creation refusal only. |
| [stringutils.c:1116](https://github.com/QRCS-CORP/QSC/blob/9f152147ba5cec62b443753dad9df3e1886da880/Source/QSC/stringutils.c#L1116) | 6 | 0 | 0 | 6 | The substring helper discarded a qualifier. There is no direct native reference to it. The PA-04 result comparison used `qsc_stringutils_strings_equal`. |

All 11 native file hashes matched the source register. The reference check covers direct uses only. The three QSC file identities match the dependency pin and the recorded QSC reviews. The [utilities](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/qualification-status.json#L708-L732) and [networking](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/qualification-status.json#L762-L786) records both withhold broader technical acceptance. Neither utility diagnostic has a recorded individual provider decision.

### Product analyzer evidence

The [scheduled CodeQL run](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389) used CLI 2.27.7 and C/C++ query pack 1.10.2 at `b3b3e5d`. Each log lists the same 61 interpreted queries. The [five workflow notices](../Analysis/findings.json#L203) cover two unavailable cache reservations and three full-database fallbacks. Processing completed in all three jobs.

| Profile | Job | Workflow notices | Raw diagnostics reported | Product alert count |
|---|---|---|---:|---|
| AES256 | [160963173286](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389/job/160963173286) | Cache and database fallback | 3 | Unknown |
| RCS256 | [160963172987](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389/job/160963172987) | Cache and database fallback | 3 | Unknown |
| RCS512 | [160963173349](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389/job/160963173349) | Database fallback | 3 | Unknown |

Lines 1712–1713 of each decoded log report three raw messages and zero generated status summaries. The logs do not identify those messages individually. Line 1718 reports 61 of 585 C files scanned per invocation. That count cannot establish coverage of each SKDP file. The upload receipts at lines 1724 and 1740 support C03. No product alert count can be derived from these totals.

The run had no attached Actions archive. The reviewed CodeQL product results and matching SKDP Clang Static Analyzer record were unavailable. Clang compilation and shared H-03/H-04 controls supply no product analyzer verdict. STATIC remains partial for full qualification.

### Provider evidence

The [QSC review](https://github.com/QRCS-CORP/QSC/blob/58fcb80c538a777565c114372eb74ced3dc500fe/Assurance/Components/Networking/Analysis/supplemental-review.json#L275-L279) identifies the limits of the event-loop evidence. The [QSC result](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Networking/Results/Tests/QSA-14B-S03.json) covers ordinary POSIX wake and timeout. Interrupted reads, failed reads and simultaneous wait and wake remain outside that observation. The SKDP adapters use blocking I/O. This result contributes no additional SKDP execution.

GCC 15.2.0 produced the six earlier sets of warnings. The [QSC utilities archive](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/SystemUtilities/Results/Archives/github-actions-artifact-16830043301.zip) used GCC 13.3.0 on matching source. The absence of the two utility warnings under that configuration does not establish a correction. The [QSC networking archive](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/Components/Networking/Results/Archives/github-actions-artifact-16829692570.zip) reproduces the socket warning. The three later SKDP compile-only observations are recorded separately in [runner preparation](../../../campaign.json#L2044).

[Return to the assurance summary](../../../README.md)


## Conclusion

The completed exchanges, byte comparisons and reuse checks support the public implementation on the configurations recorded here. The separate AT-12 result resolves the fixture discrepancy. The [engineering decision](../../../README.md#assessment-and-qualification-decision) preserves the diagnostic limitations, the measured gaps in coverage and the absence of individual model verdicts. Job totals, named checks and source locations measure different things. Adding them would count the same work more than once.
