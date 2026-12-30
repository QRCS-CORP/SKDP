# SKDP execution evidence

Nine independent CTest job records cover the three public profiles on Linux, Windows and macOS. Each table entry links to the job that supplied the selected passing verdict.

| Environment | AES256 | RCS256 | RCS512 |
|---|---|---|---|
| Ubuntu 26.04, GCC 15.2 | [160406019700](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406019700) | [160406020017](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020017) | [160406019997](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406019997) |
| Windows, MSVC 19.52.37032 | [160406020176](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020176) | [160406020081](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020081) | [160406020074](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020074) |
| macOS 26 ARM64, Apple Clang 21 | [160314426377](https://github.com/QRCS-CORP/SKDP/actions/runs/51854375785/job/160314426377) | [160406020079](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020079) | [160406020116](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528/job/160406020116) |

The [integration run](https://github.com/QRCS-CORP/SKDP/actions/runs/51882840528) passed eight jobs. Its macOS AES256 job was cancelled. The [repair run](https://github.com/QRCS-CORP/SKDP/actions/runs/51854375785) passed seven jobs, including that combination. Its two macOS RCS jobs were cancelled. Both workflows concluded with failure. All three cancelled jobs have zero executed steps. The [comparison](https://github.com/QRCS-CORP/SKDP/compare/567b67f0cef66d1a2fdb5b21519d9aa7cec6e53d...92996034204616cf76bc63af579d2827ca97c51c) shows no file differences between the integrated revision and the repair merge. The other six overlapping passes and the historical baseline add no new matrix entries.

## Reading the results

[Hosted evidence](hosted.json) records ten runs, 48 jobs and 45 log extracts. Each executed job refers to its environment, commands, log digest and verdict lines. Those runs listed no downloadable Actions artifacts. The archived lines preserve the verdicts independently of GitHub log retention.

The [runner](../../../../Source/Tests/skdpsessiontest.c#L694-L803) requires seven checks in every profile and an eighth AES record-vector check. The exit code requires all expected checks to pass. CTest suppresses successful console output. The [R01 named extracts](named.json) preserve 22 group and profile combinations from an earlier Linux run. Each profile list appears twice in the original log. One copy is retained here.

The [scheduled CodeQL run](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389) used CLI 2.27.7. All three jobs completed uploads. The job ledger distinguishes upload status, dependency compiler warnings and cache messages. A diagnostic review still requires the corresponding reports.

## Manual qualification

On 30 December, GitHub showed **zero workflow runs** for each of the first three workflows below. No result archives were available. All 12 jobs remain pending. The [campaign register](../../../campaign.json) lists the workflow IDs, time of review, queries and pending job IDs under `hosted_reconciliation`. The [earlier endpoint review](interop.json) remains available. Missing evidence carries no pass or failure verdict.

| GitHub workflow | Scope | Jobs | Verified results | Initial selection on main |
|---|---|---:|---:|---|
| [Interoperability](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-interop.yml) | IPv4 and IPv6 exchange | 6 | 0 | All profiles, both families |
| [Serialization](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-serialization.yml) | Credential codecs and connect request | 3 | 0 | All profiles |
| [Wire layout](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-wire.yml) | Five other handshake frames and two data boundaries | 3 | 0 | All profiles |
| [Session lifecycle](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-lifecycle.yml) | Close and restart in the same process pair | 3 | 0 | All profiles |

The nine CTest passes above belong to the regression suite. Keep those results separate. Check for existing executions before dispatching any manual workflow. Collect completed jobs by run, attempt, job and profile. For interoperability, also match the address family. Preserve the original archives and verify both the GitHub digest and the enclosed checksums before crediting results.

## Manual endpoint check

Open [SKDP public interoperability](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-interop.yml). For an entirely unexecuted matrix, select **main**, **all** profiles and **both** address families. A single profile and family can be selected independently. EVD-02 remains open.

The [workflow](../../../../.github/workflows/skdp-interop.yml) verifies the registered source hashes and QSC revision, then builds the selected profile. It waits for the loopback listener without consuming its single connection. Each endpoint must complete the handshake, observe counters at 3, authenticate a distinct binary payload in each direction at sequence 4, compare the plaintext and verify local cleanup. The check demonstrates same-implementation compatibility if both processes pass. It supplies no independent implementation or remote-host evidence.

Both endpoint logs, the environment, build record, result and checksums must match the same run, job and attempt. A runner-stopped peer has no independent failure verdict. Artifacts expire after 30 days.

## Manual serialization checks

Open [SKDP public serialization](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-serialization.yml), select **Run workflow**, choose **main** and leave **profile** at **all** for the initial three jobs. Select one profile if only that profile is outstanding. The [workflow](../../../../.github/workflows/skdp-serialization.yml) runs the [fixture harness](../Harness/serialization.c) once per profile. It starts no network endpoints and omits the session suite.

| Profile | AT-13 master, server and device credentials | AT-15 complete connect request |
|---|---|---|
| AES256 · r04 | 56 bytes each | 95 bytes |
| RCS256 · r05 | 56 bytes each | 95 bytes |
| RCS512 · r06 | 88 bytes each | 127 bytes |

The three builds passed local compilation and linking with GCC 14.2.0. Execution remains pending. Each job requires the correct wire identifier, four named passes in order, the 4/4 summary and exit code zero. The request fixture covers one message type. It cannot establish peer interoperability.

Each job records build and runtime output, per-check outcomes, instrumented line and branch counts and checksums. These measurements apply only to that invocation. Verify and retain the original archive within 30 days. Count each job once even when several requirements use the same record.

## Manual wire layout checks

Open [SKDP public wire layout](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-wire.yml), choose **Run workflow**, select **main** and use **all** for the first dispatch. A single profile selects one job. The [workflow](../../../../.github/workflows/skdp-wire.yml) runs the [wire harness](../Harness/wire.c) once per profile. All three builds compiled and linked locally. No execution results have been recorded.

| Profile | Connect response | Each exchange and establish request or response | Empty data frame | Maximum data frame |
|---|---:|---:|---:|---:|
| AES256 · r04 | 95 | 69 | 37 | 1,061 |
| RCS256 · r05 | 95 | 85 | 53 | 1,077 |
| RCS512 · r06 | 127 | 149 | 85 | 1,109 |

Lengths include the 21-byte header. The five handshake checks cover the remaining AT-15 layouts. The two AT-01 fixtures represent zero and 1,024 plaintext bytes plus the profile tag. The harness treats protected bodies as opaque bytes. A pass establishes framing and byte correspondence only. Authentication and endpoint behavior require separate evidence.

Each job must report the expected profile, seven named passes in order, a 7/7 summary and exit zero. Retain the archive within 30 days. The build log, result, console log, per-file coverage and checksums describe one invocation. The existing tests and workflows are excluded.

## Manual session lifecycle checks

The [lifecycle workflow](../../../../.github/workflows/skdp-lifecycle.yml) uses one Ubuntu job per profile and runs only the [successive-session harness](../Harness/lifecycle.c). Choose one profile to isolate an outstanding job. No hosted result is claimed. The three variants compiled and linked locally with GCC 14.2.0.

Each job keeps one server process and one client process alive through two IPv4 loopback connections on distinct ports. Each endpoint reuses its caller-owned session and socket storage. The runner signals the client only after the corresponding listener is ready. Each connection must complete both directions of records 4 and 5 and close successfully.

| Existing requirement | What the job checks |
|---|---|
| AT-07 | Each connection delivers its own expected session and direction markers. |
| AT-12 | The endpoint releases its descriptor and clears traffic state at both closes, before any reinitialization. |
| AT-14 | The next connection starts with reset counters and sends its first application record at sequence 4. The existing counter-limit test remains separate. |

The scope is a normal restart after close. Forced exhaustion and concurrent use are outside this check. Both endpoint logs must show two completed sessions, the matching role, the selected profile, one named pass and a 1/1 summary. Require both zero exits, the job verdict and a verified archive. Retain the environment, build, endpoint, result and coverage records together. Count the process pair once per profile.

[Return to the assurance summary](../../../README.md)
