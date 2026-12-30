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

## Manual endpoint check

Open [SKDP public interoperability](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-interop.yml), select **Run workflow**, choose **main** and leave **profile** at **all** and **family** at **both**. This selects six independent Ubuntu jobs. Each starts separate server and client processes from the [same public executable](../Harness/interop.c). A single profile and family can be selected for an isolated retry.

The [workflow](../../../../.github/workflows/skdp-interop.yml) verifies the registered source hashes and QSC revision, then builds the selected profile. It waits for the loopback listener without consuming its single connection. Each endpoint must complete the handshake, observe counters at 3, authenticate a distinct binary payload in each direction at sequence 4, compare the plaintext and verify local cleanup. The check demonstrates same-implementation compatibility if both processes pass. It supplies no independent implementation or remote-host evidence.

**Current state** — The three harness variants compiled and linked locally with GCC 14.2.0. The six endpoint jobs await manual dispatch. The [execution manifest](../../../campaign.json) records checks, limits and the expected files. Each job retains evidence for 30 days. Preserve the artifact and verify its checksums before accepting the result. A runner-stopped peer has no independent failure verdict.

[Return to the assurance summary](../../../README.md)
