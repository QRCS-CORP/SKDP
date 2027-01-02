# SKDP public assurance

QRCS Corporation · Engineering decision of 31 December 2026 · Publication review of 1 January 2027

QRCS-PSAAS 1.1 · QRCS Assurance Project Template

The Symmetric Key Distribution Protocol (SKDP) lets a device and a server establish an encrypted session using credentials from a common provisioning hierarchy. The assessment followed a session from the first connection request to the release of endpoint state. It asked whether peers agreed on the exchange, protected each direction of traffic and handled invalid input or unavailable resources as specified.

**QRCS closed the public engineering review on 31 December 2026.** The project owner [accepted](campaign.json#L333-L351) all 14 [claims C01–C14](claims.json) for r04, r05 and r06 with the [EVD-01 diagnostic limitations](Components/SKDP/Analysis/findings.json#L63). The evidence supports all 13 applicable functional properties within this scope. [Full protocol qualification](#full-qualification) remains open.

## How to read the evidence

The [original 15 jobs](Components/SKDP/Results/README.md#manual-qualification) covered four activities. Six ran device and server processes over local IPv4 and IPv6 connections. Three compared saved credentials and request bytes, three checked frame layouts and three reused endpoint storage for a second connection. **All 15 passed.** The [nine platform results](Components/SKDP/Results/README.md#earlier-native-regression) cover the in-memory runner separately.

The [later assessment](#pa-04-results) tested rejection and cleanup. Its AES256 job failed to confirm cleanup. Inspection found that the preflight build omitted both endpoint calls. The hosted record alone cannot establish which calls ran. A [separate check](Components/SKDP/Results/README.md#isolated-at-12-verification) confirmed that both r04 IPv4 endpoints reset and released their sockets on refusal. That evidence closed EVD-03. Cancellation of the key-exchange job left all 16 formal statements without verdicts.

Use the [implementation review](Components/SKDP/README.md) to trace the behaviour to source and the [execution record](Components/SKDP/Results/README.md) to trace observations to jobs. A claim describes an engineering decision. A property describes a specific requirement. Several properties can support one claim, and a job can exercise several properties.

## Scope and measured results

The [engineering review](Components/SKDP/README.md) covers the native public profiles AES256 (r04), RCS256 (r05) and RCS512 (r06) at [b3b3e5d](https://github.com/QRCS-CORP/SKDP/tree/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999) with [QSC 9f15214](https://github.com/QRCS-CORP/QSC/commit/9f152147ba5cec62b443753dad9df3e1886da880). The [coordinator](https://github.com/QRCS-CORP/SKDP/actions/runs/52856217414) selected six two-process exchanges and three jobs each for serialization, wire layout and lifecycle at [14586f3](https://github.com/QRCS-CORP/SKDP/tree/14586f392bb14bd76341f04450d5ecb397ed2d4a). All 15 jobs matched the original native file hashes and passed on their first attempt. The [documentation review](Components/SKDP/Analysis/source-review.json#L2272) maps those measurements to the revised comments.

| Evidence | Supported conclusion | Boundary |
|---|---|---|
| [Earlier qualification](Components/SKDP/Results/qualification.json) | 15 passes on Ubuntu 24.04 with GCC 13.3.0 | Loopback uses two processes running the same implementation. The layout fixtures use opaque protected fields. |
| [Earlier instrumentation](Components/SKDP/Results/README.md#instrumentation-and-diagnostics) | Nine instrumented jobs completed without a reported sanitizer error. All 36 gcov reports reconciled. | Measurements apply to the paths exercised in each build. |
| [Native regression](Components/SKDP/Results/hosted.json) | Nine selected passing CTest jobs across Linux, Windows and macOS | Two runs contribute to the matrix. Both contain cancellations. |
| [Named results](Components/SKDP/Results/named.json) | Historical output shows 8 AES256, 7 RCS256 and 7 RCS512 group passes | The 22 results overlap the hosted suite. |
| [Source review](Components/SKDP/Analysis/source-review.json) | 11 files reviewed, 66 definitions documented and 33 exported declarations matched | The inspection covers the reviewed native files. The coverage record includes four C files and the shared inline header. |
| [CodeQL](Components/SKDP/Results/README.md#diagnostic-review) | Three uploads completed at `b3b3e5d`. The five workflow notices were reviewed. | C03 covers upload completion. Product alert counts and the Clang Static Analyzer verdict remain unknown. |
| [Original PA-04 results](Components/SKDP/Results/residual.json) | 22 of 23 native cases matched, supporting eight functional criteria | The AES256 group failed AT-12 and supplied no coverage. |
| [Isolated AT-12 result](Components/SKDP/Results/at12.json) | The corrected r04 fixture passed 1 of 1 and closed EVD-03 | Only the common IPv4 descriptor refusal path was exercised. |
| [Formal objectives](Components/SKDP/Formal/objectives.json) | The model maps 16 applicable statements to the reviewed public exchange | Cancellation left no retained witness or proof verdict. |

## Security contract

A provisioner controls the master, server and device hierarchy. Each public endpoint uses a fixed wire profile. The two complete connection frames establish the ordered transcript. The peers authenticate their wrapped token contributions and use both inputs to construct separate transmit and receive states. The client checks the protected reply to its challenge. The server completes after sending that reply. The protocol has no final acknowledgement of client acceptance.

The public contract assumes trusted provisioning, fresh entropy, usable UTC, sound endpoint custody and serialized access to each mutable state. The network may delay, repeat or reorder records. The data path checks the next sequence, timestamp, size and authentication result. The header is visible. The legacy keepalive, error and termination messages have no authentication guarantee. Applications own transport deadlines and admission policy. Long-term credential compromise can affect recorded traffic in the corresponding hierarchy. These profiles provide neither forward secrecy nor an in-band ratchet.

## Assessment and qualification decision

The [PA-04 assessment](campaign.json#L1385) applies the eight template objectives. OpenAI Codex performed the internal review of source, dependency and job records. A second pass checked the wording against the source and the limits of inherited results. The 31 December documentation reconciliation used the retained evidence and preserved the original verdicts.

| Register | Disposition |
|---|---|
| [Property matrix](applicability.json) | **47 supported within scope, seven inapplicable and 16 inconclusive.** The 16 are the key-exchange statements. Of 29 previously pending properties, the earlier assessment credited four, the four-job dispatch supported eight and isolated AT-12 supported one. |
| [DOC-01 through DOC-03](Components/SKDP/Analysis/findings.json) | All three documentation findings are resolved. The review confirmed contracts for all 66 definitions, including 38 additions. The 11 native files match the reviewed implementation after comment removal. All 17 PREL notices match. |
| [EVD-02](Components/SKDP/Analysis/findings.json) | All six profile and address-family pairs completed the two-process exchange. The [endpoint record](Components/SKDP/Results/README.md#manual-endpoint-check) closes the loopback evidence gap. |
| [EVD-03](Components/SKDP/Analysis/findings.json#L539) | The corrected fixture reached both endpoints. The separate AT-12 result resolves the resource-limit case while preserving the original job outcome. |
| [EVD-01](Components/SKDP/Analysis/findings.json#L63) | The [diagnostic review](Components/SKDP/Results/README.md#diagnostic-review) accounts for 37 compiler messages at three QSC sites across 25 builds and five GitHub workflow notices. The engineering disposition preserves the limits of C01–C14. Broader QSC decisions and product analyzer results remain open for full qualification. |

**Scope of acceptance.** The [owner decision](campaign.json#L333-L351) applies to the [reviewed package](https://github.com/QRCS-CORP/SKDP/tree/71caae4d324cf0420e9caf76b56eb5adc1b64741/Assurance) and preserves the accepted native baseline. The [PA-04 record](campaign.json#L1593) identifies the source tree, dependency revision and exclusions. C03 covers CodeQL upload completion only. The original AES256 failure and the 16 inconclusive KEX statements retain their recorded outcomes. The decision grants no risk waiver, private SDK acceptance or commercial release authorization.

## PA-04 results

[Run 52903927124](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124) used [20b0e9c](https://github.com/QRCS-CORP/SKDP/tree/20b0e9cfc84f5c05cda987ce7d66c8170c12afb0) on its first attempt. The [frozen manifest](campaign.json#L1653) and [preparation record](campaign.json#L2044) preserve the planning decisions. The [execution record](campaign.json#L2210) and [case ledger](Components/SKDP/Results/residual.json) give the actual results. No previous job was repeated.

| Job | GitHub status | Retained result |
|---|---|---|
| [RES-AES256](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067938) | Failed | Eight of nine matched. AT-12 differed. The process exited 1 before coverage collection. |
| [RES-RCS256](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067869) | Passed | Seven of seven matched. Exit 0 and four coverage reports. |
| [RES-RCS512](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067834) | Passed | Seven of seven matched. Exit 0 and four coverage reports. |
| [RES-KEX](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067661) | Cancelled | GitHub retained a cancellation annotation. No job log, archive, witness or individual verdict was recoverable. |

**[AT-12 verification](https://github.com/QRCS-CORP/SKDP/actions/runs/52910958888/job/163808024965) passed on the first attempt.** The [corrected fixture](Components/SKDP/Harness/residual.c#L969-L1038) excluded its probe before measuring two endpoint refusals. Both calls returned error 5. Both cleanup indicators were set. The [isolated receipt](Components/SKDP/Results/at12.json) records exit 0 and an empty sanitizer log. The original job retains its exit status and contributes no coverage counters.

**All 16 KEX statements remain inconclusive.** The [property review](Components/SKDP/Formal/objectives.json) identifies the engineering support for each [mapped statement](Components/SKDP/Formal/correspondence.json). The cancelled job left no honest model witness or individual verdict. FP-20 separates the unproved initialization claim from the earlier record-limit and restart observations.

The [evidence review](Components/SKDP/Results/README.md#pa-04-public-dispatch) separates the original dispatch, the [static review](campaign.json#L2318) and the [isolated verification](campaign.json#L2357). All completed cases were preserved. The temporary trigger was retired. The public decision covers the native edition. The extended SDK has its own qualification record.

### Coverage by profile

The [coverage comparison](Components/SKDP/Results/README.md#coverage-after-pa-04) counts each matching source location once within its profile, including inline code. The three totals incorporate the earlier instrumented jobs, both successful RCS jobs and the isolated r04 check. No locations were excluded.

| Public profile | Lines executed | Branches taken |
|---|---:|---:|
| AES256 · r04 | 771 / 977 (78.92%) | 198 / 452 (43.81%) |
| RCS256 · r05 | 766 / 963 (79.54%) | 218 / 442 (49.32%) |
| RCS512 · r06 | 766 / 963 (79.54%) | 218 / 442 (49.32%) |

### Full qualification

All three raw results are below the 95% line and 90% branch targets. The [campaign register](campaign.json) preserves the original gates. The following evidence requirements overlap the property and finding registers.

| Remaining decision | Minimum evidence for full qualification |
|---|---|
| Diagnostics | Review the three CodeQL profile results for run 52057681389 and the matching SKDP Clang Static Analyzer report. Complete the [QSC warning decisions](Components/SKDP/Analysis/findings.json#L63) within their provider scope. |
| Instrumentation and coverage | Review [coverage and feasibility](Components/SKDP/Results/README.md#coverage-after-pa-04) and residual critical paths against the existing 95% line and 90% branch targets. Account for the applicable input budgets and integrated sanitizer evidence. |
| Protocol analysis | Reconcile the selected bounded, timing and binary records with the actual configurations. The [applicable formal objectives](Components/SKDP/Formal/objectives.json) require individual results and a reachable witness. Separate subsequent record progression from exchange initialization. |
| Platforms and dependencies | Confirm the compiler and ISA evidence for advertised configurations, the applicable shared control versions and the [pinned QSC dispositions](dependency-map.json). |

The nine QSC mappings preserve their component and build limits. Of 55 file and revision comparisons, 52 matched. The three socket-client functions used by SKDP match across the two differing socket-client files. The later AES implementation differs. Provider records and hosted tool controls add no SKDP executions.

Full protocol qualification remains open. Commercial release and SDK execution have separate requirements. The [catalogue](index.json) resolves the evidence identifiers. The [evaluation terms](../License.txt) remain unchanged.

## Conclusion

The reviewed peers exchanged data in both directions and reused application storage across two sessions. The measured rejection paths support the endpoint error contract within the profiles listed above. Implementers must still enforce provisioning policy and deadlines. In particular, the server cannot infer client acceptance from its own successful send. A deployment assessment must also account for the unauthenticated control traffic in this edition.

The 1 January publication review checked the existing records and inventories. It added no executions, changed no verdicts and left the original qualification criteria in force.

## Reproduction and integrity

The [15 original artifacts](Components/SKDP/Results/qualification.json) matched their recorded byte counts and SHA-256 digests. All 123 internal checksums matched. The [four-job evidence bundle](campaign.json#L2210) and the [isolated AT-12 bundle](campaign.json#L2357) also matched their recorded digests. The three original PA-04 archives contained 30 verified payload checksums. The isolated AT-12 archive contained another 16. The [EVD-01 evidence](Components/SKDP/Analysis/findings.json#L63) preserves six decoded logs, three annotation records and the diagnostic inventory. The raw archives remain outside Git. The [results guide](Components/SKDP/Results/README.md) links the original jobs and explains how to read the counters.

Use the [selected commands, source IDs and environment records](Components/SKDP/Results/hosted.json) for the historical jobs. The [test guide](../Source/Tests/README.md) describes the in-memory runner. The [job guide](Components/SKDP/Results/README.md#manual-qualification) links each completed job to its workflow and evidence. Verify the retained records without repeating the tests.

From a clean checkout with LF line endings, verify the published files with the following command.

```sh
cd Assurance
sha256sum -c SHA256SUMS
```

The [artifact inventory](artifacts.json) identifies the retained extracts. [SHA256SUMS](SHA256SUMS) covers the files in this directory except itself. The original coordinator and workflows check historical byte hashes. Use each historical workflow with its measured revision. The [PA-04 preparation record](campaign.json#L2044) pins the documented source tree separately.
