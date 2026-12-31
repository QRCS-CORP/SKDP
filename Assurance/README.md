# SKDP public assurance

**31 December 2026 · Public profiles r04, r05 and r06**

**[AT-12 passed in isolation](https://github.com/QRCS-CORP/SKDP/actions/runs/52910958888/job/163808024965).** Both public IPv4 endpoints returned connection failure, reset state and released their socket objects under simulated descriptor refusal. All 13 applicable functional properties now have scoped support. [Full qualification remains open](#full-qualification).

**All 15 earlier qualification jobs passed on their first attempt.** The [coordinator](https://github.com/QRCS-CORP/SKDP/actions/runs/52856217414) dispatched six two-process exchanges, three serialization jobs, three wire layout jobs and three session lifecycle jobs at [14586f3](https://github.com/QRCS-CORP/SKDP/tree/14586f392bb14bd76341f04450d5ecb397ed2d4a). All 15 original archives and their 123 internal checksums were verified and retained.

The [job matrix](Components/SKDP/Results/README.md#manual-qualification) links each profile to its hosted result. The [qualification ledger](Components/SKDP/Results/qualification.json) records the job identities, verdicts, environments, archive digests and per-file coverage. The six successful IPv4 and IPv6 exchanges resolve [EVD-02](Components/SKDP/Analysis/findings.json).

The [engineering review](Components/SKDP/README.md) covers the public implementation at [b3b3e5d](https://github.com/QRCS-CORP/SKDP/tree/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999). All 15 earlier jobs matched the original native file hashes. The [documentation review](Components/SKDP/Analysis/source-review.json#L2272) maps those results to the revised source comments. The [claims register](claims.json) defines the scope of each result.

| Evidence | Supported conclusion | Boundary |
|---|---|---|
| [Earlier qualification](Components/SKDP/Results/qualification.json) | 15 passes on Ubuntu 24.04 with GCC 13.3.0 | Loopback uses two processes running the same implementation. The layout fixtures use opaque protected fields. |
| [Earlier instrumentation](Components/SKDP/Results/README.md#instrumentation-and-diagnostics) | Nine instrumented jobs completed without a reported sanitizer error. All 36 gcov reports reconciled. | Measurements apply to the paths exercised in each build. |
| [Native regression](Components/SKDP/Results/hosted.json) | Nine selected passing CTest jobs across Linux, Windows and macOS | Two runs contribute to the matrix. Both contain cancellations. |
| [Named results](Components/SKDP/Results/named.json) | Historical output shows 8 AES256, 7 RCS256 and 7 RCS512 group passes | The 22 results overlap the hosted suite. |
| [Source review](Components/SKDP/Analysis/source-review.json) | 11 files reviewed, 66 definitions documented and 33 exported declarations matched | The inspection covers the reviewed native files. The coverage record includes four C files and the shared inline header. |
| [CodeQL](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389) | Three analyses reached upload completion | Diagnostic acceptance remains open. |
| [Original PA-04 results](Components/SKDP/Results/residual.json) | 22 of 23 native vectors matched across eight functional criteria | The AES256 group failed AT-12 and supplied no coverage. |
| [Isolated AT-12 result](Components/SKDP/Results/at12.json) | The corrected r04 fixture passed 1 of 1 and closed EVD-03 | Only the common IPv4 descriptor refusal path was exercised. |
| [Formal objectives](Components/SKDP/Formal/objectives.json) | The model maps 16 applicable statements to the reviewed public exchange | Cancellation left no retained witness or proof verdict. |

## Security contract

A provisioner controls the master, server and device hierarchy. Each public endpoint uses a fixed wire profile. The two complete connection frames establish the ordered transcript. The peers authenticate their wrapped token contributions and use both inputs to construct separate transmit and receive states. The client checks the protected reply to its challenge. The server completes after sending that reply. The protocol has no final acknowledgement of client acceptance.

The public contract assumes trusted provisioning, fresh entropy, usable UTC, sound endpoint custody and serialized access to each mutable state. The network may delay, repeat or reorder records. The data path checks the next sequence, timestamp, size and authentication result. The header is visible. The legacy keepalive, error and termination messages have no authentication guarantee. Applications own transport deadlines and admission policy. Long-term credential compromise can affect recorded traffic in the corresponding hierarchy. These profiles provide neither forward secrecy nor an in-band ratchet.

## Assessment and qualification decision

The [PA-04 assessment](campaign.json#L1369) applies the eight objectives of the adopted QRCS Assurance Project Template with PSAAS 1.1. An internal, AI-assisted review reconciled the retained records. A second review checked the wording against the source and challenged the limits of the inherited evidence.

**47 of 70 [properties](applicability.json) have scoped support, seven are inapplicable and 16 remain open.** Of the 29 originally pending properties, four were resolved in the earlier review, eight in the four-job assessment and one in the isolated AT-12 verification. The remaining 16 are key-exchange statements. Separate qualification gates remain open.

**DOC-01 is closed.** The [source review](Components/SKDP/Analysis/source-review.json#L2272) accounts for 38 added definition contracts and the related header corrections. All 11 native files match the reviewed code after comment removal. All 17 PREL notices match. This inspection required no product execution.

**[EVD-03](Components/SKDP/Analysis/findings.json#L352) is remediated.** [EVD-01](Components/SKDP/Analysis/findings.json#L63) remains open for provider decisions and product analyzer records. The latest build repeated one known QSC socket warning. The 37 compiler messages from the selected hosted builds map to three warning sites.

## PA-04 results

[Run 52903927124](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124) used [20b0e9c](https://github.com/QRCS-CORP/SKDP/tree/20b0e9cfc84f5c05cda987ce7d66c8170c12afb0) on its first attempt. The [frozen manifest](campaign.json#L1568) and [preparation record](campaign.json#L1959) preserve the planning decisions. The [execution record](campaign.json#L2125) and [case ledger](Components/SKDP/Results/residual.json) give the actual results. No previous job was repeated.

| Job | GitHub status | Retained result |
|---|---|---|
| [RES-AES256](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067938) | Failed | Eight of nine matched. AT-12 differed. The process exited 1 before coverage collection. |
| [RES-RCS256](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067869) | Passed | Seven of seven matched. Exit 0 and four coverage reports. |
| [RES-RCS512](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067834) | Passed | Seven of seven matched. Exit 0 and four coverage reports. |
| [RES-KEX](https://github.com/QRCS-CORP/SKDP/actions/runs/52903927124/job/163785067661) | Cancelled | GitHub retained a cancellation annotation. No job log, archive, witness or individual verdict was recoverable. |

**[AT-12 verification](https://github.com/QRCS-CORP/SKDP/actions/runs/52910958888/job/163808024965) passed on the first attempt.** The [corrected fixture](Components/SKDP/Harness/residual.c#L969-L1038) excluded its probe before measuring two endpoint refusals. Both calls returned error 5. Both cleanup indicators were set. The [isolated receipt](Components/SKDP/Results/at12.json) records exit 0 and an empty sanitizer log. The earlier 8-of-9 group remains failed.

**All 16 KEX statements remain inconclusive.** The [property review](Components/SKDP/Formal/objectives.json) identifies the engineering support for each [mapped statement](Components/SKDP/Formal/correspondence.json). The cancelled job left no honest model witness or individual verdict. FP-20 separates the unproved initialization claim from the earlier record-limit and restart observations.

The [evidence review](Components/SKDP/Results/README.md#pa-04-public-dispatch) separates the original dispatch, the [static review](campaign.json#L2233) and the [isolated verification](campaign.json#L2272). All completed cases were preserved. The temporary trigger was retired. KEX and private execution remain deferred.

### Full qualification

The [campaign register](campaign.json) retains the remaining decisions.

| Remaining decision | Minimum evidence for full qualification |
|---|---|
| Diagnostics | Recover the existing CodeQL and Clang review records and complete the [provider dispositions](Components/SKDP/Analysis/findings.json#L63). |
| Instrumentation and coverage | Review [coverage and feasibility](Components/SKDP/Results/README.md#coverage-after-pa-04) and residual critical paths against the existing 95% line and 90% branch targets. Account for the applicable input budgets and integrated sanitizer evidence. |
| Protocol analysis | Reconcile the selected bounded, timing and binary records with the actual configurations. The [applicable formal objectives](Components/SKDP/Formal/objectives.json) require individual results and a reachable witness. Separate subsequent record progression from exchange initialization. |
| Platforms and dependencies | Confirm the compiler and ISA evidence for advertised configurations, the applicable shared control versions and the [pinned QSC dispositions](dependency-map.json). |

The nine QSC mappings preserve their component and build limits. Of 55 file and revision comparisons, 52 matched. The three socket-client functions used by SKDP match across the two differing socket-client files. The later AES implementation differs. Provider records and hosted tool controls add no SKDP executions.

The supported [engineering claims](claims.json) are ready for an owner decision on the stated public scope. Full qualification remains open. Commercial release and private SDK execution are separate. The [catalogue](index.json) resolves the evidence identifiers. The [evaluation terms](../License.txt) remain unchanged.

## Reproduction and integrity

Use the [selected commands, source IDs and environment records](Components/SKDP/Results/hosted.json) for the historical jobs. The [test guide](../Source/Tests/README.md) describes the in-memory runner. The [job guide](Components/SKDP/Results/README.md#manual-qualification) links each completed job to its workflow and evidence. Verify the retained records without repeating the tests.

From a clean checkout with LF line endings, verify the published files with the following command.

```sh
cd Assurance
sha256sum -c SHA256SUMS
```

The [artifact inventory](artifacts.json) identifies the retained extracts. [SHA256SUMS](SHA256SUMS) covers the files in this directory except itself. The original coordinator and workflows check historical byte hashes. The documentation edits changed eight file digests. Keep those workflows with their measured revision. PA-04 pins the documented source tree separately.
