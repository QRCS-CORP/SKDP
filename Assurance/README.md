# SKDP public assurance

**30 December 2026 · Public profiles r04, r05 and r06**

**All 15 public qualification jobs passed on their first attempt.** The [coordinator](https://github.com/QRCS-CORP/SKDP/actions/runs/52856217414) dispatched six two-process exchanges, three serialization jobs, three wire layout jobs and three session lifecycle jobs at [14586f3](https://github.com/QRCS-CORP/SKDP/tree/14586f392bb14bd76341f04450d5ecb397ed2d4a). All 15 original archives and their 123 internal checksums were verified and retained.

The [job matrix](Components/SKDP/Results/README.md#manual-qualification) links each profile to its hosted result. The [qualification ledger](Components/SKDP/Results/qualification.json) records the job identities, verdicts, environments, archive digests and per-file coverage. The six successful IPv4 and IPv6 exchanges resolve [EVD-02](Components/SKDP/Analysis/findings.json).

The [engineering review](Components/SKDP/README.md) covers the public implementation at [b3b3e5d](https://github.com/QRCS-CORP/SKDP/tree/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999). Every job matched the original native file hashes. The [documentation review](Components/SKDP/Analysis/source-review.json#L2272) maps those results to the revised source comments. The [claims register](claims.json) defines the scope of each result.

| Evidence | Supported conclusion | Boundary |
|---|---|---|
| [Public qualification](Components/SKDP/Results/qualification.json) | 15 passes on Ubuntu 24.04 with GCC 13.3.0 | Loopback uses two processes running the same implementation. The layout fixtures use opaque protected fields. |
| [Instrumentation](Components/SKDP/Results/README.md#instrumentation-and-diagnostics) | Nine instrumented jobs completed without a reported sanitizer error. All 36 gcov reports reconciled. | Measurements apply to the paths exercised in each build. |
| [Native regression](Components/SKDP/Results/hosted.json) | Nine selected passing CTest jobs across Linux, Windows and macOS | Two runs contribute to the matrix. Both contain cancellations. |
| [Named results](Components/SKDP/Results/named.json) | Historical output shows 8 AES256, 7 RCS256 and 7 RCS512 group passes | The 22 results overlap the hosted suite. |
| [Source review](Components/SKDP/Analysis/source-review.json) | 11 files reviewed, 66 definitions documented and 33 exported declarations matched | The inspection covers the reviewed native files. The coverage record includes four C files and the shared inline header. |
| [CodeQL](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389) | Three analyses reached upload completion | Diagnostic acceptance remains open. |
| [Formal objectives](Components/SKDP/Formal/objectives.json) | 16 applicable statements mapped to code and parsed by Tamarin | No machine-checked proof results were recovered. |

## Security contract

A provisioner controls the master, server and device hierarchy. Each public endpoint uses a fixed wire profile. The two complete connection frames establish the ordered transcript. The peers authenticate their wrapped token contributions and use both inputs to construct separate transmit and receive states. The client checks the protected reply to its challenge. The server completes after sending that reply. The protocol has no final acknowledgement of client acceptance.

The public contract assumes trusted provisioning, fresh entropy, usable UTC, sound endpoint custody and serialized access to each mutable state. The network may delay, repeat or reorder records. The data path checks the next sequence, timestamp, size and authentication result. The header is visible. The legacy keepalive, error and termination messages have no authentication guarantee. Applications own transport deadlines and admission policy. Long-term credential compromise can affect recorded traffic in the corresponding hierarchy. These profiles provide neither forward secrecy nor an in-band ratchet.

## Assessment and qualification decision

The [PA-04 assessment](campaign.json#L1351) applies the eight objectives of the adopted QRCS Assurance Project Template with PSAAS 1.1. An internal, AI-assisted review reconciled the retained records. A second review checked the wording against the source and challenged the limits of the inherited evidence.

**38 of 70 [properties](applicability.json) have scoped support, seven are inapplicable and 25 remain open.** Four of the 29 originally pending rows meet their engineering criteria. The earlier review credited DR-10 for design correspondence, SR-12 for source behavior and AT-15 for peer and encoding compatibility. This revision credits SR-15 for documentation and authorized notices.

**DOC-01 is closed.** The [source review](Components/SKDP/Analysis/source-review.json#L2272) accounts for 38 added definition contracts and the related header corrections. All 11 native files match the reviewed code after comment removal. All 17 PREL notices match. This inspection required no product execution.

**EVD-01 remains open.** The [diagnostic record](Components/SKDP/Analysis/findings.json#L226) reconciles 33 historical compiler messages to three QSC warnings. All [five public CodeQL annotations](Components/SKDP/Analysis/findings.json#L182) concern cache reservations or database selection. The reviewed product reports and remaining provider decisions are outstanding.

## Frozen public execution manifest

**Four jobs are prepared. Execution awaits authorization.** The [manual workflow](../.github/workflows/skdp-residual.yml) implements the [single frozen manifest](campaign.json#L1526). The [preparation record](campaign.json#L1917) binds the runner revision, input hashes, checks and limitations. The manifest retains its original readiness snapshot. No product or proof result has been added.

| Job | Preflight observation | Runner limit |
|---|---|---:|
| RES-AES256 · r04 | Compiled and linked nine assigned cases, including shared transport and resource handling | 10 min |
| RES-RCS256 · r05 | Compiled and linked seven profile-specific cases | 10 min |
| RES-RCS512 · r06 | Compiled and linked seven profile-specific cases | 10 min |
| RES-KEX · r04–r06 | Tamarin parsed 16 statements in the [key-exchange model](Components/SKDP/Formal/skdp-kex.spthy) | 60 min |

The [native harness](Components/SKDP/Harness/residual.c) uses disposable local fixtures. The 23 case assignments address nine open functional properties. The builds used the pinned GCC and gcov packages on a Debian x86-64 host. Each produced the known socket warning. None of the binaries ran. The [formal map](Components/SKDP/Formal/correspondence.json) links each statement to the specification, source and assumptions. A reachable witness and individual proof results remain pending. FP-20 ends at initialization in this model.

After approval, the workflow accepts the full reviewed public main commit as its only input. It permits three jobs in parallel and 90 runner-minutes in total. The [driver](Components/SKDP/Harness/residual.py) verifies the inputs, records one outcome per assigned case and checks the evidence archive contents. The 15 completed qualification jobs, regression suites and private SDK are excluded.

### Full qualification

The four prepared jobs address specific gaps. They do not close every gate. The [campaign register](campaign.json) retains the remaining decisions.

| Remaining decision | Minimum evidence for full qualification |
|---|---|
| Diagnostics | Recover the existing CodeQL and Clang review records and complete the [provider dispositions](Components/SKDP/Analysis/findings.json#L63). |
| Functional behavior | Retain the observed results. Resolve only the outstanding rejection, state and cleanup outcomes in AT-02 through AT-07, AT-09, AT-10 and AT-12. |
| Instrumentation and coverage | Review [feasible coverage](Components/SKDP/Results/coverage.json) and residual critical paths against the existing 95% line and 90% branch targets. Account for the applicable input budgets, integrated sanitizer and service-failure evidence. |
| Protocol analysis | Reconcile the selected bounded, timing and binary records with the actual configurations. Use one source-mapped key-exchange model for the [applicable formal objectives](Components/SKDP/Formal/objectives.json). Separate subsequent record progression from exchange initialization. |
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

The [artifact inventory](artifacts.json) identifies the retained extracts. [SHA256SUMS](SHA256SUMS) covers the files in this directory except itself. The original coordinator and workflows check historical byte hashes. The documentation edits changed eight file digests. Keep those workflows with their measured revision. The new plan pins the documented source tree separately.
