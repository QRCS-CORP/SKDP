# SKDP public assurance

**30 December 2026 · Public profiles r04, r05 and r06**

All nine combinations of three public profiles and three hosted operating systems have a passing native regression result. The [job matrix](Components/SKDP/Results/README.md) identifies the selected executions. The [engineering review](Components/SKDP/README.md) covers every native source file and header at [b3b3e5d](https://github.com/QRCS-CORP/SKDP/tree/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999).

**Decision.** The retained evidence supports the public regression and implementation claims [listed here](claims.json). Full QRCS-PSAAS-1.1 qualification remains open. The [30 December reconciliation](Components/SKDP/Results/README.md#manual-qualification) found no runs or downloadable archives for the six interoperability jobs, three serialization jobs and three wire layout jobs. All twelve results remain pending. Three [successive-session jobs](Components/SKDP/Results/README.md#manual-session-lifecycle-checks) passed local compilation and linking only.

| Evidence | Supported conclusion | Boundary |
|---|---|---|
| [Native regression](Components/SKDP/Results/hosted.json) | Nine selected passing CTest jobs across Linux, Windows and macOS | Two runs contribute to the matrix. Both contain cancellations. |
| [Named results](Components/SKDP/Results/named.json) | Historical output shows 8 AES256, 7 RCS256 and 7 RCS512 group passes | The 22 results overlap the hosted suite. |
| [Source review](Components/SKDP/Analysis/source-review.json) | 11 files, 66 definitions and all 33 exported function declarations reconciled | Source inspection measures implementation correspondence. Runtime coverage is unmeasured. |
| [CodeQL](https://github.com/QRCS-CORP/SKDP/actions/runs/52057681389) | Three analyses reached upload completion | Diagnostic acceptance remains open. |
| [Formal objectives](Components/SKDP/Formal/objectives.json) | 16 applicable objectives mapped to code and the conditional analysis | No machine-checked proof results were recovered. |

## Security contract

A provisioner controls the master, server and device hierarchy. Each public endpoint uses a fixed wire profile. The two complete connection frames establish the ordered transcript. The peers authenticate their wrapped token contributions and use both inputs to construct separate transmit and receive states. The client checks the protected reply to its challenge. The server completes after sending that reply. The protocol has no final acknowledgement of client acceptance.

The public contract assumes trusted provisioning, fresh entropy, usable UTC, sound endpoint custody and serialized access to each mutable state. The network may delay, repeat or reorder records. The data path checks the next sequence, timestamp, size and authentication result. The header is visible. The legacy keepalive, error and termination messages have no authentication guarantee. Applications own transport deadlines and admission policy. Long-term credential compromise can affect recorded traffic in the corresponding hierarchy. These profiles provide neither forward secrecy nor an in-band ratchet.

## Review and remaining evidence

The review reconciled the December specification, formal paper, Git history, native interfaces, regression assertions and retained hosted logs. A second pass compared source identities, compiler configurations, cancellations, duplicate log sections and the limits of each claim. The review was AI-assisted and internal. It covered functional correctness and defensive control implementation. Independent vulnerability discovery, cryptanalysis and commercial release approval are outside this assessment.

The [dependency map](dependency-map.json) identifies nine QSC component mappings at [9f15214](https://github.com/QRCS-CORP/QSC/tree/9f152147ba5cec62b443753dad9df3e1886da880). Historical functional evidence is used only for the identified functions and configurations. In particular, the later AES qualification involves a different implementation file. The shared hosted controls have their own evidence identities. Neither provider results nor synthetic controls count toward the nine jobs.

The [campaign register](campaign.json) records each outstanding requirement. The endpoint run addresses only part of the remaining work.

- **Functional evidence** still needs public endpoint outcomes, complete framing and lifecycle evidence, relevant failure outcomes and full-wire fixture correspondence.
- **Implementation evidence** still needs integrated sanitizer and leak records, analyzer dispositions, measured line and branch coverage, and the applicable input exercise records.
- **Analytical evidence** still needs bounded implementation results, configuration-specific timing and optimized-code evidence, and the applicable formal objectives with reachability and source correspondence.
- **Review closure** still needs the [source documentation disposition](Components/SKDP/Analysis/findings.json), remaining dependency and toolchain decisions and acceptance authority.

The [70-row assessment](applicability.json) distinguishes inspection, partial evidence and out-of-scope properties. The [catalogue](index.json) resolves the evidence identifiers. This publication leaves the December native engineering decision and [evaluation terms](../License.txt) unchanged.

## Reproduction and integrity

Use the [selected commands, source IDs and environment records](Components/SKDP/Results/hosted.json) for the historical jobs. The [test guide](../Source/Tests/README.md) describes the in-memory runner. The [job guide](Components/SKDP/Results/README.md#manual-qualification) lists the manual workflows, profile selections and the evidence required for each.

From a clean checkout with LF line endings, verify the published files with the following command.

```sh
cd Assurance
sha256sum -c SHA256SUMS
```

The [artifact inventory](artifacts.json) identifies the retained extracts. [SHA256SUMS](SHA256SUMS) covers the files in this directory except itself. The [campaign register](campaign.json) pins each workflow and harness by hash.
