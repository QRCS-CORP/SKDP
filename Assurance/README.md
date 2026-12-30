# SKDP public assurance

**30 December 2026 · Public profiles r04, r05 and r06**

The [public native regression matrix](Components/SKDP/Results/README.md) has **nine passing jobs** across Linux, Windows and macOS. The [engineering review](Components/SKDP/README.md) covers the public implementation at [b3b3e5d](https://github.com/QRCS-CORP/SKDP/tree/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999). The [claims register](claims.json) identifies each supported conclusion.

**Public qualification** uses one [manual launch](https://github.com/QRCS-CORP/SKDP/actions/workflows/skdp-public.yml) for all 15 planned jobs. The [30 December check](Components/SKDP/Results/README.md#manual-qualification) found no run or downloadable archive for any of the four workflows. The qualification decision remains open.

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

The [campaign register](campaign.json) tracks the acceptance criteria for the reviewed baseline. The current execution set covers endpoint interoperability, serialization, wire layout and session restart. The [property matrix](applicability.json) records the review, dependency, implementation and formal evidence for all 70 properties. The [catalogue](index.json) resolves the evidence identifiers. The December native engineering decision and [evaluation terms](../License.txt) remain unchanged.

## Reproduction and integrity

Use the [selected commands, source IDs and environment records](Components/SKDP/Results/hosted.json) for the historical jobs. The [test guide](../Source/Tests/README.md) describes the in-memory runner. The [job guide](Components/SKDP/Results/README.md#manual-qualification) lists the manual workflows, profile selections and the evidence required for each.

From a clean checkout with LF line endings, verify the published files with the following command.

```sh
cd Assurance
sha256sum -c SHA256SUMS
```

The [artifact inventory](artifacts.json) identifies the retained extracts. [SHA256SUMS](SHA256SUMS) covers the files in this directory except itself. The [campaign register](campaign.json) pins the coordinator, four product workflows and four harnesses by hash.
