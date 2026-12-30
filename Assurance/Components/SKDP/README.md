# Native SKDP engineering review

The [source register](Analysis/source-review.json) ties each of the 66 definitions to its line range, declaration where present, applicable review categories and observed behavior. The [baseline](Configurations/baseline.json) identifies the 11 native files, two existing test files, build inputs and reference documents. Source references refer to [the reviewed revision](https://github.com/QRCS-CORP/SKDP/tree/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999/Source/SKDP).

## Change history and evidence transfer

| Change | Effect on the review |
|---|---|
| [December build transition](https://github.com/QRCS-CORP/SKDP/commit/fe7fd708879451cc78c6fcb833fd873a82ee37be) | Revised the build and CI layout. The native C and header contents did not change at this step. |
| [December native transition](https://github.com/QRCS-CORP/SKDP/commit/d91d67e00d0e789089f86919194c958c5ae15c7c) | All eleven native files changed or entered the tree. The new record representation, platform layer and callback-driven exchange govern r04–r06. The prior state layout and demonstration workflow supply no current ABI or wire evidence. |
| [Repository badges](https://github.com/QRCS-CORP/SKDP/commit/7f9239c75407c47adf7660979ef030e129d834ad) | Documentation only. |
| [Engineering repair](https://github.com/QRCS-CORP/SKDP/commit/567b67f0cef66d1a2fdb5b21519d9aa7cec6e53d) | Added three files, modified five and removed 34 obsolete or generated files. Each of the four C files gained the same 51-line PREL notice. Removing that prefix reproduces its previous bytes. The existing regression code, headers, workflows and CMake recipes are unchanged. |
| [Engineering closure](https://github.com/QRCS-CORP/SKDP/commit/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999) | Changed the test guide only. The integration and closure revisions use identical native inputs. |

The 5 December edition of QRCS-SKDP-TS defines the comparison baseline. All seven Annex B source digests match the retained R01 public files. Token comparison of the 13 historical and reviewed C/header files matched 12 in order. In `skdpclient.c`, function order changed. Matching individual definitions and the remaining file tokens separately reconciled that difference. This result supports source-level comparisons. Compiler, flags, binary identity and target assumptions remain distinct.

## Profile and frame checks

The canonical 21-byte header contains a flag, a 32-bit length and two 64-bit fields for sequence and UTC. Integers use little-endian encoding. The connection payload consists of 16 identity bytes, 26 configuration bytes and a public token. Each exchange or establishment payload contains a token-sized field and a tag. The data limit is 1,024 plaintext bytes.

| Wire / credential | Serialized credential | Connect frame | Exchange or establish frame | Largest data frame | Last sequence |
|---|---:|---:|---:|---:|---|
| r04 / r01 | 56 | 95 | 69 | 1,061 | `0x00FFFFFF` |
| r05 / r02 | 56 | 95 | 85 | 1,077 | `0xFFFFFFFE` |
| r06 / r03 | 88 | 127 | 149 | 1,109 | `0xFFFFFFFE` |

Sizes are bytes, including the header for each frame. The profile-specific handshake arrays accommodate the larger of the connect and exchange frames. The compile-time guards in [skdp.h](../../../Source/SKDP/skdp.h) require RCS for the 512-bit selection. The complete wire field includes its zero padding. Credential derivation labels do not select wire peers.

## Implementation trace

| Operation | Reviewed contract and evidence |
|---|---|
| [Provisioning and serialization](../../../Source/SKDP/skdp.c#L95-L294) | Generation uses the 4-byte master scope, 12-byte server scope and full 16-byte device identity. The terminal component is four bytes. Child credentials inherit the parent expiry. Fixed-size decoding reconstructs fields. Callers establish trust in the input and protect the resulting secret bytes. |
| [Frame conversion](../../../Source/SKDP/skdp.c#L324-L475) | The header reader consumes metadata. The complete-frame decoder requires the exact remainder and sufficient destination capacity. The caller supplies writable storage for encoding and validates the range before clearing a packet. |
| [Exchange transport](../../../Source/SKDP/skdpinternal.h#L386-L489) | A synchronous callback supplies exact reads. The reader checks the expected message type, size and sequence, with a distinct terminal-error format. The public adapters perform blocking socket transfers. |
| [Client driver](../../../Source/SKDP/skdpclient.c#L348-L456) and [server driver](../../../Source/SKDP/skdpserver.c#L316-L419) | Three frame pairs use sequence values 0, 1 and 2. Senders initialize connect UTC to zero. Each endpoint hashes the complete received hello. The peer checks scope and profile. Successful exchange leaves both counters at 3. Local verification adds no frame. |
| [Key and traffic setup](../../../Source/SKDP/skdpinternal.h#L144-L372) | Exchange authentication covers the header and masked token. Recovery follows verification. Both secret contributions and the ordered transcript enter each traffic derivation. Separate labels select directions. AES combines a four-byte prefix with the sequence. RCS maintains a continuous state. |
| [Client records](../../../Source/SKDP/skdpclient.c#L588-L721) and [server records](../../../Source/SKDP/skdpserver.c#L625-L758) | The first data record is sequence 4. Each receiver checks the expected sequence, established state, absolute UTC difference of at most 60 seconds, data flag, tag length and capacity. Successful transformation advances the receive sequence. A failed cipher check clears the attempted output, retires both directions and reports zero output length. |
| [Platform services](../../../Source/SKDP/skdpplatform.c#L69-L161) | Entropy failure clears the requested span. An unavailable UTC value maps to zero. Monotonic conversion checks range on Windows and POSIX. Custom services require provider implementations. The blocking protocol does not impose a session deadline. |

## Completeness and findings

All 33 exported prototypes match definitions. Three platform services and two internal exchange entry points bring the number of matched declarations to 38. The remaining definitions comprise 13 static C helpers, 14 inline helpers and one externally linked compatibility function. The three conditional custom-port hooks are provider obligations.

The [findings register](Analysis/findings.json) records two guide corrections, the closure of EVD-02 and two open issues, DOC-01 and EVD-01. For DOC-01, the client computes its server hello digest locally. The expiry field represents credential validity at setup. The driver clears it when resetting exchange state. Both endpoint states require serialized access, and callers must stop other users before close. The legacy `client_connect_request` helper has no declaration or in-tree caller. The assessment preserves its linkage and the existing public type names. The guide corrects paths and interpretation without changing the project settings or source headers. EVD-01 tracks the compiler and analyzer dispositions. The [six endpoint jobs](Results/README.md#manual-endpoint-check) verified the complete handshake, bidirectional records and cleanup in separate processes on IPv4 and IPv6 loopback.

The [formal correspondence](Formal/objectives.json) uses the 5 December revision of *The Design and Formal Analysis of the Symmetric Key Distribution Protocol*. It distinguishes server completion from acknowledgement of client acceptance. Key-compromise impersonation resistance, forward secrecy, post-compromise security and ratchet security are outside the stated public claims. The remaining 16 objectives require evidence beyond the paper's conditional argument.

[Assurance summary](../../README.md) · [Test results](Results/README.md) · [Dependency evidence](../../dependency-map.json)
