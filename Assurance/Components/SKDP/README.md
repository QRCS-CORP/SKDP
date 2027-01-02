# Native SKDP engineering review

The native Symmetric Key Distribution Protocol (SKDP) uses pre-provisioned credentials to establish separate sending and receiving states. This review follows the public device and server code through three exchanges. It identifies what the application may conclude at each step.

| Step | Behaviour under review | What established the boundary |
|---|---|---|
| Connect | The peers agree on a profile and bind the ordered requests and replies to this session. | The [format checks](Results/README.md#manual-serialization-checks) compared known bytes. The [rejection cases](Results/README.md#native-decisions) exercised incorrect labels and unexpected phases. |
| Exchange | Each peer verifies the protected contribution from the other. Both contributions enter the traffic states. | The [native suite](../../../Source/Tests/README.md#coverage) checked the contributions, wrapping and replay handling. |
| Establish | The server sends a protected response to the device challenge. The device checks the digest before accepting. | The [confirmation case](Results/README.md#native-decisions) left the client down on failure even after the server had sent its reply. |
| Transfer and close | The peers check application data and release the session so the caller can reuse its storage. | The [two-process exchanges](Results/README.md#manual-endpoint-check) passed on both address families. All three [reuse checks](Results/README.md#manual-session-lifecycle-checks) passed on IPv4. |

## Review scope

The [source register](Analysis/source-review.json) ties each of the 66 definitions to its line range, declaration where present, applicable review categories and observed behaviour. The [baseline](Configurations/baseline.json) identifies the 11 native files, two existing test files, build inputs and reference documents. The original source register ranges refer to [the reviewed revision](https://github.com/QRCS-CORP/SKDP/tree/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999/Source/SKDP). The implementation links below use the revised line numbers from the [documentation review](Analysis/source-review.json#L2272).

## Change history and evidence transfer

| Change | Effect on the review |
|---|---|
| [December build transition](https://github.com/QRCS-CORP/SKDP/commit/fe7fd708879451cc78c6fcb833fd873a82ee37be) | Revised the build and CI layout. The native C and header contents did not change at this step. |
| [December native transition](https://github.com/QRCS-CORP/SKDP/commit/d91d67e00d0e789089f86919194c958c5ae15c7c) | All eleven native files changed or entered the tree. The new record representation, platform layer and callback-driven exchange govern r04–r06. The prior state layout and demonstration workflow supply no current ABI or wire evidence. |
| [Repository badges](https://github.com/QRCS-CORP/SKDP/commit/7f9239c75407c47adf7660979ef030e129d834ad) | Documentation only. |
| [Engineering repair](https://github.com/QRCS-CORP/SKDP/commit/567b67f0cef66d1a2fdb5b21519d9aa7cec6e53d) | Added three files, modified five and removed 34 obsolete or generated files. Each of the four C files gained the same 51-line PREL notice. Removing that prefix reproduces its previous bytes. The existing regression code, headers, workflows and CMake recipes are unchanged. |
| [Engineering closure](https://github.com/QRCS-CORP/SKDP/commit/b3b3e5d1a8381745fed90bb6bb73ee9bea3bb999) | Changed the test guide only. The integration and closure revisions use identical native inputs. |
| [PA-04 documentation](Analysis/source-review.json#L2272) | Eight source and header files have revised comments. The recorded source tree and per-file digests distinguish these edits from the original measurements. |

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
| [Provisioning and serialization](../../../Source/SKDP/skdp.c#L110-L354) | Generation uses the 4-byte master scope, 12-byte server scope and full 16-byte device identity. The terminal component is four bytes. Child credentials inherit the parent expiry. Fixed-size decoding reconstructs fields. Callers establish trust in the input and protect the resulting secret bytes. |
| [Frame conversion](../../../Source/SKDP/skdp.c#L398-L585) | The header reader consumes metadata. The complete-frame decoder requires the exact remainder and sufficient destination capacity. The caller supplies writable storage for encoding and validates the range before clearing a packet. |
| [Exchange transport](../../../Source/SKDP/skdpinternal.h#L386-L489) | A synchronous callback supplies exact reads. The reader checks the expected message type, size and sequence, with a distinct terminal-error format. The public adapters perform blocking socket transfers. |
| [Client driver](../../../Source/SKDP/skdpclient.c#L362-L470) and [server driver](../../../Source/SKDP/skdpserver.c#L320-L423) | Three frame pairs use sequence values 0, 1 and 2. Senders initialize connect UTC to zero. Each endpoint hashes the complete received hello. The peer checks scope and profile. Successful exchange leaves both counters at 3. Local verification adds no frame. |
| [Key and traffic setup](../../../Source/SKDP/skdpinternal.h#L144-L372) | Exchange authentication covers the header and masked token. Recovery follows verification. Both secret contributions and the ordered transcript enter each traffic derivation. Separate labels select directions. AES combines a four-byte prefix with the sequence. RCS maintains a continuous state. |
| [Client records](../../../Source/SKDP/skdpclient.c#L640-L781) and [server records](../../../Source/SKDP/skdpserver.c#L673-L814) | The first data record is sequence 4. Each receiver checks the expected sequence, established state, absolute UTC difference of at most 60 seconds, data flag, tag length and capacity. Successful transformation advances the receive sequence. A failed cipher check clears the attempted output, retires both directions and reports zero output length. |
| [Platform services](../../../Source/SKDP/skdpplatform.c#L76-L177) | Entropy failure clears the requested span. An unavailable UTC value maps to zero. Monotonic conversion checks range on Windows and POSIX. Custom services require provider implementations. The blocking protocol does not impose a session deadline. |

## Completeness and findings

All 33 exported prototypes match definitions. Three platform services and two internal exchange entry points bring the number of matched declarations to 38. The remaining definitions comprise 13 static C helpers, 14 inline helpers and one externally linked helper. The three conditional custom-port hooks are provider obligations.

**DOC-01 is remediated.** All 66 native definitions have attached function contracts. The 38 additions cover 18 core, nine client, eight server and three platform functions. The [API guide](../../../Source/Documentation/API-INDEX.md#contract-clarifications) and headers agree on digest origin, setup expiry, identity widths, ownership and receive failure behaviour. The [legacy helper](../../../Source/SKDP/skdpclient.c#L350) still has no header declaration or in-tree caller. Its linkage and all public types remain unchanged.

**[EVD-03](Analysis/findings.json#L539) is remediated.** The compiler omitted both endpoint calls in the inspected preflight build. The original hosted log alone cannot establish whether the calls ran. The [isolated verification](Results/at12.json) recorded one client call, one server call and both cleanup results. The production tree is unchanged. [EVD-01](Analysis/findings.json#L63) records the engineering disposition of three QSC warning sites and five workflow notices. The [diagnostic review](Results/README.md#diagnostic-review) identifies the limits on product and provider conclusions.

The [source review](Analysis/source-review.json) distinguishes fixed verification spans from public protocol choices and observable error codes. The source assessment covers those nine entries and their call sites. Empirical timing and optimized behaviour require configuration-specific evidence.

## Design correspondence

The [5 December analysis](Configurations/baseline.json) and the reviewed exchange drivers agree on the confirmation boundary. The server verifies the establish request and sends its response. The client verifies the returned digest. Under the paper’s assumptions, successful confirmation indicates possession of the scoped trust material. A shared credential does not distinguish physical holders.

The paper’s Lemma 7.4 concerns the key schedule before confirmation. Its argument depends on fresh inputs, protected credentials and the stated provider assumptions. The [formal record](Formal/objectives.json) maps the 16 applicable objectives to those assumptions, the specification and source. [The property matrix](../../applicability.json) gives the evidence and remaining decision for each. The paper supplies no machine-checked result. The public design excludes key-compromise impersonation resistance, forward secrecy, post-compromise recovery and a ratchet.

## Engineering conclusion

The 31 December decision covers the reviewed native code for r04, r05 and r06. A server that needs evidence of client acceptance must account for the absence of a final acknowledgement. The application also owns the policy for timeouts and legacy control messages. The [accepted claims](../../claims.json) retain the diagnostic limits in EVD-01. The [16 model statements](Results/README.md#formal-evidence) remain inconclusive.

[Assurance summary](../../README.md) · [Test results](Results/README.md) · [Dependency evidence](../../dependency-map.json)
