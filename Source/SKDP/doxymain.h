/* 2021-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

#ifndef SKDP_DOXYMAIN_H
/*! \brief Include guard for the SKDP documentation page. */
#define SKDP_DOXYMAIN_H

/*! \file doxymain.h
 * \brief Protocol and edition-specific native API overview.
 */

/**
 * \mainpage Symmetric Key Distribution Protocol (SKDP)
 *
 * \section introduction Introduction
 *
 * SKDP is a hierarchical symmetric-key distribution and authenticated-session protocol.
 * Master credentials derive scoped server credentials, and server credentials derive
 * device credentials. Fresh handshakes establish independent directional traffic keys.
 *
 * \section problem Statement of the Problem
 *
 * Long-term symmetric credential compromise can expose recorded sessions in the
 * affected derivation scope. A hierarchy reduces the scope of individual device-key
 * compromise; compromise of a server or master affects its descendants. Fresh
 * sessions do not establish forward secrecy against long-term key compromise.
 *
 * \section skdp_solution The SKDP Solution
 *
 * SKDP uses the selected authenticated cipher and SHA-3-family derivation.
 * In SKDP:
 *
 * - Pre-shared keys are used primarily for authentication and for encrypting secret tokens exchanged between
 *   the server and the client.
 * - Ephemeral session keys, which are derived from these secret tokens, are used to encrypt the actual message
 *   streams. Each session establishes independent directional traffic keys.
 * - Compromise of a derivation key can expose the secret tokens in captured handshakes and consequently recorded sessions.
 *   A separate forward-secret key establishment mechanism is required for protection against that compromise.
 *
 * \section hardened_profiles Hardened Wire Profiles
 *
 * The revised profiles are r04-skdp-aes256-keccak256, r05-skdp-rcs256-keccak256,
 * and r06-skdp-rcs512-keccak512. The 26-byte wire configuration field contains the
 * named ASCII profile followed by zero padding. Peers must select exactly the same
 * profile; no fallback to r01, r02, or r03 is supported. The corresponding legacy
 * labels (including zero padding) remain the credential derivation labels, so
 * previously provisioned credentials for the same cipher profile remain valid.
 * Native callers must rebuild against the revised session structure definitions.
 *
 * Let H be SHA3-256 for r04/r05 or SHA3-512 for r06, and let X be cSHAKE at the
 * corresponding rate. Let CH and SH be the exact client and server connection
 * frames (21-byte canonical little-endian header followed by payload). The header
 * consists of an 8-bit flag, 32-bit payload size, 64-bit sequence, and 64-bit UTC
 * field. The connection frames use sequence zero and UTC zero.
 *
 * - T = H("SKDP-v2-transcript" || H(CH) || H(SH)).
 * - For each token, derive mask || MAC key with X(DDK, N, T), using the
 *   function-name N "SKDP-v2-wrap-c2s" or "SKDP-v2-wrap-s2c".
 *   The output lengths are the token size followed by SKDP_MACKEY_SIZE.
 *   XOR the token with the mask, then append KMAC of the canonical exchange
 *   header || masked token, with the derived MAC key and customization T.
 * - Verify the exact SKDP_MACTAG_SIZE-byte tag before unmasking. There is no
 *   unauthenticated padding in the exchange payload.
 * - For each direction, derive key || nonce material with X(DTK || STK, N, T),
 *   using distinct function names "SKDP-v2-traffic-c2s" and "SKDP-v2-traffic-s2c".
 *   Every domain label is ASCII without a terminating NUL. The transcript
 *   digest T is the binary cSHAKE/KMAC customization.
 * - Use both directional states for mutual establishment confirmation before
 *   accepting application records. The client sends a secret random challenge;
 *   the server returns its hash in an authenticated record in the opposite direction.
 *
 * AES-GCM uses a fresh one-shot context for each record, with a nonce composed
 * of the derived four-byte nonce prefix followed by the little-endian 64-bit
 * record sequence. The complete canonical header is authenticated as associated
 * data. RCS uses the derived 32-byte initial nonce and continuous authenticated
 * cipher state. The establishment records use sequence 2 and the first application
 * record uses sequence 4, preserving the existing sequence convention.
 *
 * The last permitted AES record sequence is 0x00FFFFFF, limiting the amount
 * of data encrypted under one directional key. RCS retains the existing upper
 * sequence bound of 0xFFFFFFFE. A new exchange is required before either
 * direction would exceed its bound. There is no automatic rekey.
 * Cipher authentication failure invalidates both directions and clears failed
 * plaintext. All secret token and intermediate derivation material is erased
 * when no longer needed.
 *
 * This hardening binds both fresh hello contributions and both secret tokens
 * to both traffic directions. It does not provide forward secrecy against
 * compromise of long-term derivation credentials. Legacy keepalive, termination,
 * and error control frames remain unauthenticated; authenticated control,
 * session deadlines, revocation and credential lifecycle policy belong to
 * subsequent SDK development. The profiles require cryptographic review before
 * any production deployment.
 *
 * \section hybrid_model Hybrid Security Model
 *
 * A separately specified and qualified hybrid key-establishment mechanism could supplement SKDP with fresh entropy.
 * Such integration is not part of the current native implementation.
 *
 * \section scalability Scalability and Network Management
 *
 * The hierarchical credential format supports many device identities per master.
 * Actual capacity depends on the implementation, resource limits and deployment qualification.
 * This hierarchical key derivation allows:
 *
 * - A server to authenticate provisioned devices within its master/server identity scope.
 * - A tree-like derivation structure where a branch key is derived from the master key, and each leaf node's key is derived
 *   from its branch key.
 *
 * A device credential does not confer its parent derivation capability. Protect and
 * rotate parent credentials; deployment-specific capacity and security remain to be qualified.
 *
 * \section applications Applications
 *
 * Candidate research and evaluation scenarios include:
 *
 * - Institutional transaction-based protocols, where embedded keys can be stored on debit or credit cards.
 * - Communication systems that distribute keys via pluggable memory-storage devices, with a central hub managing
 *   secure connections.
 * - Hierarchical credential administration in larger networks, subject to capacity qualification.
 *
 * \section conclusion Conclusion
 *
 * By leveraging robust symmetric cryptographic primitives and a scalable, hierarchical key derivation scheme,
 * SKDP provides scoped derivation of device credentials and independent session direction keys.
 * Device-key compromise is scoped to that credential; server- or master-key compromise affects its descendant keys.
 * Long-term derivation keys require protected storage, controlled issuance, and rotation.
 *
 * \section license_sec License
 *
 * QRCS Public Research and Evaluation License (QRCS-PREL), 2025-2026. See the source notice for details.
 * All rights reserved by QRCS Corporation, copyrighted and patents pending.
 *
 * \author John G. Underhill
 * \date 2025-02-10
 */

#endif

