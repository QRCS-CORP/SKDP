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

#ifndef SKDP_SERVER_H
/*! \brief Include guard for the SKDP server interface. */
#define SKDP_SERVER_H

#include "skdpcommon.h"
#include "skdp.h"
#include "socketserver.h"

/**
 * \file skdpserver.h
 * \brief The SKDP listener.
 *
 * \details
 * The native SKDP server accepts one IPv4 or IPv6 connection per blocking listen call and performs
 * the key exchange. The caller manages subsequent record transfers and optional control messages.
 *
 * \note The caller owns each state and socket for one session. Serialize access to the state and
 * socket writes. Stop all users before closing or reinitializing the session.
 */

/*!
 * \struct skdp_server_state
 * \brief The SKDP server state structure.
 *
 * \details
 * The server computes both hello digests locally over each serialized header and payload.
 * The server credential expiry is checked when constructing the connection response.
 * The exchange driver clears the credential, expiry and temporary handshake fields on return.
 * Established traffic has no session deadline derived from this field.
 */
SKDP_EXPORT_API typedef struct skdp_server_state
{
	skdp_record_state rxcpr;			/*!< The receive channel record state */
	skdp_record_state txcpr;			/*!< The transmit channel record state */
	QSC_SIMD_ALIGN uint8_t did[SKDP_KID_SIZE];	/*!< Binary device identity claimed in the connection request */
	QSC_SIMD_ALIGN uint8_t dsh[SKDP_STH_SIZE];	/*!< Locally computed client hello digest */
	QSC_SIMD_ALIGN uint8_t kid[SKDP_KID_SIZE];	/*!< Binary server key identity */
	QSC_SIMD_ALIGN uint8_t ssh[SKDP_STH_SIZE];	/*!< Locally computed server hello digest */
	QSC_SIMD_ALIGN uint8_t sdk[SKDP_SDK_SIZE];	/*!< The server derivation key */
	uint64_t expiration;				/*!< Server credential expiry in UTC seconds since the epoch */
	uint64_t rxseq;						/*!< The receive channel packet sequence number */
	uint64_t txseq;						/*!< The transmit channel packet sequence number */
	skdp_flags exflag;					/*!< The key exchange position flag */
} skdp_server_state;

/*!
 * \brief Close the socket and dispose of the server session.
 *
 * \details
 * When connected, the server attempts to send an unauthenticated termination frame before shutdown.
 * The call reports no delivery or close status. The caller retains the storage.
 *
 * \param ctx Server state to clear, or NULL for socket cleanup only.
 * \param sock A pointer to the initialized socket structure, or NULL to dispose only state.
 * \param error The SKDP error code indicating the reason for closure.
 * \note Stop and join all users of the socket and state before closing.
 */
SKDP_EXPORT_API void skdp_server_connection_close(skdp_server_state* ctx, qsc_socket* sock, skdp_errors error);

/*!
 * \brief Send an error code to the remote host.
 *
 * \details
 * If connected, the server attempts to send an unauthenticated, one-byte status in an error frame.
 * The call leaves the socket open and reports no delivery status.
 *
 * \param sock Borrowed initialized socket. Serialize writes to this socket.
 * \param error The SKDP error code to be transmitted.
 */
SKDP_EXPORT_API void skdp_server_send_error(const qsc_socket* sock, skdp_errors error);

/*!
 * \brief Send a keep-alive message to the remote host.
 *
 * \details
 * On a connected socket the server stores the UTC reading in kctx->etime before attempting the write.
 * The payload carries the eight-byte reading or zero if unavailable. The header carries the caller's
 * sequence and a zero timestamp. The call leaves kctx->seqctr
 * and kctx->recd unchanged. A complete write alone does not confirm peer liveness.
 *
 * \param kctx Exclusively owned keep-alive state with an initialized sequence.
 * \param sock Borrowed connected socket. Serialize writes to this socket.
 *
 * \return \c skdp_error_none for a complete write or \c skdp_error_bad_keep_alive otherwise.
 */
SKDP_EXPORT_API skdp_errors skdp_server_send_keep_alive(skdp_keep_alive_state* kctx, const qsc_socket* sock);

/*!
 * \brief Initialize the SKDP server state.
 *
 * \details
 * Initialization clears the state and copies the server identity, derivation key and expiry.
 * The subsequent exchange initializes the traffic keys.
 *
 * \param ctx Fresh or disposed server state storage, disjoint from skey.
 * \param skey Borrowed server credential. The caller retains the original.
 * \note Close an active connection before reinitializing.
 */
SKDP_EXPORT_API void skdp_server_initialize(skdp_server_state* ctx, const skdp_server_key* skey);

/*!
 * \brief Accept one IPv4 connection and perform the SKDP key exchange.
 *
 * \details
 * The server closes the listener before the exchange. Success follows the final response write.
 * The server receives no acknowledgement of the client's verification.
 *
 * \param ctx Freshly initialized server state under exclusive ownership.
 * \param sock Unused caller storage for the accepted socket. Close it with skdp_server_connection_close().
 * \param address Borrowed local IPv4 address.
 * \param port The server's port number.
 * \note The call blocks and requires exclusive socket access. A failed connection or exchange
 * closes the socket and disposes the session. Initialize the state before another attempt.
 *
 * \return \c skdp_error_none on success or an input, connection or exchange error.
 */
SKDP_EXPORT_API skdp_errors skdp_server_listen_ipv4(skdp_server_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port);

/*!
 * \brief Accept one IPv6 connection and perform the SKDP key exchange.
 *
 * \details
 * The server closes the listener before the exchange. Success follows the final response write.
 * The server receives no acknowledgement of the client's verification.
 *
 * \param ctx Freshly initialized server state under exclusive ownership.
 * \param sock Unused caller storage for the accepted socket. Close it with skdp_server_connection_close().
 * \param address Borrowed local IPv6 address.
 * \param port The server's port number.
 * \note The call blocks and requires exclusive socket access. A failed connection or exchange
 * closes the socket and disposes the session. Initialize the state before another attempt.
 *
 * \return \c skdp_error_none on success or an input, connection or exchange error.
 */
SKDP_EXPORT_API skdp_errors skdp_server_listen_ipv6(skdp_server_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port);

/*!
 * \brief Authenticate and decrypt the next client data record.
 *
 * \details
 * The receive sequence advances only on success. The plaintext size is the payload size
 * minus \c SKDP_MACTAG_SIZE and cannot exceed \c SKDP_MESSAGE_SIZE.
 *
 * \param ctx Established server state. Serialize all access to this state.
 * \param packetin Borrowed packet with at least packetin->msglen readable bytes in packetin->pmessage.
 * \param message Non-null caller-owned plaintext buffer disjoint from the input payload.
 * \param message_capacity Writable bytes in message.
 * \param msglen Required writable pointer. Receives the plaintext byte count on success or zero on error.
 *
 * \return \c skdp_error_none on success or a validation, channel or cipher error.
 * \note A failed record transform erases the attempted plaintext span and invalidates both directions.
 * Close the session and initialize a new one after \c skdp_error_cipher_auth_failure.
 */
SKDP_EXPORT_API skdp_errors skdp_server_decrypt_packet(skdp_server_state* ctx, const skdp_network_packet* packetin, uint8_t* message, size_t message_capacity, size_t* msglen);

/*!
 * \brief Encrypt a message into an SKDP packet.
 *
 * \details
 * The server sets the sequence and UTC timestamp, authenticates the header and writes the
 * ciphertext and tag into the caller's payload buffer. The caller handles transmission.
 *
 * \param ctx Established server state. Serialize all access to this state.
 * \param message Non-null borrowed plaintext, including for an empty message.
 * \param msglen The length of the plaintext message in bytes. The length must not exceed \c SKDP_MESSAGE_SIZE.
 * \param packetout A pointer to the output packet with caller-owned writable pmessage storage
 * of at least msglen + SKDP_MACTAG_SIZE bytes, disjoint from message.
 * \note Only success advances the transmit sequence. Errors clear the packet metadata.
 * A failed record transform also clears the attempted payload and invalidates both directions.
 * Close the session and initialize a new one after \c skdp_error_cipher_auth_failure.
 *
 * \return \c skdp_error_none on success or a validation, channel or cipher error.
 */
SKDP_EXPORT_API skdp_errors skdp_server_encrypt_packet(skdp_server_state* ctx, const uint8_t* message, size_t msglen, skdp_network_packet* packetout);

#endif
