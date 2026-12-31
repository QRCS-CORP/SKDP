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

#ifndef SKDP_CLIENT_H
/*! \brief Include guard for the SKDP client interface. */
#define SKDP_CLIENT_H

#include "skdpcommon.h"
#include "skdp.h"
#include "socketclient.h"

/**
 * \file skdpclient.h
 * \brief The SKDP client.
 *
 * \details
 * The native SKDP client connects over IPv4 or IPv6 and performs a blocking key exchange.
 * The exchange establishes separate traffic keys for each direction. Later compromise of
 * the derivation keys can expose recorded sessions.
 *
 * \note The caller owns each state and socket for one session. Serialize access to the state and
 * socket writes. Stop all users before closing or reinitializing the session.
 */

/*!
 * \struct skdp_client_state
 * \brief The SKDP client state structure.
 *
 * \details
 * The client computes both hello digests locally over each serialized header and payload.
 * The device credential expiry is checked when constructing the connection request.
 * The exchange driver clears the credential, expiry and temporary handshake fields on return.
 * Established traffic has no session deadline derived from this field.
 */
SKDP_EXPORT_API typedef struct skdp_client_state
{
	skdp_record_state rxcpr;			/*!< The receive channel record state */
	skdp_record_state txcpr;			/*!< The transmit channel record state */
	uint8_t ddk[SKDP_DDK_SIZE];			/*!< The device derivation key */
	uint8_t dsh[SKDP_STH_SIZE];			/*!< Client hello digest, replaced by a fresh random challenge */
	uint8_t kid[SKDP_KID_SIZE];			/*!< Binary device key identity */
	uint8_t ssh[SKDP_STH_SIZE];			/*!< Locally computed server hello digest */
	uint64_t expiration;				/*!< Device credential expiry in UTC seconds since the epoch */
	uint64_t rxseq;						/*!< The receive channel packet sequence number */
	uint64_t txseq;						/*!< The transmit channel packet sequence number */
	skdp_flags exflag;					/*!< The key exchange (kex) position flag */
} skdp_client_state;

/*!
 * \brief Send an error code to the remote host.
 *
 * \details
 * If connected, the client attempts to send an unauthenticated, one-byte status in an error frame.
 * The call leaves the socket open and reports no delivery status.
 *
 * \param sock Borrowed initialized socket. Serialize writes to this socket.
 * \param error The SKDP error code to be sent.
 */
SKDP_EXPORT_API void skdp_client_send_error(const qsc_socket* sock, skdp_errors error);

/*!
 * \brief Initialize the SKDP client state.
 *
 * \details
 * Initialization clears the state and copies the device identity, derivation key and expiry.
 * The subsequent exchange initializes the traffic keys.
 *
 * \param ctx Fresh or disposed client state storage, disjoint from ckey.
 * \param ckey Borrowed device credential. The caller retains the original.
 * \note Close an active connection before reinitializing.
 */
SKDP_EXPORT_API void skdp_client_initialize(skdp_client_state* ctx, const skdp_device_key* ckey);

/*!
 * \brief Establish an IPv4 connection and perform the SKDP key exchange.
 *
 * \details
 * The client verifies the server's response to its challenge before reporting success.
 *
 * \param ctx Freshly initialized client state under exclusive ownership.
 * \param sock Unused caller storage for the connected socket. Close it with skdp_client_connection_close().
 * \param address Borrowed IPv4 server address.
 * \param port The server's port number.
 * \note The call blocks and requires exclusive socket access. A failed connection or exchange
 * closes the socket and disposes the session. Initialize the state before another attempt.
 *
 * \return \c skdp_error_none on success or an input, connection or exchange error.
 */
SKDP_EXPORT_API skdp_errors skdp_client_connect_ipv4(skdp_client_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port);

/*!
 * \brief Establish an IPv6 connection and perform the SKDP key exchange.
 *
 * \details
 * The client verifies the server's response to its challenge before reporting success.
 *
 * \param ctx Freshly initialized client state under exclusive ownership.
 * \param sock Unused caller storage for the connected socket. Close it with skdp_client_connection_close().
 * \param address Borrowed IPv6 server address.
 * \param port The server's port number.
 * \note The call blocks and requires exclusive socket access. A failed connection or exchange
 * closes the socket and disposes the session. Initialize the state before another attempt.
 *
 * \return \c skdp_error_none on success or an input, connection or exchange error.
 */
SKDP_EXPORT_API skdp_errors skdp_client_connect_ipv6(skdp_client_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port);

/*!
 * \brief Close the socket and dispose of the client session.
 *
 * \details
 * When connected, the client attempts to send an unauthenticated termination frame before shutdown.
 * The call reports no delivery or close status. The caller retains the storage.
 *
 * \param ctx Client state to clear, or NULL for socket cleanup only.
 * \param sock A pointer to the initialized socket structure, or NULL to dispose only state.
 * \param error The SKDP error code indicating the reason for closing the session.
 * \note Stop and join all users of the socket and state before closing.
 */
SKDP_EXPORT_API void skdp_client_connection_close(skdp_client_state* ctx, qsc_socket* sock, skdp_errors error);

/*!
 * \brief Authenticate and decrypt the next server data record.
 *
 * \details
 * The receive sequence advances only on success. The plaintext size is the payload size
 * minus \c SKDP_MACTAG_SIZE and cannot exceed \c SKDP_MESSAGE_SIZE.
 *
 * \param ctx Established client state. Serialize all access to this state.
 * \param packetin Borrowed packet with at least packetin->msglen readable bytes in packetin->pmessage.
 * \param message Non-null caller-owned plaintext buffer disjoint from the input payload.
 * \param message_capacity Writable bytes in message.
 * \param msglen Required writable pointer. Receives the plaintext byte count on success or zero on error.
 *
 * \return \c skdp_error_none on success or a validation, channel or cipher error.
 * \note A failed record transform erases the attempted plaintext span and invalidates both directions.
 * Close the session and initialize a new one after \c skdp_error_cipher_auth_failure.
 */
SKDP_EXPORT_API skdp_errors skdp_client_decrypt_packet(skdp_client_state* ctx, const skdp_network_packet* packetin, uint8_t* message, size_t message_capacity, size_t* msglen);

/*!
 * \brief Encrypt a message into an SKDP packet.
 *
 * \details
 * The client sets the sequence and UTC timestamp, authenticates the header and writes the
 * ciphertext and tag into the caller's payload buffer. The caller handles transmission.
 *
 * \param ctx Established client state. Serialize all access to this state.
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
SKDP_EXPORT_API skdp_errors skdp_client_encrypt_packet(skdp_client_state* ctx, const uint8_t* message, size_t msglen, skdp_network_packet* packetout);

#endif
