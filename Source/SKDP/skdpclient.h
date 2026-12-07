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
 * This header defines the client-side functions and state structures for the Symmetric Key Distribution Protocol (SKDP).
 * The SKDP client is responsible for initiating secure key exchange sessions with an SKDP server, managing encryption
 * and decryption of messages. It supports network connections
 * over both IPv4 and IPv6.
 *
 * The three-stage key exchange establishes independent ephemeral direction keys. Recorded sessions
 * are not protected against later compromise of their derivation keys.
 *
 * \note This is the native client interface. Each state is owned by a single session.
 */

/*!
 * \struct skdp_client_state
 * \brief The SKDP client state structure.
 *
 * \details
 * This structure holds the state information for an SKDP client during a key exchange and ongoing communication session.
 * It contains:
 *
 * - \c rxcpr: The receive channel record state.
 * - \c txcpr: The transmit channel record state.
 * - \c ddk: The device derivation key.
 * - \c dsh: The device session hash, computed from the device identity, configuration, and a random token.
 * - \c kid: The device identity string.
 * - \c ssh: The server session hash received during the key exchange.
 * - \c expiration: The expiration time for the current session (in seconds from epoch).
 * - \c rxseq: The receive channel packet sequence number.
 * - \c txseq: The transmit channel packet sequence number.
 * - \c exflag: A flag indicating the progress/status of the key exchange.
 */
SKDP_EXPORT_API typedef struct skdp_client_state
{
	skdp_record_state rxcpr;			/*!< The receive channel record state */
	skdp_record_state txcpr;			/*!< The transmit channel record state */
	uint8_t ddk[SKDP_DDK_SIZE];			/*!< The device derivation key */
	uint8_t dsh[SKDP_STH_SIZE];			/*!< The device session hash */
	uint8_t kid[SKDP_KID_SIZE];			/*!< The device identity string */
	uint8_t ssh[SKDP_STH_SIZE];			/*!< The server session hash */
	uint64_t expiration;				/*!< The expiration time, in seconds from epoch */
	uint64_t rxseq;						/*!< The receive channel packet sequence number */
	uint64_t txseq;						/*!< The transmit channel packet sequence number */
	skdp_flags exflag;					/*!< The key exchange (kex) position flag */
} skdp_client_state;

/*!
 * \brief Send an error code to the remote host.
 *
 * \details
 * This function transmits an SKDP error code over the specified socket, thereby informing the remote host
 * of an error condition encountered during communication.
 *
 * \param sock A pointer to the initialized socket structure.
 * \param error The SKDP error code to be sent.
 */
SKDP_EXPORT_API void skdp_client_send_error(const qsc_socket* sock, skdp_errors error);

/*!
 * \brief Initialize the SKDP client state.
 *
 * \details
 * This function initializes the SKDP client state structure by configuring the cipher states and copying
 * the client's device key information. The device key, which includes the device derivation key and identity,
 * is used to derive the session keys for encryption and decryption.
 *
 * \param ctx A pointer to fresh or disposed client state storage; must not overlap ckey.
 * \note Initialization overwrites the state. Close an active connection before reinitializing.
 * \param ckey A pointer to the SKDP device key structure containing the client's key information.
 */
SKDP_EXPORT_API void skdp_client_initialize(skdp_client_state* ctx, const skdp_device_key* ckey);

/*!
 * \brief Establish an IPv4 connection and perform the SKDP key exchange.
 *
 * \details
 * This function connects to an SKDP server over IPv4 and performs the key exchange protocol.
 * It updates the client state with session parameters including cipher states and sequence numbers,
 * and returns the connected socket via the provided socket pointer.
 *
 * \param ctx A pointer to the SKDP client state structure.
 * \param sock A pointer to the socket structure which will be connected.
 * \param address A pointer to the server's IPv4 network address.
 * \param port The server's port number.
 * \note Initialize a fresh state before each attempt. The call blocks and exclusively owns
 * the socket during the exchange. A failed network or handshake attempt closes its socket.
 *
 * \return Returns a value of type \c skdp_errors indicating the success or failure of the connection and key exchange process.
 */
SKDP_EXPORT_API skdp_errors skdp_client_connect_ipv4(skdp_client_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port);

/*!
 * \brief Establish an IPv6 connection and perform the SKDP key exchange.
 *
 * \details
 * This function connects to an SKDP server over IPv6 and executes the key exchange protocol.
 * It updates the client state with the negotiated session parameters and returns the connected socket
 * through the provided pointer.
 *
 * \param ctx A pointer to the SKDP client state structure.
 * \param sock A pointer to the socket structure which will be connected.
 * \param address A pointer to the server's IPv6 network address.
 * \param port The server's port number.
 * \note Initialize a fresh state before each attempt. The call blocks and exclusively owns
 * the socket during the exchange. A failed network or handshake attempt closes its socket.
 *
 * \return Returns a value of type \c skdp_errors representing the outcome of the connection and key exchange.
 */
SKDP_EXPORT_API skdp_errors skdp_client_connect_ipv6(skdp_client_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port);

/*!
 * \brief Close the remote session and dispose of client resources.
 *
 * \details
 * This function closes the SKDP client session by sending an error notification (if necessary) to the remote host,
 * and then disposing of the client state and releasing the associated socket resources.
 *
 * \param ctx A pointer to the SKDP client state structure.
 * \param sock A pointer to the initialized socket structure, or NULL to dispose only state.
 * \note Stop and join all users of the socket and state before closing.
 * \param error The SKDP error code indicating the reason for closing the session.
 */
SKDP_EXPORT_API void skdp_client_connection_close(skdp_client_state* ctx, qsc_socket* sock, skdp_errors error);

/*!
 * \brief Decrypt an SKDP packet.
 *
 * \details
 * This function decrypts the message contained in the input SKDP network packet using the client's current
 * decryption state, and copies the plaintext into the provided output buffer. The length of the decrypted
 * message is returned via the msglen parameter.
 *
 * \param ctx A pointer to the SKDP client state structure.
 * \param packetin [const] A pointer to the input SKDP network packet.
 * \param message The output buffer where the decrypted message will be stored.
 * \param message_capacity The size of the output message buffer in bytes.
 * \param msglen A pointer to a variable that receives the length of the decrypted message.
 * \note packetin->pmessage must contain at least packetin->msglen bytes. Calls sharing a session
 * state must be serialized. Failed validation returns zero length; cipher failure invalidates the session.
 *
 * \return Returns a value of type \c skdp_errors indicating the result of the decryption operation.
 */
SKDP_EXPORT_API skdp_errors skdp_client_decrypt_packet(skdp_client_state* ctx, const skdp_network_packet* packetin, uint8_t* message, size_t message_capacity, size_t* msglen);

/*!
 * \brief Encrypt a message into an SKDP packet.
 *
 * \details
 * This function encrypts the provided plaintext message using the client's current transmit cipher state.
 * It then constructs an SKDP network packet containing the encrypted message along with the appropriate
 * header fields (such as message length, sequence number, and UTC timestamp), and outputs the packet via the
 * provided structure.
 *
 * \param ctx A pointer to the SKDP client state structure.
 * \param message [const] The plaintext message to be encrypted.
 * \param msglen The length of the plaintext message in bytes. The length must not exceed \c SKDP_MESSAGE_SIZE.
 * \param packetout A pointer to the output packet with caller-owned writable pmessage storage
 * of at least msglen + SKDP_MACTAG_SIZE bytes, disjoint from message.
 * \note Calls sharing a session state must be serialized. On cipher failure the state must be closed
 * and initialized for a new session; packet metadata is cleared.
 *
 * \return Returns a value of type \c skdp_errors indicating the success or failure of the encryption process.
 */
SKDP_EXPORT_API skdp_errors skdp_client_encrypt_packet(skdp_client_state* ctx, const uint8_t* message, size_t msglen, skdp_network_packet* packetout);

#endif
