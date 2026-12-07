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

/*! \file skdpinternal.h
 * \brief Internal handshake, record, and transport helpers.
 */

#ifndef SKDP_INTERNAL_H
/*! \brief Include guard for internal transport helpers. */
#define SKDP_INTERNAL_H

#include "skdp.h"
#include "skdpclient.h"
#include "skdpserver.h"
#include "socketbase.h"
#include "intutils.h"
#include "memutils.h"

/*! \brief Read exactly length bytes or return false; a failed stream is not reusable.
 * \param context: Borrowed transport context.
 * \param output: Writable length-byte buffer.
 * \param length: Requested byte count.
 * \return True only on complete transfer.
 */
typedef bool (*skdp_exchange_read_fn)(void* context, uint8_t* output, size_t length);

/*! \brief Write exactly length bytes or return false; a failed stream is not reusable.
 * \param context: Borrowed transport context.
 * \param input: Readable length-byte buffer.
 * \param length: Requested byte count.
 * \return True only on complete transfer.
 */
typedef bool (*skdp_exchange_write_fn)(void* context, const uint8_t* input, size_t length);

/*! \brief Evaluate an untrusted claimed device identity before derivation and establishment.
 * \param context: Borrowed admission context.
 * \param kid: Claimed SKDP_KID_SIZE-byte identity; not yet authenticated.
 * \param authenticated: True only after successful authentication of the client token.
 * \return True to proceed; false to deny. Do not claim a lease before authentication.
 */
typedef bool (*skdp_exchange_admit_fn)(void* context, const uint8_t* kid, bool authenticated);

/*! \struct skdp_exchange_io
 * \brief Borrowed synchronous transport and optional admission policy for the shared exchange.
 * \note The caller owns all I/O and cleans up the transport after failure.
 */
typedef struct
{
	void* context;						/*!< Borrowed callback context. */
	skdp_exchange_read_fn read;			/*!< Exact receive callback. */
	skdp_exchange_write_fn write;		/*!< Exact send callback. */
	skdp_exchange_admit_fn admit;		/*!< Optional server admission callback. */
	const char* profile;				/*!< Exact SKDP_CONFIG_SIZE-byte wire configuration field. */
} skdp_exchange_io;

/*! \brief Run the client handshake over the supplied exclusive transport.
 * \param ctx: Initialized device state; erased on failure.
 * \param io: Borrowed exchange transport configuration.
 * \return Protocol result; the caller owns transport cleanup.
 */
skdp_errors skdp_client_exchange_io(skdp_client_state* ctx, const skdp_exchange_io* io);

/*! \brief Run the server handshake over the supplied exclusive transport.
 * \param ctx: Initialized server state; erased on failure.
 * \param io: Borrowed exchange transport configuration.
 * \return Protocol result; the caller owns transport cleanup.
 */
skdp_errors skdp_server_exchange_io(skdp_server_state* ctx, const skdp_exchange_io* io);

/*! \brief Legacy blocking exact socket receive.
 * \param context: Borrowed qsc_socket pointer.
 * \param output: Writable length-byte buffer.
 * \param length: Byte count.
 * \return True if all bytes were received.
 */
static inline bool skdp_legacy_read(void* context, uint8_t* output, size_t length)
{
	return qsc_socket_receive_all((const qsc_socket*)context, output, length, qsc_socket_receive_flag_none) == length;
}

/*! \brief Legacy blocking exact socket send.
 * \param context: Borrowed qsc_socket pointer.
 * \param input: Readable length-byte buffer.
 * \param length: Byte count.
 * \return True if all bytes were sent.
 */
static inline bool skdp_legacy_write(void* context, const uint8_t* input, size_t length)
{
	return qsc_socket_send_all((const qsc_socket*)context, input, length, qsc_socket_send_flag_none) == length;
}

/*! \brief Hash the canonical serialized hello header and payload.
 * \param packet: Validated complete hello frame, borrowed for the call.
 * \param hash: Writable SKDP_STH_SIZE-byte output.
 */
static inline void skdp_hello_hash(const skdp_network_packet* packet, uint8_t* hash)
{
	qsc_keccak_state state = { 0 };
	uint8_t hdr[SKDP_HEADER_SIZE] = { 0U };

	skdp_packet_header_serialize(packet, hdr);
	qsc_sha3_initialize(&state);
	qsc_sha3_update(&state, SKDP_PERMUTATION_RATE, hdr, sizeof(hdr));
	qsc_sha3_update(&state, SKDP_PERMUTATION_RATE, packet->pmessage, packet->msglen);
	qsc_sha3_finalize(&state, SKDP_PERMUTATION_RATE, hash);
	qsc_memutils_secure_erase(&state, sizeof(state));
}

/*! \brief Bind both hello frames in client-then-server order.
 * \param client: SKDP_STH_SIZE-byte client hello digest.
 * \param server: SKDP_STH_SIZE-byte server hello digest.
 * \param transcript: Writable SKDP_STH_SIZE-byte transcript digest.
 */
static inline void skdp_transcript_hash(const uint8_t* client, const uint8_t* server, uint8_t* transcript)
{
	static const uint8_t label[] = "SKDP-v2-transcript";
	qsc_keccak_state state = { 0 };

	qsc_sha3_initialize(&state);
	qsc_sha3_update(&state, SKDP_PERMUTATION_RATE, label, sizeof(label) - 1U);
	qsc_sha3_update(&state, SKDP_PERMUTATION_RATE, client, SKDP_STH_SIZE);
	qsc_sha3_update(&state, SKDP_PERMUTATION_RATE, server, SKDP_STH_SIZE);
	qsc_sha3_finalize(&state, SKDP_PERMUTATION_RATE, transcript);
	qsc_memutils_secure_erase(&state, sizeof(state));
}

/*! \brief Expand secret input using the selected cSHAKE rate and explicit domains.
 * \param output: Writable outlen-byte output, disjoint from inputs.
 * \param outlen: Required output length.
 * \param key: Secret input of keylen bytes.
 * \param keylen: Secret input length.
 * \param name: Function-name domain of namelen bytes.
 * \param namelen: Domain length.
 * \param custom: Customization string of custlen bytes.
 * \param custlen: Customization length.
 */
static inline void skdp_kdf_expand(uint8_t* output, size_t outlen, const uint8_t* key, size_t keylen, const uint8_t* name, size_t namelen, const uint8_t* custom, size_t custlen)
{
#if defined(SKDP_PROTOCOL_SEC512)
	qsc_cshake512_compute(output, outlen, key, keylen, name, namelen, custom, custlen);
#else
	qsc_cshake256_compute(output, outlen, key, keylen, name, namelen, custom, custlen);
#endif
}

/*! \brief Protect or authenticate and recover a secret exchange token.
 * \param packet: Complete exchange metadata and token-plus-tag storage.
 * \param token: SKDP_DTK_SIZE-byte token; input on wrap, output on unwrap.
 * \param ddk: SKDP_DDK_SIZE-byte provisioned device derivation key.
 * \param transcript: SKDP_STH_SIZE-byte ordered hello digest.
 * \param client: True for the client-to-server wrapping domain.
 * \param encrypt: True to wrap; false to verify before recovering the token.
 * \return True on success; false on invalid length or tag mismatch.
 * On unwrap failure token is erased. Token and packet storage must not overlap.
 * \note The two profile token lengths are identical. No state is retained.
 */
static inline bool skdp_token_crypt(const skdp_network_packet* packet, uint8_t* token, const uint8_t* ddk, const uint8_t* transcript, bool client, bool encrypt)
{
	static const uint8_t c2s[] = "SKDP-v2-wrap-c2s";
	static const uint8_t s2c[] = "SKDP-v2-wrap-s2c";
	qsc_keccak_state state = { 0 };
	uint8_t material[SKDP_DTK_SIZE + SKDP_MACKEY_SIZE] = { 0U };
	uint8_t hdr[SKDP_HEADER_SIZE] = { 0U };
	uint8_t tag[SKDP_MACTAG_SIZE] = { 0U };
	bool res;

	res = false;

	if (packet->utctime != 0U && packet->msglen == SKDP_DTK_SIZE + SKDP_MACTAG_SIZE)
	{
		skdp_kdf_expand(material, sizeof(material), ddk, SKDP_DDK_SIZE, client ? c2s : s2c, sizeof(c2s) - 1U, transcript, SKDP_STH_SIZE);

		if (encrypt == true)
		{
			qsc_memutils_copy(packet->pmessage, token, SKDP_DTK_SIZE);
			qsc_memutils_xor(packet->pmessage, material, SKDP_DTK_SIZE);
		}

		skdp_packet_header_serialize(packet, hdr);
		qsc_kmac_initialize(&state, SKDP_PERMUTATION_RATE, material + SKDP_DTK_SIZE, SKDP_MACKEY_SIZE, transcript, SKDP_STH_SIZE);
		qsc_kmac_update(&state, SKDP_PERMUTATION_RATE, hdr, sizeof(hdr));
		qsc_kmac_update(&state, SKDP_PERMUTATION_RATE, packet->pmessage, SKDP_DTK_SIZE);
		qsc_kmac_finalize(&state, SKDP_PERMUTATION_RATE, tag, sizeof(tag));

		if (encrypt == true)
		{
			qsc_memutils_copy(packet->pmessage + SKDP_DTK_SIZE, tag, sizeof(tag));
			res = true;
		}
		else if (qsc_intutils_verify(packet->pmessage + SKDP_DTK_SIZE, tag, sizeof(tag)) == 0)
		{
			qsc_memutils_copy(token, packet->pmessage, SKDP_DTK_SIZE);
			qsc_memutils_xor(token, material, SKDP_DTK_SIZE);
			res = true;
		}
	}

	if (encrypt == false && res == false)
	{
		qsc_memutils_secure_erase(token, SKDP_DTK_SIZE);
	}

	qsc_memutils_secure_erase(material, sizeof(material));
	qsc_memutils_secure_erase(tag, sizeof(tag));
	qsc_memutils_secure_erase(&state, sizeof(state));

	return res;
}

/*! \brief Dispose and erase a direction state, including its key material.
 * \param state: Writable session direction under exclusive ownership.
 */
static inline void skdp_record_dispose(skdp_record_state* state)
{
#if defined(SKDP_USE_RCS_ENCRYPTION)
	skdp_cipher_dispose(state);
#endif
	qsc_memutils_secure_erase(state, sizeof(*state));
}

/*! \brief Initialize a direction from derived key and nonce material.
 * \param state: Writable fresh or disposed direction state; exclusive ownership.
 * \param material: Writable SKDP_CPRKEY_SIZE + SKDP_RECORD_NONCE_MATERIAL_SIZE bytes,
 * borrowed for initialization; not retained.
 * \param encrypt: True for transmit, false for receive.
 */
static inline void skdp_record_initialize(skdp_record_state* state, uint8_t* material, bool encrypt)
{
#if defined(SKDP_USE_RCS_ENCRYPTION)
	skdp_cipher_keyparams kp = { 0 };

	kp.key = material;
	kp.keylen = SKDP_CPRKEY_SIZE;
	kp.nonce = material + SKDP_CPRKEY_SIZE;
	skdp_cipher_initialize(state, &kp, encrypt);
#else
	qsc_memutils_copy(state->key, material, SKDP_CPRKEY_SIZE);
	qsc_memutils_copy(state->prefix, material + SKDP_CPRKEY_SIZE, SKDP_RECORD_NONCE_MATERIAL_SIZE);
	state->lastseq = 0U;
	state->encrypt = encrypt;
	state->initialized = true;
#endif
}

/*! \brief Authenticate the canonical header and transform one record.
 * \param state: Initialized direction under exclusive ownership.
 * \param packet: Complete record metadata with ciphertext-plus-tag length.
 * \param output: Writable plaintext length for receive, or length plus tag for transmit.
 * \param input: Plaintext length for transmit, or length plus tag for receive.
 * \param length: Plaintext byte length, at most SKDP_MESSAGE_SIZE.
 * \return True on success; false on invalid metadata, sequence or authentication failure.
 * \note Buffers must be disjoint. The caller invalidates the session on any failure.
 */
static inline bool skdp_record_transform(skdp_record_state* state, const skdp_network_packet* packet, uint8_t* output, const uint8_t* input, size_t length)
{
	uint8_t hdr[SKDP_HEADER_SIZE] = { 0U };
	bool res;

	res = false;

	if (packet->utctime != 0U && length <= SKDP_MESSAGE_SIZE && packet->msglen == length + SKDP_MACTAG_SIZE &&
		packet->sequence != 0U && packet->sequence <= SKDP_RECORD_SEQUENCE_MAX)
	{
		skdp_packet_header_serialize(packet, hdr);
#if defined(SKDP_USE_RCS_ENCRYPTION)
		skdp_cipher_set_associated(state, hdr, sizeof(hdr));
		res = skdp_cipher_transform(state, output, input, length);
#else
		if (state->initialized == true && packet->sequence > state->lastseq)
		{
			skdp_cipher_state cipher = { 0 };
			skdp_cipher_keyparams kp = { 0 };
			uint8_t nonce[SKDP_NONCE_SIZE] = { 0U };

			qsc_memutils_copy(nonce, state->prefix, SKDP_RECORD_NONCE_MATERIAL_SIZE);
			qsc_intutils_le64to8(nonce + SKDP_RECORD_NONCE_MATERIAL_SIZE, packet->sequence);
			kp.key = state->key;
			kp.keylen = SKDP_CPRKEY_SIZE;
			kp.nonce = nonce;
			kp.noncelen = sizeof(nonce);
			skdp_cipher_initialize(&cipher, &kp, state->encrypt);
			skdp_cipher_set_associated(&cipher, hdr, sizeof(hdr));
			res = skdp_cipher_transform(&cipher, output, input, length);
			skdp_cipher_dispose(&cipher);
			qsc_memutils_secure_erase(&cipher, sizeof(cipher));
			qsc_memutils_secure_erase(nonce, sizeof(nonce));

			if (res == true)
			{
				state->lastseq = packet->sequence;
			}
		}
#endif
	}

	return res;
}

/*! \brief Derive both independent direction states from both secret tokens.
 * \param tx: Fresh writable transmit state.
 * \param rx: Fresh writable receive state.
 * \param dtk: SKDP_DTK_SIZE-byte secret client token.
 * \param stk: SKDP_STK_SIZE-byte secret server token.
 * \param transcript: SKDP_STH_SIZE-byte ordered hello digest.
 * \param client: True for client role, false for server role.
 * \note The caller exclusively owns both states and erases the source tokens.
 */
static inline void skdp_traffic_initialize(skdp_record_state* tx, skdp_record_state* rx, const uint8_t* dtk, const uint8_t* stk, const uint8_t* transcript, bool client)
{
	static const uint8_t c2s[] = "SKDP-v2-traffic-c2s";
	static const uint8_t s2c[] = "SKDP-v2-traffic-s2c";
	uint8_t input[SKDP_DTK_SIZE + SKDP_STK_SIZE] = { 0U };
	uint8_t material[SKDP_CPRKEY_SIZE + SKDP_RECORD_NONCE_MATERIAL_SIZE] = { 0U };

	qsc_memutils_copy(input, dtk, SKDP_DTK_SIZE);
	qsc_memutils_copy(input + SKDP_DTK_SIZE, stk, SKDP_STK_SIZE);
	skdp_kdf_expand(material, sizeof(material), input, sizeof(input), client ? c2s : s2c, sizeof(c2s) - 1U, transcript, SKDP_STH_SIZE);
	skdp_record_initialize(tx, material, true);
	qsc_memutils_secure_erase(material, sizeof(material));
	skdp_kdf_expand(material, sizeof(material), input, sizeof(input), client ? s2c : c2s, sizeof(c2s) - 1U, transcript, SKDP_STH_SIZE);
	skdp_record_initialize(rx, material, false);
	qsc_memutils_secure_erase(material, sizeof(material));
	qsc_memutils_secure_erase(input, sizeof(input));
}

/*! \brief Receive one bounded handshake frame or a terminal peer error.
 * \param io: Borrowed exact-read exchange transport.
 * \param buffer: Caller-owned writable serialized frame storage.
 * \param capacity: Total buffer capacity, including the header.
 * \param packet: Decoded packet; the payload borrows buffer storage.
 * \param flag: Required handshake message flag.
 * \param length: Required handshake payload length.
 * \param sequence: Required handshake sequence number.
 * \return The receive, validation, or remote error, or skdp_error_none.
 * \note The caller must exclusively own the socket receive path during the handshake.
 * On failure the stream is not reusable.
 */
static inline skdp_errors skdp_receive_exchange_io(const skdp_exchange_io* io, uint8_t* buffer, size_t capacity, skdp_network_packet* packet, skdp_flags flag, size_t length, uint64_t sequence)
{
	skdp_errors err;

	err = skdp_error_receive_failure;

	if (capacity >= SKDP_HEADER_SIZE &&
		io->read(io->context, buffer, SKDP_HEADER_SIZE) == true &&
		skdp_packet_header_deserialize(buffer, SKDP_HEADER_SIZE, packet) == true)
	{
		packet->pmessage = buffer + SKDP_HEADER_SIZE;

		if (packet->flag == skdp_flag_error_condition && packet->sequence == SKDP_SEQUENCE_TERMINATOR &&
			packet->msglen == SKDP_ERROR_SIZE && capacity - SKDP_HEADER_SIZE >= SKDP_ERROR_SIZE)
		{
			if (io->read(io->context, packet->pmessage, SKDP_ERROR_SIZE) == true)
			{
				err = skdp_message_to_error(packet->pmessage[0U]);

				if (err == skdp_error_none)
				{
					err = skdp_error_invalid_input;
				}
			}
		}
		else if (packet->sequence != sequence)
		{
			err = skdp_error_unsequenced;
		}
		else if (packet->flag != flag || packet->msglen != length || length > capacity - SKDP_HEADER_SIZE)
		{
			err = skdp_error_invalid_input;
		}
		else if (io->read(io->context, packet->pmessage, length) == true)
		{
			err = skdp_error_none;
		}
	}

	return err;
}

/*! \brief Receive one bounded legacy socket exchange frame.
 * \param sock: Borrowed connected socket; exclusive receive ownership.
 * \param buffer: Writable serialized frame storage.
 * \param capacity: Total frame capacity.
 * \param packet: Decoded output borrowing buffer.
 * \param flag: Required message flag.
 * \param length: Required payload length.
 * \param sequence: Required sequence.
 * \return Protocol or I/O result.
 */
static inline skdp_errors skdp_receive_exchange(const qsc_socket* sock, uint8_t* buffer, size_t capacity, skdp_network_packet* packet, skdp_flags flag, size_t length, uint64_t sequence)
{
	const skdp_exchange_io io = { (void*)sock, skdp_legacy_read, skdp_legacy_write, NULL, SKDP_CONFIG_STRING };

	return skdp_receive_exchange_io(&io, buffer, capacity, packet, flag, length, sequence);
}

/*! \brief Receive one application frame, independent of TCP segmentation.
 * \param sock: Connected socket, borrowed for the call.
 * \param buffer: Caller-owned frame buffer of capacity bytes.
 * \param capacity: Total serialized frame capacity.
 * \param packet: Output metadata and payload pointer borrowing buffer.
 * \return True for a complete bounded frame; false on EOF, I/O error or invalid length.
 * \note The caller must exclusively own reception and terminate the stream on failure.
 */
static inline bool skdp_receive_frame(const qsc_socket* sock, uint8_t* buffer, size_t capacity, skdp_network_packet* packet)
{
	bool res;

	res = false;

	if (capacity >= SKDP_HEADER_SIZE &&
		qsc_socket_receive_all(sock, buffer, SKDP_HEADER_SIZE, qsc_socket_receive_flag_none) == SKDP_HEADER_SIZE &&
		skdp_packet_header_deserialize(buffer, SKDP_HEADER_SIZE, packet) == true &&
		packet->msglen <= capacity - SKDP_HEADER_SIZE && packet->msglen <= SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE)
	{
		packet->pmessage = buffer + SKDP_HEADER_SIZE;
		res = (packet->msglen == 0U ||
			qsc_socket_receive_all(sock, packet->pmessage, packet->msglen, qsc_socket_receive_flag_none) == packet->msglen);
	}

	return res;
}

/*! \brief Send the existing unauthenticated termination control frame.
 * \param sock: Connected socket; the caller serializes socket writes.
 * \param error: Local reason for termination.
 * \return True when the entire control frame was sent.
 */
static inline bool skdp_send_termination(const qsc_socket* sock, skdp_errors error)
{
	skdp_network_packet packet = { 0 };
	uint8_t frame[SKDP_HEADER_SIZE + SKDP_ERROR_SIZE] = { 0U };

	packet.flag = skdp_flag_connection_terminate;
	packet.sequence = SKDP_SEQUENCE_TERMINATOR;
	packet.msglen = SKDP_ERROR_SIZE;
	skdp_packet_header_serialize(&packet, frame);
	frame[SKDP_HEADER_SIZE] = (uint8_t)error;

	return qsc_socket_send_all(sock, frame, sizeof(frame), qsc_socket_send_flag_none) == sizeof(frame);
}

#endif
