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

/*! \file skdpclient.c
 * \brief Native SKDP client implementation.
 */

#include "skdpclient.h"
#include "skdpplatform.h"
#include "skdpinternal.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "socket.h"
#include "socketclient.h"

/*! \brief Dispose both session cipher states and reset sequences.
 * \param ctx: Borrowed client session state, under exclusive ownership.
 */
static void client_dispose(skdp_client_state* ctx)
{
	SKDP_ASSERT(ctx != NULL);

	if (ctx != NULL)
	{
		skdp_record_dispose(&ctx->rxcpr);
		skdp_record_dispose(&ctx->txcpr);
		ctx->exflag = skdp_flag_none;
		ctx->rxseq = 0U;
		ctx->txseq = 0U;
	}
}

/*! \brief Erase derivation credentials and intermediate handshake state.
 * \param ctx: Borrowed client session state, under exclusive ownership.
 */
static void client_kex_reset(skdp_client_state* ctx)
{
	SKDP_ASSERT(ctx != NULL);

	if (ctx != NULL)
	{
		qsc_memutils_secure_erase(ctx->ddk, SKDP_DDK_SIZE);
		qsc_memutils_secure_erase(ctx->dsh, SKDP_STH_SIZE);
		qsc_memutils_secure_erase(ctx->kid, SKDP_KID_SIZE);
		qsc_memutils_secure_erase(ctx->ssh, SKDP_STH_SIZE);
		ctx->expiration = 0U;
	}
}

/*! \brief Build the connection request and hash its serialized header and payload.
 * \param ctx: Borrowed client session state, under exclusive ownership.
 * \param packetout: Caller packet with at least SKDP_CONNECT_REQUEST_MESSAGE_SIZE writable payload bytes.
 * \param profile: Borrowed SKDP_CONFIG_SIZE-byte wire profile.
 * \return Success or an input, clock, credential expiry or entropy error.
 */
static skdp_errors client_connect_request_profile(skdp_client_state* ctx, skdp_network_packet* packetout, const char* profile)
{
	SKDP_ASSERT(ctx != NULL);

	skdp_errors err;
	uint8_t stok[SKDP_STOK_SIZE] = { 0U };

	if (ctx != NULL && packetout != NULL && packetout->pmessage != NULL)
	{
		err = skdp_error_none;

		const uint64_t now = skdp_platform_utc_seconds();

		if (now != 0U && now < ctx->expiration)
		{
			if (skdp_platform_entropy(stok, SKDP_STOK_SIZE) == true)
			{
				/* copy the KID, configuration string, and STOK to the message */
				qsc_memutils_copy(packetout->pmessage, ctx->kid, SKDP_KID_SIZE);
				qsc_memutils_copy(packetout->pmessage + SKDP_KID_SIZE, profile, SKDP_CONFIG_SIZE);
				qsc_memutils_copy(packetout->pmessage + SKDP_KID_SIZE + SKDP_CONFIG_SIZE, stok, SKDP_STOK_SIZE);

				/* assemble the connection-request packet */
				packetout->msglen = SKDP_KID_SIZE + SKDP_CONFIG_SIZE + SKDP_STOK_SIZE;
				packetout->flag = skdp_flag_connect_request;
				packetout->sequence = ctx->txseq;
				packetout->utctime = 0U;

				skdp_hello_hash(packetout, ctx->dsh);
				ctx->exflag = skdp_flag_connect_request;
			}
			else
			{
				ctx->exflag = skdp_flag_none;
				err = skdp_error_random_failure;
			}
		}
		else
		{
			ctx->exflag = skdp_flag_none;
			err = skdp_error_invalid_input;
		}
	}
	else
	{
		err = skdp_error_general_failure;
	}

	return err;
}

/*! \brief Construct the authenticated client token-key exchange request.
 * \param ctx: Borrowed client session state, under exclusive ownership.
 * \param packetin: Borrowed connection response with SKDP_CONNECT_RESPONSE_MESSAGE_SIZE payload bytes.
 * \param packetout: Caller packet with at least SKDP_EXCHANGE_REQUEST_MESSAGE_SIZE writable payload bytes.
 * \param dtk: Writable SKDP_DTK_SIZE-byte secret token, erased by the caller.
 * \param transcript: Writable SKDP_STH_SIZE-byte ordered hello digest.
 * \return Success or an entropy or packet construction error.
 */
static skdp_errors client_exchange_request(skdp_client_state* ctx, const skdp_network_packet* packetin, skdp_network_packet* packetout, uint8_t* dtk, uint8_t* transcript)
{
	skdp_errors err;

	ctx->exflag = skdp_flag_none;
	skdp_hello_hash(packetin, ctx->ssh);
	skdp_transcript_hash(ctx->dsh, ctx->ssh, transcript);

	if (skdp_platform_entropy(dtk, SKDP_DTK_SIZE) == true)
	{
		packetout->flag = skdp_flag_exchange_request;
		packetout->msglen = SKDP_EXCHANGE_REQUEST_MESSAGE_SIZE;
		packetout->sequence = ctx->txseq;
		skdp_packet_set_utc_time(packetout);

		if (skdp_token_crypt(packetout, dtk, ctx->ddk, transcript, true, true) == true)
		{
			ctx->exflag = skdp_flag_establish_request;
			err = skdp_error_none;
		}
		else
		{
			err = skdp_error_invalid_input;
		}
	}
	else
	{
		err = skdp_error_random_failure;
	}

	return err;
}

/*! \brief Verify the server token and construct the encrypted establishment request.
 * \param ctx: Borrowed client session state, under exclusive ownership.
 * \param packetin: Borrowed exchange response with SKDP_EXCHANGE_RESPONSE_MESSAGE_SIZE payload bytes.
 * \param packetout: Caller packet with at least SKDP_ESTABLISH_REQUEST_MESSAGE_SIZE writable payload bytes.
 * \param dtk: Borrowed SKDP_DTK_SIZE-byte secret client token.
 * \param transcript: Borrowed SKDP_STH_SIZE-byte ordered hello digest.
 * \return Success or a freshness, authentication, entropy or establishment error.
 * \note The random challenge replaces the client hello digest in ctx->dsh.
 */
static skdp_errors client_establish_request(skdp_client_state* ctx, const skdp_network_packet* packetin, skdp_network_packet* packetout, const uint8_t* dtk, const uint8_t* transcript)
{
	uint8_t stk[SKDP_STK_SIZE] = { 0U };
	skdp_errors err;

	ctx->exflag = skdp_flag_none;

	if (skdp_packet_time_valid(packetin) == true)
	{
		if (skdp_token_crypt(packetin, stk, ctx->ddk, transcript, false, false) == true)
		{
			skdp_traffic_initialize(&ctx->txcpr, &ctx->rxcpr, dtk, stk, transcript, true);

			packetout->flag = skdp_flag_establish_request;
			packetout->msglen = SKDP_ESTABLISH_REQUEST_MESSAGE_SIZE;
			packetout->sequence = ctx->txseq;
			skdp_packet_set_utc_time(packetout);

			if (skdp_platform_entropy(ctx->dsh, SKDP_STH_SIZE) == true)
			{
				if (skdp_record_transform(&ctx->txcpr, packetout, packetout->pmessage, ctx->dsh, SKDP_STH_SIZE) == true)
				{
					ctx->exflag = skdp_flag_establish_request;
					err = skdp_error_none;
				}
				else
				{
					err = skdp_error_establish_failure;
				}
			}
			else
			{
				err = skdp_error_random_failure;
			}
		}
		else
		{
			err = skdp_error_kex_auth_failure;
		}
	}
	else
	{
		err = skdp_error_packet_expired;
	}

	qsc_memutils_secure_erase(stk, sizeof(stk));

	return err;
}

/*! \brief Authenticate the encrypted response and verify the establishment challenge.
 * \param ctx: Borrowed client session state, under exclusive ownership.
 * \param packetin: Borrowed response with SKDP_ESTABLISH_RESPONSE_MESSAGE_SIZE payload bytes.
 * \return Success on a matching challenge digest or a framing, freshness, authentication or establishment error.
 */
static skdp_errors client_establish_verify(skdp_client_state* ctx, const skdp_network_packet* packetin)
{
	uint8_t msg[SKDP_HASH_SIZE] = { 0U };
	skdp_errors err;

	err = skdp_error_none;

	if (skdp_packet_time_valid(packetin) == false)
	{
		ctx->exflag = skdp_flag_none;
		err = skdp_error_packet_expired;
	}
	else if (packetin->flag == skdp_flag_establish_response && packetin->msglen == SKDP_ESTABLISH_RESPONSE_MESSAGE_SIZE)
	{

		/* authenticate and decrypt the cipher-text */
		if (skdp_record_transform(&ctx->rxcpr, packetin, msg, packetin->pmessage, packetin->msglen - SKDP_MACTAG_SIZE) == true)
		{
			qsc_keccak_state kctx = { 0 };
			uint8_t vhash[SKDP_HASH_SIZE] = { 0U };

			/* hash the stored random verification-token */
			qsc_sha3_initialize(&kctx);
			qsc_sha3_update(&kctx, SKDP_PERMUTATION_RATE, ctx->dsh, SKDP_STH_SIZE);
			qsc_sha3_finalize(&kctx, SKDP_PERMUTATION_RATE, vhash);

			qsc_memutils_secure_erase(&kctx, sizeof(qsc_keccak_state));

			if (qsc_intutils_verify(vhash, msg, SKDP_HASH_SIZE) == 0)
			{
				ctx->exflag = skdp_flag_session_established;
			}
			else
			{
				ctx->exflag = skdp_flag_none;
				err = skdp_error_establish_failure;
			}

			qsc_memutils_secure_erase(vhash, sizeof(vhash));
		}
		else
		{
			ctx->exflag = skdp_flag_none;
			err = skdp_error_cipher_auth_failure;
		}
	}
	else
	{
		ctx->exflag = skdp_flag_none;
		err = skdp_error_invalid_input;
	}

	qsc_memutils_secure_erase(msg, sizeof(msg));

	return err;
}

/*! \brief Perform the original blocking socket exchange.
 * \param ctx: Initialized, exclusively owned client state.
 * \param sock: Borrowed connected socket, closed on failure.
 * \return Protocol result.
 */
static skdp_errors client_key_exchange(skdp_client_state* ctx, qsc_socket* sock)
{
	const skdp_exchange_io io = { sock, skdp_legacy_read, skdp_legacy_write, NULL, SKDP_CONFIG_STRING };
	skdp_errors err;

	err = skdp_client_exchange_io(ctx, &io);

	if (err != skdp_error_none)
	{
		if (qsc_socket_is_connected(sock) == true)
		{
			skdp_client_send_error(sock, err);
			qsc_socket_shut_down(sock, qsc_socket_shut_down_flag_both);
		}

		qsc_socket_close_socket(sock);
	}

	return err;
}

/*! \brief Build the initial request with the compiled wire profile and save the client hello digest.
 * \param ctx: Initialized, exclusively owned client state.
 * \param packetout: Caller packet with at least SKDP_CONNECT_REQUEST_MESSAGE_SIZE writable payload bytes.
 * \return Success or an input, clock, credential expiry or entropy error. Use the packet only on success.
 * \note This externally linked helper has no public header declaration. It neither sends nor advances the sequence.
 */
skdp_errors client_connect_request(skdp_client_state* ctx, skdp_network_packet* packetout)
{
	return client_connect_request_profile(ctx, packetout, SKDP_CONFIG_STRING);
}

/*! \brief Run the three request and response pairs and verify the server's confirmation.
 * \param ctx: Freshly initialized client state under exclusive ownership.
 * \param io: Borrowed transport with synchronous exact reads and writes and a SKDP_CONFIG_SIZE-byte profile.
 * \return Success after local verification or a protocol or transport error.
 * \note Callbacks borrow their buffers only for the call. The caller owns the transport and closes it on failure.
 * The driver clears exchange material on return and disposes both traffic states on failure.
 */
skdp_errors skdp_client_exchange_io(skdp_client_state* ctx, const skdp_exchange_io* io)
{
	skdp_network_packet reqt = { 0 };
	skdp_network_packet resp = { 0 };
	uint8_t dtk[SKDP_DTK_SIZE] = { 0U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0U };
	uint8_t mreqt[SKDP_EXCHANGE_MAX_MESSAGE_SIZE] = { 0U };
	uint8_t mresp[SKDP_EXCHANGE_MAX_MESSAGE_SIZE] = { 0U };
	skdp_errors err;

	reqt.pmessage = mreqt + SKDP_HEADER_SIZE;
	err = client_connect_request_profile(ctx, &reqt, io->profile);

	if (err == skdp_error_none)
	{
		skdp_packet_header_serialize(&reqt, mreqt);

		if (io->write(io->context, mreqt, SKDP_CONNECT_REQUEST_PACKET_SIZE) == true)
		{
			ctx->txseq += 1U;
			err = skdp_receive_exchange_io(io, mresp, sizeof(mresp), &resp, skdp_flag_connect_response, SKDP_CONNECT_RESPONSE_MESSAGE_SIZE, ctx->rxseq);

			if (err == skdp_error_none)
			{
				ctx->rxseq += 1U;

				if (qsc_intutils_are_equal8(resp.pmessage, ctx->kid, SKDP_MID_SIZE + SKDP_SID_SIZE) == false)
				{
					err = skdp_error_key_not_recognized;
				}
				else if (qsc_intutils_are_equal8(resp.pmessage + SKDP_KID_SIZE, (const uint8_t*)io->profile, SKDP_CONFIG_SIZE) == false)
				{
					err = skdp_error_unknown_protocol;
				}
				else
				{
					skdp_packet_clear(&reqt);
					err = client_exchange_request(ctx, &resp, &reqt, dtk, transcript);
				}
			}
		}
		else
		{
			err = skdp_error_transmit_failure;
		}
	}

	if (err == skdp_error_none)
	{
		skdp_packet_header_serialize(&reqt, mreqt);

		if (io->write(io->context, mreqt, SKDP_EXCHANGE_REQUEST_PACKET_SIZE) == true)
		{
			ctx->txseq += 1U;
			err = skdp_receive_exchange_io(io, mresp, sizeof(mresp), &resp, skdp_flag_exchange_response, SKDP_EXCHANGE_RESPONSE_MESSAGE_SIZE, ctx->rxseq);

			if (err == skdp_error_none)
			{
				ctx->rxseq += 1U;
				skdp_packet_clear(&reqt);
				err = client_establish_request(ctx, &resp, &reqt, dtk, transcript);
				qsc_memutils_secure_erase(dtk, sizeof(dtk));
				qsc_memutils_secure_erase(transcript, sizeof(transcript));
			}
		}
		else
		{
			err = skdp_error_transmit_failure;
		}
	}

	if (err == skdp_error_none)
	{
		skdp_packet_header_serialize(&reqt, mreqt);

		if (io->write(io->context, mreqt, SKDP_ESTABLISH_REQUEST_PACKET_SIZE) == true)
		{
			ctx->txseq += 1U;
			err = skdp_receive_exchange_io(io, mresp, sizeof(mresp), &resp, skdp_flag_establish_response, SKDP_ESTABLISH_RESPONSE_MESSAGE_SIZE, ctx->rxseq);

			if (err == skdp_error_none)
			{
				ctx->rxseq += 1U;
				err = client_establish_verify(ctx, &resp);
			}
		}
		else
		{
			err = skdp_error_transmit_failure;
		}
	}

	client_kex_reset(ctx);
	qsc_memutils_secure_erase(dtk, sizeof(dtk));
	qsc_memutils_secure_erase(transcript, sizeof(transcript));
	qsc_memutils_secure_erase(mreqt, sizeof(mreqt));
	qsc_memutils_secure_erase(mresp, sizeof(mresp));

	if (err == skdp_error_none)
	{
		ctx->exflag = skdp_flag_session_established;
	}
	else
	{
		client_dispose(ctx);
	}

	return err;
}

/*! \brief Attempt to send an unauthenticated error frame when connected.
 * \param sock: Borrowed initialized socket with serialized writes.
 * \param error: Reason encoded as one byte. Delivery failures are not reported.
 */
void skdp_client_send_error(const qsc_socket* sock, skdp_errors error)
{
	SKDP_ASSERT(sock != NULL);

	if (sock != NULL)
	{
		if (qsc_socket_is_connected(sock) == true)
		{
			skdp_network_packet resp = { 0 };
			uint8_t spct[SKDP_HEADER_SIZE + SKDP_ERROR_SIZE] = { 0U };

			resp.flag = skdp_flag_error_condition;
			resp.msglen = sizeof(uint8_t);
			resp.sequence = SKDP_SEQUENCE_TERMINATOR;
			skdp_packet_header_serialize(&resp, spct);
			spct[SKDP_HEADER_SIZE] = (uint8_t)error;
			qsc_socket_send_all(sock, spct, sizeof(spct), qsc_socket_send_flag_none);
		}
	}
}

/*! \brief Clear the client state and copy the device identity, derivation key and expiry for setup.
 * \param ctx: Exclusively owned fresh or closed client state, disjoint from ckey.
 * \param ckey: Borrowed device credential. The caller retains the original.
 */
void skdp_client_initialize(skdp_client_state* ctx, const skdp_device_key* ckey)
{
	SKDP_ASSERT(ctx != NULL);
	SKDP_ASSERT(ckey != NULL);

	if (ctx != NULL && ckey != NULL)
	{
		qsc_memutils_clear(ctx, sizeof(*ctx));
		qsc_memutils_copy(ctx->ddk, ckey->ddk, SKDP_DDK_SIZE);
		qsc_memutils_copy(ctx->kid, ckey->kid, SKDP_KID_SIZE);
		qsc_memutils_clear(ctx->dsh, SKDP_STH_SIZE);
		qsc_memutils_clear(ctx->ssh, SKDP_STH_SIZE);
		ctx->expiration = ckey->expiration;
		ctx->rxseq = 0U;
		ctx->txseq = 0U;
		ctx->exflag = skdp_flag_none;
	}
}

/*! \brief Connect over IPv4 and run the blocking client exchange.
 * \param ctx: Freshly initialized, exclusively owned client state.
 * \param sock: Unused caller storage for the connected socket.
 * \param address: Borrowed IPv4 server address.
 * \param port: Server port.
 * \return Success with an established session or an input, connection or exchange error.
 * \note A failed connection or exchange closes the socket and disposes the session.
 */
skdp_errors skdp_client_connect_ipv4(skdp_client_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port)
{
	SKDP_ASSERT(ctx != NULL);
	SKDP_ASSERT(sock != NULL);
	SKDP_ASSERT(address != NULL);

	qsc_socket_exceptions serr;
	skdp_errors err;

	if (ctx != NULL && sock != NULL && address != NULL)
	{
		err = skdp_error_none;
		qsc_socket_client_initialize(sock);
		serr = qsc_socket_client_connect_ipv4(sock, address, port);

		if (serr == qsc_socket_exception_success)
		{
			err = client_key_exchange(ctx, sock);
		}
		else
		{
			qsc_socket_close_socket(sock);
			client_kex_reset(ctx);
			client_dispose(ctx);
			err = skdp_error_connection_failure;
		}
	}
	else
	{
		err = skdp_error_general_failure;
	}

	return err;
}

/*! \brief Connect over IPv6 and run the blocking client exchange.
 * \param ctx: Freshly initialized, exclusively owned client state.
 * \param sock: Unused caller storage for the connected socket.
 * \param address: Borrowed IPv6 server address.
 * \param port: Server port.
 * \return Success with an established session or an input, connection or exchange error.
 * \note A failed connection or exchange closes the socket and disposes the session.
 */
skdp_errors skdp_client_connect_ipv6(skdp_client_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port)
{
	SKDP_ASSERT(ctx != NULL);
	SKDP_ASSERT(sock != NULL);
	SKDP_ASSERT(address != NULL);

	qsc_socket_exceptions serr;
	skdp_errors err;

	if (ctx != NULL && sock != NULL && address != NULL)
	{
		err = skdp_error_none;
		qsc_socket_client_initialize(sock);
		serr = qsc_socket_client_connect_ipv6(sock, address, port);

		if (serr == qsc_socket_exception_success)
		{
			err = client_key_exchange(ctx, sock);
		}
		else
		{
			qsc_socket_close_socket(sock);
			client_kex_reset(ctx);
			client_dispose(ctx);
			err = skdp_error_connection_failure;
		}
	}
	else
	{
		err = skdp_error_general_failure;
	}

	return err;
}

/*! \brief Close the socket and dispose of client state after all other users have stopped.
 * \param ctx: Caller-owned state to clear, or NULL for socket cleanup only.
 * \param sock: Initialized socket to close, or NULL for state cleanup only.
 * \param error: Reason for the best-effort termination frame sent when connected.
 */
void skdp_client_connection_close(skdp_client_state* ctx, qsc_socket* sock, skdp_errors error)
{
	if (sock != NULL)
	{
		if (qsc_socket_is_connected(sock) == true)
		{
			(void)skdp_send_termination(sock, error);
			qsc_socket_shut_down(sock, qsc_socket_shut_down_flag_both);
		}

		qsc_socket_close_socket(sock);
	}

	if (ctx != NULL)
	{
		client_kex_reset(ctx);
		client_dispose(ctx);
	}
}

/*! \brief Check and decrypt the next server record, advancing the receive sequence only on success.
 * \param ctx: Established client state under exclusive ownership.
 * \param packetin: Borrowed packet with packetin->msglen readable payload bytes including the tag.
 * \param message: Caller-owned plaintext output disjoint from the input payload.
 * \param message_capacity: Writable bytes in message.
 * \param msglen: Required writable pointer. Receives the plaintext byte count on success or zero on error.
 * \return Success or a validation, channel or cipher error.
 * \note A failed record transform erases the attempted plaintext span and invalidates both directions.
 */
skdp_errors skdp_client_decrypt_packet(skdp_client_state* ctx, const skdp_network_packet* packetin, uint8_t* message, size_t message_capacity, size_t* msglen)
{
	SKDP_ASSERT(ctx != NULL);
	SKDP_ASSERT(message != NULL);
	SKDP_ASSERT(msglen != NULL);
	SKDP_ASSERT(packetin != NULL);

	skdp_errors err;

	err = skdp_error_invalid_input;

	if (ctx != NULL && message != NULL && msglen != NULL && packetin != NULL && packetin->pmessage != NULL)
	{
		if (ctx->rxseq < SKDP_RECORD_SEQUENCE_MAX && packetin->sequence == ctx->rxseq + 1U)
		{
			if (ctx->exflag == skdp_flag_session_established)
			{
				/* change 1.1 anti-replay; verify the packet time */
				if (skdp_packet_time_valid(packetin) == true)
				{
					if (packetin->flag == skdp_flag_encrypted_message &&
						packetin->msglen >= SKDP_MACTAG_SIZE &&
						packetin->msglen <= SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE &&
						packetin->msglen - SKDP_MACTAG_SIZE <= message_capacity)
					{
						*msglen = packetin->msglen - SKDP_MACTAG_SIZE;

						/* authenticate then decrypt the data */
						if (skdp_record_transform(&ctx->rxcpr, packetin, message, packetin->pmessage, *msglen) == true)
						{
							ctx->rxseq += 1U;
							err = skdp_error_none;
						}
						else
						{
							if (*msglen != 0U)
							{
								qsc_memutils_secure_erase(message, *msglen);
							}

							skdp_record_dispose(&ctx->rxcpr);
							skdp_record_dispose(&ctx->txcpr);
							ctx->exflag = skdp_flag_none;
							err = skdp_error_cipher_auth_failure;
						}
					}
					else
					{
						*msglen = 0;
						err = skdp_error_invalid_input;
					}
				}
				else
				{
					err = skdp_error_packet_expired;
				}
			}
			else
			{
				err = skdp_error_channel_down;
			}
		}
		else
		{
			err = skdp_error_unsequenced;
		}
	}

	if (msglen != NULL && err != skdp_error_none)
	{
		*msglen = 0;
	}

	return err;
}

/*! \brief Protect a client record and advance the transmit sequence only on success.
 * \param ctx: Established client state under exclusive ownership.
 * \param message: Non-null borrowed plaintext disjoint from the output payload.
 * \param msglen: Plaintext byte count, at most SKDP_MESSAGE_SIZE.
 * \param packetout: Caller packet with at least msglen + SKDP_MACTAG_SIZE writable payload bytes.
 * \return Success or a validation, channel or cipher error. Errors leave packet metadata cleared.
 * \note A failed record transform clears the attempted payload and invalidates both directions.
 */
skdp_errors skdp_client_encrypt_packet(skdp_client_state* ctx, const uint8_t* message, size_t msglen, skdp_network_packet* packetout)
{
	SKDP_ASSERT(ctx != NULL);
	SKDP_ASSERT(message != NULL);
	SKDP_ASSERT(packetout != NULL);

	skdp_errors err;

	err = skdp_error_invalid_input;

	if (packetout != NULL)
	{
		packetout->flag = skdp_flag_none;
		packetout->msglen = 0U;
		packetout->sequence = 0U;
		packetout->utctime = 0U;
	}

	if (ctx != NULL && message != NULL && packetout != NULL && packetout->pmessage != NULL)
	{
		if (ctx->exflag == skdp_flag_session_established)
		{
			if (msglen <= SKDP_MESSAGE_SIZE && ctx->txseq < SKDP_RECORD_SEQUENCE_MAX)
			{
				/* assemble the encryption packet */
				packetout->flag = skdp_flag_encrypted_message;
				packetout->msglen = (uint32_t)msglen + SKDP_MACTAG_SIZE;
				packetout->sequence = ctx->txseq + 1U;
				/* change 1.1 anti-replay; set the packet utc time field */
				skdp_packet_set_utc_time(packetout);
				/* encrypt the message */
				if (skdp_record_transform(&ctx->txcpr, packetout, packetout->pmessage, message, msglen) == true)
				{
					ctx->txseq += 1U;
					err = skdp_error_none;
				}
				else
				{
					skdp_packet_clear(packetout);
					skdp_record_dispose(&ctx->txcpr);
					skdp_record_dispose(&ctx->rxcpr);
					ctx->exflag = skdp_flag_none;
					err = skdp_error_cipher_auth_failure;
				}
			}
			else
			{
				err = skdp_error_invalid_input;
			}
		}
		else
		{
			err = skdp_error_channel_down;
		}
	}

	return err;
}
