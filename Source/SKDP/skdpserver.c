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

#include "skdpserver.h"
#include "skdpplatform.h"
#include "skdpinternal.h"
#include "intutils.h"
#include "memutils.h"
#include "sha3.h"
#include "socket.h"
#include "socketserver.h"
#include "stringutils.h"

/*! \file skdpserver.c
 * \brief Native SKDP server implementation.
 */

/*! \brief Dispose both session cipher states and reset sequences.
 * \param ctx: Borrowed server session state, under exclusive ownership.
 */
static void server_dispose(skdp_server_state* ctx)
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
 * \param ctx: Borrowed server session state, under exclusive ownership.
 */
static void server_kex_reset(skdp_server_state* ctx)
{
	SKDP_ASSERT(ctx != NULL);

	if (ctx != NULL)
	{
		qsc_memutils_secure_erase(ctx->did, SKDP_KID_SIZE);
		qsc_memutils_secure_erase(ctx->dsh, SKDP_STH_SIZE);
		qsc_memutils_secure_erase(ctx->kid, SKDP_KID_SIZE);
		qsc_memutils_secure_erase(ctx->sdk, SKDP_SDK_SIZE);
		qsc_memutils_secure_erase(ctx->ssh, SKDP_STH_SIZE);
		ctx->expiration = 0U;
	}
}

/*! \brief Check the claimed server prefix, profile and credential expiry before constructing the server hello.
 * \param ctx: Borrowed server session state, under exclusive ownership.
 * \param packetin: Borrowed request with SKDP_CONNECT_REQUEST_MESSAGE_SIZE payload bytes.
 * \param packetout: Caller packet with at least SKDP_CONNECT_RESPONSE_MESSAGE_SIZE writable payload bytes.
 * \param profile: Borrowed SKDP_CONFIG_SIZE-byte wire profile.
 * \return Success or an identity, profile, clock, credential expiry or entropy error.
 */
static skdp_errors server_connect_response(skdp_server_state* ctx, const skdp_network_packet* packetin, skdp_network_packet* packetout, const char* profile)
{
	skdp_errors err;

	err = skdp_error_none;

	/* copy the device identity */
	qsc_memutils_copy(ctx->did, packetin->pmessage, SKDP_KID_SIZE);

	/* test for a matching server id contained in the client id */
	if (qsc_intutils_are_equal8(ctx->kid, ctx->did, SKDP_MID_SIZE + SKDP_SID_SIZE) == true)
	{
		/* compare for equivalent configuration strings */
		if (qsc_intutils_are_equal8(packetin->pmessage + SKDP_KID_SIZE, (const uint8_t*)profile, SKDP_CONFIG_SIZE) == true)
		{
			const uint64_t now = skdp_platform_utc_seconds();

			if (now != 0U && now < ctx->expiration)
			{
				uint8_t stok[SKDP_STOK_SIZE] = { 0U };

				skdp_hello_hash(packetin, ctx->dsh);

				/* generate the server session token */
				if (skdp_platform_entropy(stok, SKDP_STOK_SIZE) == true)
				{
					/* assign the packet parameters */
					qsc_memutils_copy(packetout->pmessage, ctx->kid, SKDP_KID_SIZE);
					qsc_memutils_copy(packetout->pmessage + SKDP_KID_SIZE, profile, SKDP_CONFIG_SIZE);
					qsc_memutils_copy(packetout->pmessage + SKDP_KID_SIZE + SKDP_CONFIG_SIZE, stok, SKDP_STOK_SIZE);

					packetout->flag = skdp_flag_connect_response;
					packetout->msglen = SKDP_KID_SIZE + SKDP_CONFIG_SIZE + SKDP_STOK_SIZE;
					packetout->sequence = ctx->txseq;
					packetout->utctime = 0U;

					skdp_hello_hash(packetout, ctx->ssh);

					ctx->exflag = skdp_flag_connect_response;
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
			ctx->exflag = skdp_flag_none;
			err = skdp_error_unknown_protocol;
		}
	}
	else
	{
		ctx->exflag = skdp_flag_none;
		err = skdp_error_key_not_recognized;
	}

	return err;
}

/*! \brief Authenticate the device token and create the authenticated server exchange response.
 * \param ctx: Borrowed server session state, under exclusive ownership.
 * \param packetin: Borrowed request with SKDP_EXCHANGE_REQUEST_MESSAGE_SIZE payload bytes.
 * \param packetout: Caller packet with at least SKDP_EXCHANGE_RESPONSE_MESSAGE_SIZE writable payload bytes.
 * \return Success with both traffic states initialized or a freshness, authentication, entropy or construction error.
 */
static skdp_errors server_exchange_response(skdp_server_state* ctx, const skdp_network_packet* packetin, skdp_network_packet* packetout)
{
	uint8_t ddk[SKDP_DDK_SIZE] = { 0U };
	uint8_t dtk[SKDP_DTK_SIZE] = { 0U };
	uint8_t stk[SKDP_STK_SIZE] = { 0U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0U };
	skdp_errors err;

	ctx->exflag = skdp_flag_none;

	if (skdp_packet_time_valid(packetin) == true)
	{
		skdp_transcript_hash(ctx->dsh, ctx->ssh, transcript);
		skdp_kdf_expand(ddk, sizeof(ddk), ctx->sdk, SKDP_SDK_SIZE, (const uint8_t*)SKDP_CREDENTIAL_CONFIG_STRING, SKDP_CONFIG_SIZE, ctx->did, SKDP_KID_SIZE);

		if (skdp_token_crypt(packetin, dtk, ddk, transcript, true, false) == true)
		{
			if (skdp_platform_entropy(stk, SKDP_STK_SIZE) == true)
			{
				packetout->flag = skdp_flag_exchange_response;
				packetout->msglen = SKDP_EXCHANGE_RESPONSE_MESSAGE_SIZE;
				packetout->sequence = ctx->txseq;
				skdp_packet_set_utc_time(packetout);

				if (skdp_token_crypt(packetout, stk, ddk, transcript, false, true) == true)
				{
					skdp_traffic_initialize(&ctx->txcpr, &ctx->rxcpr, dtk, stk, transcript, false);
					ctx->exflag = skdp_flag_exchange_response;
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

	qsc_memutils_secure_erase(ddk, sizeof(ddk));
	qsc_memutils_secure_erase(dtk, sizeof(dtk));
	qsc_memutils_secure_erase(stk, sizeof(stk));
	qsc_memutils_secure_erase(transcript, sizeof(transcript));

	return err;
}

/*! \brief Authenticate the establishment challenge and encrypt its digest.
 * \param ctx: Borrowed server session state, under exclusive ownership.
 * \param packetin: Borrowed request with SKDP_ESTABLISH_REQUEST_MESSAGE_SIZE payload bytes.
 * \param packetout: Caller packet with at least SKDP_ESTABLISH_RESPONSE_MESSAGE_SIZE writable payload bytes.
 * \return Success or a framing, freshness, authentication or establishment error.
 * \note The exchange driver must still write the entire response before reporting success.
 */
static skdp_errors server_establish_response(skdp_server_state* ctx, const skdp_network_packet* packetin, skdp_network_packet* packetout)
{
	uint8_t msg[SKDP_STH_SIZE] = { 0U };
	skdp_errors err;

	err = skdp_error_none;

	if (skdp_packet_time_valid(packetin) == false)
	{
		ctx->exflag = skdp_flag_none;
		err = skdp_error_packet_expired;
	}
	else if (packetin->flag == skdp_flag_establish_request &&
		packetin->msglen == SKDP_ESTABLISH_REQUEST_MESSAGE_SIZE)
	{

		/* authenticate and decrypt the cipher-text */
		if (skdp_record_transform(&ctx->rxcpr, packetin, msg, packetin->pmessage, packetin->msglen - SKDP_MACTAG_SIZE) == true)
		{
			qsc_keccak_state kctx = { 0 };
			uint8_t mhash[SKDP_HASH_SIZE] = { 0U };

			/* assemble the establish-response packet */
			packetout->flag = skdp_flag_establish_response;
			packetout->msglen = SKDP_HASH_SIZE + SKDP_MACTAG_SIZE;
			packetout->sequence = ctx->txseq;

			skdp_packet_set_utc_time(packetout);

			/* hash the random verification-token */
			qsc_sha3_initialize(&kctx);
			qsc_sha3_update(&kctx, SKDP_PERMUTATION_RATE, msg, SKDP_STH_SIZE);
			qsc_sha3_finalize(&kctx, SKDP_PERMUTATION_RATE, mhash);

			qsc_memutils_secure_erase(&kctx, sizeof(qsc_keccak_state));

			/* encrypt the message hash */
			if (skdp_record_transform(&ctx->txcpr, packetout, packetout->pmessage, mhash, SKDP_HASH_SIZE) == true)
			{
				ctx->exflag = skdp_flag_session_established;
			}
			else
			{
				ctx->exflag = skdp_flag_none;
				err = skdp_error_establish_failure;
			}

			qsc_memutils_secure_erase(mhash, sizeof(mhash));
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

/*! \brief Run the three request and response pairs over the supplied transport.
 * \param ctx: Freshly initialized server state under exclusive ownership.
 * \param io: Borrowed transport with synchronous exact reads and writes and a SKDP_CONFIG_SIZE-byte profile.
 * \return Success after the final write or an admission, protocol or transport error.
 * \note The optional admission callback sees the claimed identity first and the token-authenticated identity
 * before challenge processing. Callbacks borrow buffers only for the call. The caller closes a failed transport.
 * The driver clears exchange material on return and disposes both traffic states on failure.
 */
skdp_errors skdp_server_exchange_io(skdp_server_state* ctx, const skdp_exchange_io* io)
{
	skdp_network_packet reqt = { 0 };
	skdp_network_packet resp = { 0 };
	uint8_t mreqt[SKDP_EXCHANGE_MAX_MESSAGE_SIZE] = { 0U };
	uint8_t mresp[SKDP_EXCHANGE_MAX_MESSAGE_SIZE] = { 0U };
	skdp_errors err;

	resp.pmessage = mresp + SKDP_HEADER_SIZE;
	err = skdp_receive_exchange_io(io, mreqt, sizeof(mreqt), &reqt, skdp_flag_connect_request, SKDP_CONNECT_REQUEST_MESSAGE_SIZE, ctx->rxseq);

	if (err == skdp_error_none)
	{
		ctx->rxseq += 1U;
		if (io->admit == NULL || io->admit(io->context, reqt.pmessage, false) == true)
		{
			err = server_connect_response(ctx, &reqt, &resp, io->profile);
		}
		else
		{
			err = skdp_error_key_not_recognized;
		}
	}

	if (err == skdp_error_none)
	{
		skdp_packet_header_serialize(&resp, mresp);

		if (io->write(io->context, mresp, SKDP_CONNECT_RESPONSE_PACKET_SIZE) == true)
		{
			ctx->txseq += 1U;
			err = skdp_receive_exchange_io(io, mreqt, sizeof(mreqt), &reqt, skdp_flag_exchange_request, SKDP_EXCHANGE_REQUEST_MESSAGE_SIZE, ctx->rxseq);

			if (err == skdp_error_none)
			{
				ctx->rxseq += 1U;
				skdp_packet_clear(&resp);
				err = server_exchange_response(ctx, &reqt, &resp);
			}
		}
		else
		{
			err = skdp_error_transmit_failure;
		}
	}

	if (err == skdp_error_none)
	{
		skdp_packet_header_serialize(&resp, mresp);

		if (io->write(io->context, mresp, SKDP_EXCHANGE_RESPONSE_PACKET_SIZE) == true)
		{
			ctx->txseq += 1U;
			err = skdp_receive_exchange_io(io, mreqt, sizeof(mreqt), &reqt, skdp_flag_establish_request, SKDP_ESTABLISH_REQUEST_MESSAGE_SIZE, ctx->rxseq);

			if (err == skdp_error_none)
			{
				ctx->rxseq += 1U;
				skdp_packet_clear(&resp);
				if (io->admit == NULL || io->admit(io->context, ctx->did, true) == true)
				{
					err = server_establish_response(ctx, &reqt, &resp);
				}
				else
				{
					err = skdp_error_key_not_recognized;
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
		skdp_packet_header_serialize(&resp, mresp);

		if (io->write(io->context, mresp, SKDP_ESTABLISH_RESPONSE_PACKET_SIZE) == true)
		{
			ctx->txseq += 1U;
		}
		else
		{
			err = skdp_error_transmit_failure;
		}
	}

	server_kex_reset(ctx);
	qsc_memutils_secure_erase(mreqt, sizeof(mreqt));
	qsc_memutils_secure_erase(mresp, sizeof(mresp));

	if (err == skdp_error_none)
	{
		ctx->exflag = skdp_flag_session_established;
	}
	else
	{
		server_dispose(ctx);
	}

	return err;
}

/*! \brief Perform the original blocking socket exchange.
 * \param ctx: Initialized, exclusively owned server state.
 * \param sock: Borrowed connected socket, closed on failure.
 * \return Protocol result.
 */
static skdp_errors server_key_exchange(skdp_server_state* ctx, qsc_socket* sock)
{
	const skdp_exchange_io io = { sock, skdp_legacy_read, skdp_legacy_write, NULL, SKDP_CONFIG_STRING };
	skdp_errors err;

	err = skdp_server_exchange_io(ctx, &io);

	if (err != skdp_error_none)
	{
		if (qsc_socket_is_connected(sock) == true)
		{
			skdp_server_send_error(sock, err);
			qsc_socket_shut_down(sock, qsc_socket_shut_down_flag_both);
		}

		qsc_socket_close_socket(sock);
	}

	return err;
}

/*! \brief Attempt to send an unauthenticated error frame when connected.
 * \param sock: Borrowed initialized socket with serialized writes.
 * \param error: Reason encoded as one byte. Delivery failures are not reported.
 */
void skdp_server_send_error(const qsc_socket* sock, skdp_errors error)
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

/*! \brief Send a keep-alive request with the supplied sequence and an eight-byte UTC payload.
 * The header time stays zero. An unavailable clock produces a zero payload.
 * \param kctx: Exclusively owned keep-alive state. The send attempt sets etime and leaves seqctr unchanged.
 * \param sock: Borrowed connected socket with serialized writes.
 * \return skdp_error_none for a complete write or skdp_error_bad_keep_alive otherwise.
 */
skdp_errors skdp_server_send_keep_alive(skdp_keep_alive_state* kctx, const qsc_socket* sock)
{
	SKDP_ASSERT(kctx != NULL);

	skdp_errors err;

	err = skdp_error_bad_keep_alive;

	if (kctx != NULL && sock != NULL)
	{
		if (qsc_socket_is_connected(sock) == true)
		{
			uint8_t spct[SKDP_HEADER_SIZE + SKDP_KEEPALIVE_MESSAGE] = { 0U };
			skdp_network_packet resp = { 0 };
			uint64_t etime;
			size_t slen;

			/* set the time and store in keep-alive struct */
			etime = skdp_platform_utc_seconds();
			kctx->etime = etime;

			/* assemble the keep-alive packet */
			resp.pmessage = spct + SKDP_HEADER_SIZE;
			resp.flag = skdp_flag_keepalive_request;
			resp.sequence = kctx->seqctr;
			resp.msglen = SKDP_KEEPALIVE_MESSAGE;
			qsc_intutils_le64to8(resp.pmessage, etime);

			skdp_packet_header_serialize(&resp, spct);
			slen = qsc_socket_send_all(sock, spct, sizeof(spct), qsc_socket_send_flag_none);

			if (slen == sizeof(spct))
			{
				err = skdp_error_none;
			}
		}
	}

	return err;
}

/*! \brief Close the socket and dispose of server state after all other users have stopped.
 * \param ctx: Caller-owned state to clear, or NULL for socket cleanup only.
 * \param sock: Initialized socket to close, or NULL for state cleanup only.
 * \param error: Reason for the best-effort termination frame sent when connected.
 */
void skdp_server_connection_close(skdp_server_state* ctx, qsc_socket* sock, skdp_errors error)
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
		server_kex_reset(ctx);
		server_dispose(ctx);
	}
}

/*! \brief Clear the server state and copy the server identity, derivation key and expiry for setup.
 * \param ctx: Exclusively owned fresh or closed server state, disjoint from skey.
 * \param skey: Borrowed server credential. The caller retains the original.
 */
void skdp_server_initialize(skdp_server_state* ctx, const skdp_server_key* skey)
{
	SKDP_ASSERT(ctx != NULL);
	SKDP_ASSERT(skey != NULL);

	if (ctx != NULL && skey != NULL)
	{
		qsc_memutils_clear(ctx, sizeof(*ctx));
		qsc_memutils_copy(ctx->kid, skey->kid, SKDP_KID_SIZE);
		qsc_memutils_copy(ctx->sdk, skey->sdk, SKDP_SDK_SIZE);
		ctx->expiration = skey->expiration;
		ctx->rxseq = 0;
		ctx->txseq = 0;
		ctx->exflag = skdp_flag_none;
	}
}

/*! \brief Accept one IPv4 connection, close the listener and run the blocking server exchange.
 * \param ctx: Freshly initialized, exclusively owned server state.
 * \param sock: Unused caller storage for the accepted socket.
 * \param address: Borrowed local IPv4 address.
 * \param port: Local listening port.
 * \return Success after the final response write or an input, connection or exchange error.
 * \note A failed connection or exchange closes the socket and disposes the session.
 */
skdp_errors skdp_server_listen_ipv4(skdp_server_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv4_address* address, uint16_t port)
{
	SKDP_ASSERT(ctx != NULL);
	SKDP_ASSERT(sock != NULL);
	SKDP_ASSERT(address != NULL);

	qsc_socket srvs;
	qsc_socket_exceptions serr;
	skdp_errors err;

	if (ctx != NULL && sock != NULL && address != NULL)
	{
		err = skdp_error_none;

		qsc_socket_server_initialize(sock);
		qsc_socket_server_initialize(&srvs);

		serr = qsc_socket_server_listen_ipv4(&srvs, sock, address, port);
		qsc_socket_close_socket(&srvs);

		if (serr == qsc_socket_exception_success)
		{
			err = server_key_exchange(ctx, sock);
		}
		else
		{
			qsc_socket_close_socket(sock);
			server_kex_reset(ctx);
			server_dispose(ctx);
			err = skdp_error_connection_failure;
		}
	}
	else
	{
		err = skdp_error_general_failure;
	}

	return err;
}

/*! \brief Accept one IPv6 connection, close the listener and run the blocking server exchange.
 * \param ctx: Freshly initialized, exclusively owned server state.
 * \param sock: Unused caller storage for the accepted socket.
 * \param address: Borrowed local IPv6 address.
 * \param port: Local listening port.
 * \return Success after the final response write or an input, connection or exchange error.
 * \note A failed connection or exchange closes the socket and disposes the session.
 */
skdp_errors skdp_server_listen_ipv6(skdp_server_state* ctx, qsc_socket* sock, const qsc_ipinfo_ipv6_address* address, uint16_t port)
{
	SKDP_ASSERT(ctx != NULL);
	SKDP_ASSERT(sock != NULL);
	SKDP_ASSERT(address != NULL);

	qsc_socket srvs;
	qsc_socket_exceptions serr;
	skdp_errors err;

	if (ctx != NULL && sock != NULL && address != NULL)
	{
		err = skdp_error_none;
		qsc_socket_server_initialize(sock);
		qsc_socket_server_initialize(&srvs);

		serr = qsc_socket_server_listen_ipv6(&srvs, sock, address, port);
		qsc_socket_close_socket(&srvs);

		if (serr == qsc_socket_exception_success)
		{
			err = server_key_exchange(ctx, sock);
		}
		else
		{
			qsc_socket_close_socket(sock);
			server_kex_reset(ctx);
			server_dispose(ctx);
			err = skdp_error_connection_failure;
		}
	}
	else
	{
		err = skdp_error_general_failure;
	}

	return err;
}

/*! \brief Check and decrypt the next client record, advancing the receive sequence only on success.
 * \param ctx: Established server state under exclusive ownership.
 * \param packetin: Borrowed packet with packetin->msglen readable payload bytes including the tag.
 * \param message: Caller-owned plaintext output disjoint from the input payload.
 * \param message_capacity: Writable bytes in message.
 * \param msglen: Required writable pointer. Receives the plaintext byte count on success or zero on error.
 * \return Success or a validation, channel or cipher error.
 * \note A failed record transform erases the attempted plaintext span and invalidates both directions.
 */
skdp_errors skdp_server_decrypt_packet(skdp_server_state* ctx, const skdp_network_packet* packetin, uint8_t* message, size_t message_capacity, size_t* msglen)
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

/*! \brief Protect a server record and advance the transmit sequence only on success.
 * \param ctx: Established server state under exclusive ownership.
 * \param message: Non-null borrowed plaintext disjoint from the output payload.
 * \param msglen: Plaintext byte count, at most SKDP_MESSAGE_SIZE.
 * \param packetout: Caller packet with at least msglen + SKDP_MACTAG_SIZE writable payload bytes.
 * \return Success or a validation, channel or cipher error. Errors leave packet metadata cleared.
 * \note A failed record transform clears the attempted payload and invalidates both directions.
 */
skdp_errors skdp_server_encrypt_packet(skdp_server_state* ctx, const uint8_t* message, size_t msglen, skdp_network_packet* packetout)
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
