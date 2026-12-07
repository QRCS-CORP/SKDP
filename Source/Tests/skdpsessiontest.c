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

/*! \file skdpsessiontest.c
 * \brief Focused standalone hardened-session regression tests.
 * \note Build separately from the demonstration clients, using the same profile
 * and QSC configuration as the SKDP library. Only synthetic keys are used.
 */
#include "skdpclient.h"
#include "skdpserver.h"
#include "skdpinternal.h"
#include "skdptestconsole.h"

/*! \brief Print a descriptive result and return the pass count contribution.
 * \param name: Non-null test name.
 * \param diagnostic: Null on success, otherwise a non-null failure description.
 * \return One for success, zero for failure.
 */
static size_t session_test_result(const char* name, const char* diagnostic)
{
	size_t res;

	if (diagnostic == NULL)
	{
		qsc_consoleutils_print_safe("PASS: ");
		qsc_consoleutils_print_line(name);
		res = 1U;
	}
	else
	{
		qsc_consoleutils_print_safe("FAIL: ");
		qsc_consoleutils_print_line(name);
		qsc_consoleutils_print_line(diagnostic);
		res = 0U;
	}

	return res;
}

/*! \brief Test stable credential derivation and serialization against Stage 1 fixtures.
 * \return One on success, zero on failure.
 */
static size_t session_test_credentials(void)
{
#if defined(SKDP_PROTOCOL_SEC512)
	static const uint8_t expected_server[SKDP_SRVKEY_ENCODED_SIZE] =
	{
		0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU,
		0x00U, 0x00U, 0x00U, 0x00U, 0xC0U, 0x44U, 0x98U, 0xD7U, 0xC9U, 0xA4U, 0xDCU, 0xA0U,
		0xD6U, 0x84U, 0xF6U, 0x95U, 0x6DU, 0xA3U, 0xFBU, 0xBDU, 0x0EU, 0x9FU, 0xF7U, 0x6AU,
		0x00U, 0x51U, 0x0BU, 0x87U, 0x7EU, 0x80U, 0x94U, 0xC3U, 0x02U, 0xEEU, 0xD4U, 0x23U,
		0xF1U, 0x04U, 0xF4U, 0xBBU, 0x08U, 0x67U, 0x83U, 0x95U, 0x6AU, 0xDFU, 0xCEU, 0xF2U,
		0xA3U, 0x88U, 0x98U, 0x5BU, 0xB8U, 0x2AU, 0x2AU, 0x21U, 0x49U, 0x5DU, 0xF3U, 0xFFU,
		0x09U, 0xACU, 0x94U, 0xBDU, 0x4FU, 0x8DU, 0x75U, 0xCBU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
		0xFFU, 0xFFU, 0xFFU, 0xFFU
	};
	static const uint8_t expected_device[SKDP_DEVKEY_ENCODED_SIZE] =
	{
		0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU,
		0x0DU, 0x0EU, 0x0FU, 0x10U, 0x83U, 0x11U, 0x54U, 0x2AU, 0x5FU, 0xF4U, 0x0DU, 0x1FU,
		0x76U, 0x2CU, 0xE2U, 0x5EU, 0xE4U, 0x82U, 0x32U, 0xA4U, 0x98U, 0xCBU, 0x00U, 0xC0U,
		0xA7U, 0x67U, 0x44U, 0x53U, 0xA9U, 0x79U, 0xACU, 0x2BU, 0x82U, 0xBAU, 0x2FU, 0x4FU,
		0xEBU, 0xFCU, 0x34U, 0x68U, 0xFDU, 0xB2U, 0x63U, 0x32U, 0x7EU, 0x09U, 0x60U, 0x37U,
		0x9FU, 0x4EU, 0x1CU, 0xE9U, 0x89U, 0x50U, 0xB9U, 0xBBU, 0x11U, 0xA2U, 0x0BU, 0xA4U,
		0x64U, 0x87U, 0xE7U, 0xDAU, 0x56U, 0x8FU, 0xF2U, 0x16U, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
		0xFFU, 0xFFU, 0xFFU, 0xFFU
	};
#elif defined(SKDP_USE_RCS_ENCRYPTION)
	static const uint8_t expected_server[SKDP_SRVKEY_ENCODED_SIZE] =
	{
		0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU,
		0x00U, 0x00U, 0x00U, 0x00U, 0xC9U, 0x5BU, 0x20U, 0x22U, 0x9FU, 0x19U, 0xF5U, 0x24U,
		0xFBU, 0x0BU, 0xF1U, 0x1FU, 0x61U, 0xECU, 0x55U, 0x7BU, 0xF9U, 0x6EU, 0x31U, 0x58U,
		0x27U, 0xC5U, 0x5DU, 0xB9U, 0x89U, 0xB7U, 0xCAU, 0xBBU, 0xBCU, 0xB1U, 0x6BU, 0x50U,
		0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU
	};
	static const uint8_t expected_device[SKDP_DEVKEY_ENCODED_SIZE] =
	{
		0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU,
		0x0DU, 0x0EU, 0x0FU, 0x10U, 0x4CU, 0xBBU, 0x15U, 0x67U, 0xD0U, 0x4DU, 0xAFU, 0x06U,
		0x1DU, 0x21U, 0x0EU, 0xC4U, 0x10U, 0x7EU, 0xC5U, 0xF9U, 0x2CU, 0x67U, 0xF9U, 0x28U,
		0x55U, 0xAAU, 0x6EU, 0x23U, 0x37U, 0xA5U, 0x51U, 0x4CU, 0x9CU, 0xB0U, 0xB9U, 0xAAU,
		0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU
	};
#else
	static const uint8_t expected_server[SKDP_SRVKEY_ENCODED_SIZE] =
	{
		0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU,
		0x00U, 0x00U, 0x00U, 0x00U, 0x6EU, 0x86U, 0x57U, 0xE1U, 0xF2U, 0xAEU, 0xF0U, 0xC2U,
		0xACU, 0x86U, 0xC2U, 0xFAU, 0x03U, 0x44U, 0x3CU, 0xEFU, 0x61U, 0x3CU, 0x20U, 0xD8U,
		0x88U, 0x94U, 0x1EU, 0xFEU, 0xCDU, 0x7BU, 0x7BU, 0x56U, 0x76U, 0x57U, 0x0FU, 0x19U,
		0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU
	};
	static const uint8_t expected_device[SKDP_DEVKEY_ENCODED_SIZE] =
	{
		0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U, 0x09U, 0x0AU, 0x0BU, 0x0CU,
		0x0DU, 0x0EU, 0x0FU, 0x10U, 0x07U, 0xCAU, 0x4EU, 0x5FU, 0x67U, 0x2CU, 0xBFU, 0x31U,
		0x2AU, 0xBEU, 0xC0U, 0x32U, 0x40U, 0xADU, 0x48U, 0x68U, 0x0EU, 0x9BU, 0x8EU, 0x01U,
		0x26U, 0xDEU, 0x91U, 0x2CU, 0xD4U, 0x69U, 0xE9U, 0x1BU, 0xC3U, 0xB7U, 0x01U, 0x42U,
		0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU
	};
#endif
	skdp_master_key master = { 0 };
	skdp_server_key server = { 0 };
	skdp_device_key device = { 0 };
	uint8_t kid[SKDP_KID_SIZE] = { 0U };
	uint8_t srv[SKDP_SRVKEY_ENCODED_SIZE] = { 0U };
	uint8_t dev[SKDP_DEVKEY_ENCODED_SIZE] = { 0U };
	const char* diagnostic;

	for (size_t i = 0U; i < SKDP_MDK_SIZE; ++i)
	{
		master.mdk[i] = (uint8_t)i;
	}

	for (size_t i = 0U; i < sizeof(kid); ++i)
	{
		kid[i] = (uint8_t)(i + 1U);
	}

	qsc_memutils_copy(master.kid, kid, SKDP_MID_SIZE);
	master.expiration = UINT64_MAX;
	skdp_generate_server_key(&server, &master, kid);
	skdp_generate_device_key(&device, &server, kid);
	skdp_serialize_server_key(srv, &server);
	skdp_serialize_device_key(dev, &device);

	diagnostic = NULL;

	if (qsc_intutils_verify(srv, expected_server, sizeof(srv)) != 0)
	{
		diagnostic = "Serialized server credential differs from Stage 1.";
	}
	else if (qsc_intutils_verify(dev, expected_device, sizeof(dev)) != 0)
	{
		diagnostic = "Serialized device credential differs from Stage 1.";
	}

	qsc_memutils_secure_erase(&master, sizeof(master));
	qsc_memutils_secure_erase(&server, sizeof(server));
	qsc_memutils_secure_erase(&device, sizeof(device));
	qsc_memutils_secure_erase(srv, sizeof(srv));
	qsc_memutils_secure_erase(dev, sizeof(dev));

	return session_test_result("SKDP-02 credential compatibility", diagnostic);
}

/*! \brief Test that both canonical hello frames and their order affect the transcript.
 * \return One on success, zero on failure.
 */
static size_t session_test_transcript(void)
{
	skdp_network_packet hello = { 0 };
	uint8_t payload[SKDP_CONNECT_REQUEST_MESSAGE_SIZE] = { 0U };
	uint8_t chash[SKDP_STH_SIZE] = { 0U };
	uint8_t shash[SKDP_STH_SIZE] = { 0U };
	uint8_t changed[SKDP_STH_SIZE] = { 0U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0U };
	uint8_t compare[SKDP_STH_SIZE] = { 0U };
	const char* diagnostic;

	hello.pmessage = payload;
	hello.msglen = sizeof(payload);
	hello.flag = skdp_flag_connect_request;
	qsc_memutils_copy(payload + SKDP_KID_SIZE, SKDP_CONFIG_STRING, SKDP_CONFIG_SIZE);
	skdp_hello_hash(&hello, chash);
	hello.flag = skdp_flag_connect_response;
	skdp_hello_hash(&hello, shash);
	skdp_transcript_hash(chash, shash, transcript);
	skdp_transcript_hash(shash, chash, compare);

	diagnostic = NULL;

	if (qsc_intutils_verify(transcript, compare, sizeof(compare)) == 0)
	{
		diagnostic = "Reversing the hello order did not change the transcript.";
	}
	else
	{
		hello.utctime = 1U;
		skdp_hello_hash(&hello, changed);
		skdp_transcript_hash(chash, changed, compare);

		if (qsc_intutils_verify(transcript, compare, sizeof(compare)) == 0)
		{
			diagnostic = "Changing a server hello header field did not change the transcript.";
		}
		else
		{
			hello.flag = skdp_flag_connect_request;
			hello.utctime = 0U;
			payload[sizeof(payload) - 1U] ^= 1U;
			skdp_hello_hash(&hello, changed);
			skdp_transcript_hash(changed, shash, compare);

			if (qsc_intutils_verify(transcript, compare, sizeof(compare)) == 0)
			{
				diagnostic = "Changing the client hello payload did not change the transcript.";
			}
		}
	}

	return session_test_result("SKDP-02 ordered hello transcript", diagnostic);
}

/*! \brief Test token authentication, role separation, replay rejection, and failed-output erasure.
 * \return One on success, zero on failure.
 */
static size_t session_test_token(void)
{
	skdp_network_packet packet = { 0 };
	uint8_t ddk[SKDP_DDK_SIZE] = { 0x21U };
	uint8_t token[SKDP_DTK_SIZE] = { 0x42U };
	uint8_t output[SKDP_DTK_SIZE] = { 0U };
	uint8_t zeros[SKDP_DTK_SIZE] = { 0U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0x64U };
	uint8_t alternate[SKDP_STH_SIZE] = { 0x65U };
	uint8_t payload[SKDP_EXCHANGE_REQUEST_MESSAGE_SIZE] = { 0U };
	const char* diagnostic;

	packet.pmessage = payload;
	packet.msglen = sizeof(payload);
	packet.flag = skdp_flag_exchange_request;
	packet.sequence = 1U;
	packet.utctime = 100U;
	diagnostic = NULL;

	if (skdp_token_crypt(&packet, token, ddk, transcript, true, true) == false ||
		skdp_token_crypt(&packet, output, ddk, transcript, true, false) == false ||
		qsc_intutils_verify(token, output, sizeof(token)) != 0)
	{
		diagnostic = "Valid token was not recovered.";
	}
	else if (skdp_token_crypt(&packet, output, ddk, alternate, true, false) == true ||
		qsc_intutils_verify(output, zeros, sizeof(output)) != 0)
	{
		diagnostic = "Token replay under a fresh transcript accepted or output not erased.";
	}
	else if (skdp_token_crypt(&packet, output, ddk, transcript, false, false) == true)
	{
		diagnostic = "Client token authenticated in the server domain.";
	}
	else
	{
		packet.utctime += 1U;

		if (skdp_token_crypt(&packet, output, ddk, transcript, true, false) == true)
		{
			diagnostic = "Modified exchange header authenticated.";
		}
		else
		{
			packet.utctime -= 1U;
			payload[sizeof(payload) - 1U] ^= 1U;

			if (skdp_token_crypt(&packet, output, ddk, transcript, true, false) == true)
			{
				diagnostic = "Modified client exchange tag authenticated.";
			}
			else
			{
				packet.flag = skdp_flag_exchange_response;

				if (skdp_token_crypt(&packet, token, ddk, transcript, false, true) == false ||
					skdp_token_crypt(&packet, output, ddk, transcript, false, false) == false ||
					qsc_intutils_verify(token, output, sizeof(token)) != 0 ||
					skdp_token_crypt(&packet, output, ddk, transcript, true, false) == true)
				{
					diagnostic = "Server token round trip or role separation failed.";
				}
			}
		}
	}

	qsc_memutils_secure_erase(ddk, sizeof(ddk));
	qsc_memutils_secure_erase(token, sizeof(token));
	qsc_memutils_secure_erase(output, sizeof(output));

	return session_test_result("SKDP-02 token wrapping and replay rejection", diagnostic);
}

/*! \brief Produce initial record ciphertexts in both directions from synthetic session inputs.
 * \param dtk: SKDP_DTK_SIZE-byte test client token.
 * \param stk: SKDP_STK_SIZE-byte test server token.
 * \param transcript: SKDP_STH_SIZE-byte test transcript.
 * \param c2s: Writable 1 + SKDP_MACTAG_SIZE-byte client record.
 * \param s2c: Writable 1 + SKDP_MACTAG_SIZE-byte server record.
 * \return True if both transforms succeeded.
 */
static bool session_test_traffic_sample(const uint8_t* dtk, const uint8_t* stk, const uint8_t* transcript, uint8_t* c2s, uint8_t* s2c)
{
	skdp_record_state tx = { 0 };
	skdp_record_state rx = { 0 };
	skdp_network_packet packet = { 0 };
	uint8_t message[1U] = { 0x42U };
	bool res;

	packet.flag = skdp_flag_encrypted_message;
	packet.sequence = 4U;
	packet.utctime = 100U;
	packet.msglen = 1U + SKDP_MACTAG_SIZE;
	skdp_traffic_initialize(&tx, &rx, dtk, stk, transcript, true);
	res = skdp_record_transform(&tx, &packet, c2s, message, sizeof(message));
	skdp_record_dispose(&tx);
	skdp_record_dispose(&rx);
	skdp_traffic_initialize(&tx, &rx, dtk, stk, transcript, false);
	res = skdp_record_transform(&tx, &packet, s2c, message, sizeof(message)) && res;
	skdp_record_dispose(&tx);
	skdp_record_dispose(&rx);

	return res;
}

/*! \brief Test that each secret token and the transcript influence both traffic directions.
 * \return One on success, zero on failure.
 */
static size_t session_test_traffic_binding(void)
{
	uint8_t dtk[SKDP_DTK_SIZE] = { 0x11U };
	uint8_t stk[SKDP_STK_SIZE] = { 0x22U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0x33U };
	uint8_t base_c[1U + SKDP_MACTAG_SIZE] = { 0U };
	uint8_t base_s[1U + SKDP_MACTAG_SIZE] = { 0U };
	uint8_t test_c[1U + SKDP_MACTAG_SIZE] = { 0U };
	uint8_t test_s[1U + SKDP_MACTAG_SIZE] = { 0U };
	const char* diagnostic;

	diagnostic = NULL;

	if (session_test_traffic_sample(dtk, stk, transcript, base_c, base_s) == false ||
		qsc_intutils_verify(base_c, base_s, sizeof(base_c)) == 0)
	{
		diagnostic = "Traffic derivation failed or produced identical direction records.";
	}
	else
	{
		dtk[0U] ^= 1U;

		if (session_test_traffic_sample(dtk, stk, transcript, test_c, test_s) == false ||
			qsc_intutils_verify(base_c, test_c, sizeof(base_c)) == 0 ||
			qsc_intutils_verify(base_s, test_s, sizeof(base_s)) == 0)
		{
			diagnostic = "The client secret token did not affect both directions.";
		}
		else
		{
			dtk[0U] ^= 1U;
			stk[0U] ^= 1U;

			if (session_test_traffic_sample(dtk, stk, transcript, test_c, test_s) == false ||
				qsc_intutils_verify(base_c, test_c, sizeof(base_c)) == 0 ||
				qsc_intutils_verify(base_s, test_s, sizeof(base_s)) == 0)
			{
				diagnostic = "The server secret token did not affect both directions.";
			}
			else
			{
				stk[0U] ^= 1U;
				transcript[0U] ^= 1U;

				if (session_test_traffic_sample(dtk, stk, transcript, test_c, test_s) == false ||
					qsc_intutils_verify(base_c, test_c, sizeof(base_c)) == 0 ||
					qsc_intutils_verify(base_s, test_s, sizeof(base_s)) == 0)
				{
					diagnostic = "The transcript did not affect both directions.";
				}
			}
		}
	}

	qsc_memutils_secure_erase(dtk, sizeof(dtk));
	qsc_memutils_secure_erase(stk, sizeof(stk));

	return session_test_result("SKDP-02 dual-token directional traffic binding", diagnostic);
}

/*! \brief Test a sequence of repeated, empty, and maximum bidirectional records.
 * \return One on success, zero on failure.
 */
static size_t session_test_records(void)
{
	skdp_client_state client = { 0 };
	skdp_server_state server = { 0 };
	skdp_network_packet packet = { 0 };
	uint8_t dtk[SKDP_DTK_SIZE] = { 0x11U };
	uint8_t stk[SKDP_STK_SIZE] = { 0x22U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0x33U };
	uint8_t msg[SKDP_MESSAGE_SIZE] = { 0x42U };
	uint8_t enc[SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE] = { 0U };
	uint8_t dec[SKDP_MESSAGE_SIZE] = { 0U };
	uint8_t previous[SKDP_MESSAGE_SIZE] = { 0U };
	size_t length;
	size_t outlen;
	const char* diagnostic;

	skdp_traffic_initialize(&client.txcpr, &client.rxcpr, dtk, stk, transcript, true);
	skdp_traffic_initialize(&server.txcpr, &server.rxcpr, dtk, stk, transcript, false);
	client.exflag = skdp_flag_session_established;
	server.exflag = skdp_flag_session_established;
	client.rxseq = 3U;
	client.txseq = 3U;
	server.rxseq = 3U;
	server.txseq = 3U;
	packet.pmessage = enc;
	diagnostic = NULL;

	for (size_t i = 0U; i < 4U; ++i)
	{
		length = i < 2U ? SKDP_MESSAGE_SIZE : (i == 2U ? 0U : 1U);

		if (skdp_client_encrypt_packet(&client, msg, length, &packet) != skdp_error_none)
		{
			diagnostic = "Client record encryption failed.";
			break;
		}

		if (i == 0U)
		{
			qsc_memutils_copy(previous, enc, length);
		}
		else if (i == 1U && qsc_intutils_verify(previous, enc, length) == 0)
		{
			diagnostic = "Repeated maximum plaintext produced repeated ciphertext.";
			break;
		}

		if (skdp_server_decrypt_packet(&server, &packet, dec, sizeof(dec), &outlen) != skdp_error_none ||
			outlen != length || qsc_intutils_verify(msg, dec, length) != 0)
		{
			diagnostic = "Server record authentication or plaintext comparison failed.";
			break;
		}

		if (skdp_server_encrypt_packet(&server, msg, length, &packet) != skdp_error_none ||
			skdp_client_decrypt_packet(&client, &packet, dec, sizeof(dec), &outlen) != skdp_error_none ||
			outlen != length || qsc_intutils_verify(msg, dec, length) != 0)
		{
			diagnostic = "Server-to-client record round trip failed.";
			break;
		}
	}

	if (diagnostic == NULL)
	{
		outlen = sizeof(dec);

		if (skdp_client_decrypt_packet(&client, &packet, dec, sizeof(dec), &outlen) != skdp_error_unsequenced || outlen != 0U)
		{
			diagnostic = "Repeated record sequence was not rejected.";
		}
	}

	skdp_record_dispose(&client.txcpr);
	skdp_record_dispose(&client.rxcpr);
	skdp_record_dispose(&server.txcpr);
	skdp_record_dispose(&server.rxcpr);

	return session_test_result("SKDP-02 repeated bidirectional records", diagnostic);
}

/*! \brief Test associated-data authentication, failure erasure, and session invalidation.
 * \return One on success, zero on failure.
 */
static size_t session_test_record_auth(void)
{
	skdp_client_state client = { 0 };
	skdp_server_state server = { 0 };
	skdp_network_packet packet = { 0 };
	uint8_t dtk[SKDP_DTK_SIZE] = { 0x11U };
	uint8_t stk[SKDP_STK_SIZE] = { 0x22U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0x33U };
	uint8_t msg[8U] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U };
	uint8_t enc[sizeof(msg) + SKDP_MACTAG_SIZE] = { 0U };
	uint8_t dec[sizeof(msg)] = { 0xA5U };
	uint8_t zero[sizeof(msg)] = { 0U };
	size_t outlen;
	const char* diagnostic;

	skdp_traffic_initialize(&client.txcpr, &client.rxcpr, dtk, stk, transcript, true);
	skdp_traffic_initialize(&server.txcpr, &server.rxcpr, dtk, stk, transcript, false);
	client.exflag = skdp_flag_session_established;
	server.exflag = skdp_flag_session_established;
	client.txseq = 3U;
	server.rxseq = 3U;
	packet.pmessage = enc;
	diagnostic = NULL;

	if (skdp_client_encrypt_packet(&client, msg, sizeof(msg), &packet) != skdp_error_none)
	{
		diagnostic = "Could not create the test record.";
	}
	else
	{
		/* Change the timestamp within the accepted freshness window. */
		packet.utctime -= 1U;

		if (skdp_server_decrypt_packet(&server, &packet, dec, sizeof(dec), &outlen) != skdp_error_cipher_auth_failure ||
			outlen != 0U || server.exflag != skdp_flag_none || qsc_intutils_verify(dec, zero, sizeof(zero)) != 0)
		{
			diagnostic = "Modified AAD authenticated or receiver did not fail closed.";
		}
	}

	skdp_record_dispose(&client.txcpr);
	skdp_record_dispose(&client.rxcpr);
	skdp_record_dispose(&server.txcpr);
	skdp_record_dispose(&server.rxcpr);

	return session_test_result("SKDP-02 record header authentication", diagnostic);
}

/*! \brief Test the last permitted sequence and refusal of further record transmission.
 * \return One on success, zero on failure.
 */
static size_t session_test_sequence_limit(void)
{
	skdp_client_state ctx = { 0 };
	skdp_server_state peer = { 0 };
	skdp_network_packet packet = { 0 };
	uint8_t dtk[SKDP_DTK_SIZE] = { 0x11U };
	uint8_t stk[SKDP_STK_SIZE] = { 0x22U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0x33U };
	uint8_t msg[1U] = { 0x42U };
	uint8_t enc[sizeof(msg) + SKDP_MACTAG_SIZE] = { 0U };
	uint8_t dec[sizeof(msg)] = { 0U };
	size_t outlen;
	const char* diagnostic;

	skdp_traffic_initialize(&ctx.txcpr, &ctx.rxcpr, dtk, stk, transcript, true);
	skdp_traffic_initialize(&peer.txcpr, &peer.rxcpr, dtk, stk, transcript, false);
	ctx.exflag = skdp_flag_session_established;
	peer.exflag = skdp_flag_session_established;
	ctx.txseq = SKDP_RECORD_SEQUENCE_MAX - 1U;
	peer.rxseq = SKDP_RECORD_SEQUENCE_MAX - 1U;
	packet.pmessage = enc;
	diagnostic = NULL;

	if (skdp_client_encrypt_packet(&ctx, msg, sizeof(msg), &packet) != skdp_error_none ||
		packet.sequence != SKDP_RECORD_SEQUENCE_MAX ||
		skdp_server_decrypt_packet(&peer, &packet, dec, sizeof(dec), &outlen) != skdp_error_none ||
		outlen != sizeof(msg) || dec[0U] != msg[0U])
	{
		diagnostic = "Final allowed record sequence failed.";
	}
	else if (skdp_client_encrypt_packet(&ctx, msg, sizeof(msg), &packet) == skdp_error_none ||
		ctx.txseq != SKDP_RECORD_SEQUENCE_MAX || packet.msglen != 0U)
	{
		diagnostic = "Transmission beyond the record sequence limit was accepted.";
	}
	else
	{
		packet.sequence = SKDP_RECORD_SEQUENCE_MAX + 1ULL;
		packet.msglen = sizeof(msg) + SKDP_MACTAG_SIZE;
		packet.flag = skdp_flag_encrypted_message;
		skdp_packet_set_utc_time(&packet);

		if (skdp_server_decrypt_packet(&peer, &packet, dec, sizeof(dec), &outlen) != skdp_error_unsequenced ||
			outlen != 0U)
		{
			diagnostic = "Reception beyond the record sequence limit was accepted.";
		}
	}

	skdp_record_dispose(&ctx.txcpr);
	skdp_record_dispose(&ctx.rxcpr);
	skdp_record_dispose(&peer.txcpr);
	skdp_record_dispose(&peer.rxcpr);

	return session_test_result("SKDP-02 record sequence exhaustion", diagnostic);
}

#if !defined(SKDP_USE_RCS_ENCRYPTION)
/*! \brief Compare two AES-GCM records with independently generated AES-GCM vectors.
 * \details The vectors use the 32-byte incrementing key, prefix DEADBEEF, UTC 100,
 * application flag 4, 24-byte payload length, and little-endian sequence 2 or 4.
 * The zero-based key bytes and plaintext 01 through 08 are synthetic.
 * \return One on success, zero on failure.
 */
static size_t session_test_aes_vectors(void)
{
	static const uint8_t expected_first[24U] =
	{
		0x35U, 0x15U, 0x42U, 0x19U, 0xF1U, 0x12U, 0x36U, 0x45U, 0x06U, 0x92U, 0x1FU, 0x28U,
		0x3EU, 0xACU, 0x93U, 0x1BU, 0x95U, 0x8CU, 0xBCU, 0x6EU, 0xAEU, 0x14U, 0x9DU, 0x1CU
	};
	static const uint8_t expected_second[24U] =
	{
		0x6FU, 0xC1U, 0xE3U, 0x82U, 0xD0U, 0x12U, 0x1CU, 0x65U, 0x49U, 0xE5U, 0xDBU, 0x16U,
		0x01U, 0x6BU, 0x4DU, 0x29U, 0x10U, 0x4CU, 0x25U, 0x0FU, 0x48U, 0x79U, 0xF4U, 0x22U
	};
	skdp_record_state state = { 0 };
	skdp_network_packet packet = { 0 };
	uint8_t material[SKDP_CPRKEY_SIZE + SKDP_RECORD_NONCE_MATERIAL_SIZE] = { 0U };
	uint8_t msg[8U] = { 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U };
	uint8_t enc[sizeof(msg) + SKDP_MACTAG_SIZE] = { 0U };
	const char* diagnostic;

	for (size_t i = 0U; i < SKDP_CPRKEY_SIZE; ++i)
	{
		material[i] = (uint8_t)i;
	}

	material[SKDP_CPRKEY_SIZE] = 0xDEU;
	material[SKDP_CPRKEY_SIZE + 1U] = 0xADU;
	material[SKDP_CPRKEY_SIZE + 2U] = 0xBEU;
	material[SKDP_CPRKEY_SIZE + 3U] = 0xEFU;
	skdp_record_initialize(&state, material, true);

	packet.flag = skdp_flag_encrypted_message;
	packet.sequence = 2U;
	packet.utctime = 100U;
	packet.msglen = sizeof(enc);
	packet.pmessage = enc;
	diagnostic = NULL;

	if (skdp_record_transform(&state, &packet, enc, msg, sizeof(msg)) == false ||
		qsc_intutils_verify(enc, expected_first, sizeof(enc)) != 0)
	{
		diagnostic = "Initial AES-GCM record does not match the independent vector.";
	}
	else
	{
		packet.sequence = 4U;

		if (skdp_record_transform(&state, &packet, enc, msg, sizeof(msg)) == false ||
			qsc_intutils_verify(enc, expected_second, sizeof(enc)) != 0)
		{
			diagnostic = "Subsequent AES-GCM record does not match the independent vector.";
		}
		else if (skdp_record_transform(&state, &packet, enc, msg, sizeof(msg)) == true)
		{
			diagnostic = "Reusing an AES direction nonce was accepted.";
		}
	}

	skdp_record_dispose(&state);
	qsc_memutils_secure_erase(material, sizeof(material));

	return session_test_result("SKDP-02 independent AES-GCM record vectors", diagnostic);
}
#endif

/*! \brief Execute the focused session regression tests sequentially.
 * \return Zero when every test passes, otherwise one.
 */
int main(void)
{
	size_t passed;
	size_t expected;
	size_t failed;

	qsc_consoleutils_print_line("SKDP Hardened Session Regression Tests");
	qsc_consoleutils_print_line("Quantum Resistant Cryptographic Solutions Corporation");
	qsc_consoleutils_print_line(SKDP_CONFIG_STRING);
	qsc_consoleutils_print_line("");

	expected = 7U;
	passed = 0U;
	failed = 0U;

	if (session_test_credentials() != 0U)
	{
		++passed;
	}
	else
	{
		++failed;
	}

	if (session_test_transcript() != 0U)
	{
		++passed;
	}
	else
	{
		++failed;
	}

	if (session_test_token() != 0U)
	{
		++passed;
	}
	else
	{
		++failed;
	}

	if (session_test_traffic_binding() != 0U)
	{
		++passed;
	}
	else
	{
		++failed;
	}

	if (session_test_records() != 0U)
	{
		++passed;
	}
	else
	{
		++failed;
	}

	if (session_test_record_auth() != 0U)
	{
		++passed;
	}
	else
	{
		++failed;
	}

	if (session_test_sequence_limit() != 0U)
	{
		++passed;
	}
	else
	{
		++failed;
	}
#if !defined(SKDP_USE_RCS_ENCRYPTION)
	expected += 1U;

	if (session_test_aes_vectors() != 0U)
	{
		++passed;
	}
	else
	{
		++failed;
	}
#endif

	qsc_consoleutils_print_line("");

	qsc_consoleutils_print_safe("Summary: ");
	qsc_consoleutils_print_ulong((uint64_t)passed);
	qsc_consoleutils_print_safe("/");
	qsc_consoleutils_print_ulong((uint64_t)expected);
	qsc_consoleutils_print_line(" tests passed.");

	if (passed == expected && failed == 0U)
	{
		qsc_consoleutils_print_line("Summary: all session regression tests passed.");
	}
	else
	{
		qsc_consoleutils_print_line("Summary: one or more session regression tests failed.");
	}

	skdp_test_exit_wait();
	return passed == expected && failed == 0U ? 0 : 1;
}
