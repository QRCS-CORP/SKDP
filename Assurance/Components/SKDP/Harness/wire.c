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

/*! \file wire.c
 * \brief Check the public SKDP wire layouts for five handshake frames and two data sizes.
 * \details The fixtures use QRCS-SKDP-TS (5 December 2026), sections 5.7–5.8,
 * 6.2–6.9 and table 8.1. The timestamps are fixed codec inputs.
 * The separate serialization harness covers the connect request. This harness
 * treats token, ciphertext and tag bytes as opaque public data. It exercises
 * the packet codecs without authenticating records or establishing a session.
 */

#include "skdp.h"
#include "consoleutils.h"
#include "intutils.h"
#include "memutils.h"

_Static_assert(SKDP_HEADER_SIZE == 21U && SKDP_KID_SIZE == 16U && SKDP_CONFIG_SIZE == 26U, "Unexpected wire field sizes.");
_Static_assert(SKDP_MESSAGE_SIZE == 1024U, "Unexpected application data limit.");

#if defined(SKDP_PROTOCOL_SEC512)
_Static_assert(SKDP_STOK_SIZE == 64U && SKDP_MACTAG_SIZE == 64U, "Unexpected r06 token or tag width.");
_Static_assert(SKDP_CONNECT_RESPONSE_PACKET_SIZE == 127U && SKDP_MESSAGE_MAX == 1109U, "Unexpected r06 frame size.");
#elif defined(SKDP_USE_RCS_ENCRYPTION)
_Static_assert(SKDP_STOK_SIZE == 32U && SKDP_MACTAG_SIZE == 32U, "Unexpected r05 token or tag width.");
_Static_assert(SKDP_CONNECT_RESPONSE_PACKET_SIZE == 95U && SKDP_MESSAGE_MAX == 1077U, "Unexpected r05 frame size.");
#else
_Static_assert(SKDP_STOK_SIZE == 32U && SKDP_MACTAG_SIZE == 16U, "Unexpected r04 token or tag width.");
_Static_assert(SKDP_CONNECT_RESPONSE_PACKET_SIZE == 95U && SKDP_MESSAGE_MAX == 1061U, "Unexpected r04 frame size.");
#endif

_Static_assert(SKDP_DTK_SIZE == SKDP_STOK_SIZE && SKDP_STK_SIZE == SKDP_STOK_SIZE, "Unexpected exchange token width.");
_Static_assert(SKDP_STH_SIZE == SKDP_STOK_SIZE && SKDP_HASH_SIZE == SKDP_STOK_SIZE, "Unexpected establishment field width.");

/*! \brief Print one named result and any associated diagnostic.
 * \param name Borrowed, NUL-terminated test name.
 * \param diagnostic Borrowed failure message or NULL for success.
 * \return True if the named check succeeded.
 * \note The main thread serializes all console output.
 */
static bool wire_result(const char* name, const char* diagnostic)
{
	if (diagnostic == NULL)
	{
		qsc_consoleutils_print_safe("PASS: ");
		qsc_consoleutils_print_line(name);
	}
	else
	{
		qsc_consoleutils_print_safe("FAIL: ");
		qsc_consoleutils_print_line(name);
		qsc_consoleutils_print_line(diagnostic);
	}

	return diagnostic == NULL;
}

/*! \brief Supply a fixed little-endian UTC field and distinct opaque body and tag patterns.
 * \param frame Exclusive writable fixture of length bytes with flag, length and sequence set.
 * \param length Complete frame size, at least 21 plus SKDP_MACTAG_SIZE bytes.
 * \param seed Public pattern offset for this frame.
 * \note The caller owns the fixture. No data is retained or shared between calls.
 */
static void wire_fill_protected(uint8_t* frame, size_t length, uint8_t seed)
{
	static const uint8_t utc[8U] = { 0x89U, 0x67U, 0x45U, 0x23U, 0x01U, 0x00U, 0x00U, 0x00U };
	const size_t tag = length - SKDP_MACTAG_SIZE;

	qsc_memutils_copy(frame + 13U, utc, sizeof(utc));

	for (size_t i = 21U; i < tag; ++i)
	{
		frame[i] = (uint8_t)((seed + i) & 0xFFU);
	}

	for (size_t i = tag; i < length; ++i)
	{
		frame[i] = (uint8_t)((seed + 0x80U + i - tag) & 0xFFU);
	}
}

/*! \brief Decode one complete fixture into caller storage, reproduce it and clear the packet.
 * \param frame Borrowed input of length bytes including the 21-byte header.
 * \param length Complete frame size from 22 through SKDP_MESSAGE_MAX bytes.
 * \param flag Expected message type.
 * \param sequence Expected sequence number in host order.
 * \param utc Expected UTC seconds in host order.
 * \return NULL on success or a static diagnostic for the first failed check.
 * \note All packet storage is local and disjoint from the input. No shared mutable state.
 */
static const char* wire_check_frame(const uint8_t* frame, size_t length, skdp_flags flag, uint64_t sequence, uint64_t utc)
{
	skdp_network_packet packet = { 0 };
	uint8_t payload[SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE];
	uint8_t encoded[SKDP_MESSAGE_MAX];
	const char* diagnostic;

	diagnostic = NULL;

	if (frame == NULL || length <= 21U || length > sizeof(encoded))
	{
		diagnostic = "The fixture does not fit the frame buffer.";
	}
	else
	{
		const size_t body = length - 21U;

		qsc_memutils_set_value(payload, sizeof(payload), 0xA5U);
		qsc_memutils_set_value(encoded, sizeof(encoded), 0x5AU);
		packet.pmessage = payload;

		if (skdp_stream_to_packet(frame, length, &packet, body) == false)
		{
			diagnostic = "The decoder did not accept the complete frame at exact payload capacity.";
		}
		else if (packet.flag != (uint8_t)flag || packet.msglen != body)
		{
			diagnostic = "The decoded flag or payload length differs from the fixture.";
		}
		else if (packet.sequence != sequence || packet.utctime != utc)
		{
			diagnostic = "The decoded sequence or UTC field differs from the fixture.";
		}
		else if (packet.pmessage != payload || qsc_intutils_are_equal8(payload, frame + 21U, body) == false)
		{
			diagnostic = "The decoded payload or its storage location differs from the caller contract.";
		}
		else if (skdp_packet_to_stream(&packet, encoded) != length)
		{
			diagnostic = "The encoded frame length differs from the fixture.";
		}
		else if (qsc_intutils_are_equal8(encoded, frame, length) == false)
		{
			diagnostic = "The encoded bytes differ from the complete wire fixture.";
		}
		else
		{
			skdp_packet_clear(&packet);

			if (packet.flag != skdp_flag_none || packet.msglen != 0U || packet.sequence != 0U || packet.utctime != 0U ||
				packet.pmessage != payload || qsc_memutils_zeroed(payload, body) == false)
			{
				diagnostic = "Packet clear did not reset metadata and payload while retaining caller storage.";
			}
		}
	}

	return diagnostic;
}

/*! \brief Check the server identity, padded profile and public token at offsets 21, 37 and 63.
 * \return True on exact profile and connect response layout agreement.
 * \note The main thread owns the local response fixture.
 */
static bool wire_connect_response_test(void)
{
	static const uint8_t server[16U] =
	{
		0x41U, 0x42U, 0x43U, 0x44U, 0x51U, 0x52U, 0x53U, 0x54U,
		0x55U, 0x56U, 0x57U, 0x58U, 0x00U, 0x00U, 0x00U, 0x00U
	};
#if defined(SKDP_PROTOCOL_SEC512)
	static const uint8_t profile[] = "r06-skdp-rcs512-keccak512";
	uint8_t frame[127U] = { 0x02U, 0x6AU };
#elif defined(SKDP_USE_RCS_ENCRYPTION)
	static const uint8_t profile[] = "r05-skdp-rcs256-keccak256";
	uint8_t frame[95U] = { 0x02U, 0x4AU };
#else
	static const uint8_t profile[] = "r04-skdp-aes256-keccak256";
	uint8_t frame[95U] = { 0x02U, 0x4AU };
#endif
	const char* diagnostic;

	_Static_assert(sizeof(profile) == 26U, "The wire identifier includes its final zero.");
	_Static_assert(sizeof(frame) - 63U == SKDP_STOK_SIZE, "Unexpected connect response token size.");

	qsc_memutils_copy(frame + 21U, server, sizeof(server));
	qsc_memutils_copy(frame + 37U, profile, sizeof(profile));

	for (size_t i = 63U; i < sizeof(frame); ++i)
	{
		frame[i] = (uint8_t)(0x80U + i);
	}

	if (qsc_intutils_are_equal8((const uint8_t*)SKDP_CONFIG_STRING, profile, sizeof(profile)) == false)
	{
		diagnostic = "The compiled wire profile differs from the server response profile.";
	}
	else
	{
		diagnostic = wire_check_frame(frame, sizeof(frame), skdp_flag_connect_response, 0U, 0U);
	}

	return wire_result("SKDP AT-15 connect response layout", diagnostic);
}

/*! \brief Check the client exchange token and tag layout at sequence one.
 * \return True on exact frame agreement and successful packet cleanup.
 * \note The main thread owns this local fixture.
 */
static bool wire_exchange_request_test(void)
{
	uint8_t frame[SKDP_EXCHANGE_REQUEST_PACKET_SIZE] = { 0x05U, SKDP_STOK_SIZE + SKDP_MACTAG_SIZE, 0U, 0U, 0U, 0x01U };
	const char* diagnostic;

	wire_fill_protected(frame, sizeof(frame), 0x10U);
	diagnostic = wire_check_frame(frame, sizeof(frame), skdp_flag_exchange_request, 1U, 0x0000000123456789ULL);

	return wire_result("SKDP AT-15 exchange request layout", diagnostic);
}

/*! \brief Check the server exchange token and tag layout at sequence one.
 * \return True on exact frame agreement and successful packet cleanup.
 * \note The main thread owns this local fixture.
 */
static bool wire_exchange_response_test(void)
{
	uint8_t frame[SKDP_EXCHANGE_RESPONSE_PACKET_SIZE] = { 0x06U, SKDP_STOK_SIZE + SKDP_MACTAG_SIZE, 0U, 0U, 0U, 0x01U };
	const char* diagnostic;

	wire_fill_protected(frame, sizeof(frame), 0x20U);
	diagnostic = wire_check_frame(frame, sizeof(frame), skdp_flag_exchange_response, 1U, 0x0000000123456789ULL);

	return wire_result("SKDP AT-15 exchange response layout", diagnostic);
}

/*! \brief Check the client challenge and tag layout at sequence two.
 * \return True on exact frame agreement and successful packet cleanup.
 * \note The main thread owns this local fixture.
 */
static bool wire_establish_request_test(void)
{
	uint8_t frame[SKDP_ESTABLISH_REQUEST_PACKET_SIZE] = { 0x07U, SKDP_STOK_SIZE + SKDP_MACTAG_SIZE, 0U, 0U, 0U, 0x02U };
	const char* diagnostic;

	wire_fill_protected(frame, sizeof(frame), 0x30U);
	diagnostic = wire_check_frame(frame, sizeof(frame), skdp_flag_establish_request, 2U, 0x0000000123456789ULL);

	return wire_result("SKDP AT-15 establish request layout", diagnostic);
}

/*! \brief Check the server challenge digest and tag layout at sequence two.
 * \return True on exact frame agreement and successful packet cleanup.
 * \note The main thread owns this local fixture.
 */
static bool wire_establish_response_test(void)
{
	uint8_t frame[SKDP_ESTABLISH_RESPONSE_PACKET_SIZE] = { 0x08U, SKDP_STOK_SIZE + SKDP_MACTAG_SIZE, 0U, 0U, 0U, 0x02U };
	const char* diagnostic;

	wire_fill_protected(frame, sizeof(frame), 0x40U);
	diagnostic = wire_check_frame(frame, sizeof(frame), skdp_flag_establish_response, 2U, 0x0000000123456789ULL);

	return wire_result("SKDP AT-15 establish response layout", diagnostic);
}

/*! \brief Check the tag-only payload of an empty application record at sequence four.
 * \return True on exact frame agreement and successful packet cleanup.
 * \note The main thread owns this local fixture.
 */
static bool wire_empty_data_test(void)
{
	uint8_t frame[21U + SKDP_MACTAG_SIZE] = { 0x04U, SKDP_MACTAG_SIZE, 0U, 0U, 0U, 0x04U };
	const char* diagnostic;

	wire_fill_protected(frame, sizeof(frame), 0x50U);
	diagnostic = wire_check_frame(frame, sizeof(frame), skdp_flag_encrypted_message, 4U, 0x0000000123456789ULL);

	return wire_result("SKDP AT-01 empty data frame layout", diagnostic);
}

/*! \brief Check 1024 opaque data bytes plus a tag and a multibyte sequence.
 * \details The length field starts with the tag width and 0x04 for 1024 bytes.
 * \return True on exact frame agreement and successful packet cleanup.
 * \note The main thread owns this local fixture.
 */
static bool wire_maximum_data_test(void)
{
	uint8_t frame[SKDP_MESSAGE_MAX] = { 0x04U, SKDP_MACTAG_SIZE, 0x04U, 0U, 0U, 0x03U, 0x02U, 0x01U };
	const char* diagnostic;

	wire_fill_protected(frame, sizeof(frame), 0x60U);
	diagnostic = wire_check_frame(frame, sizeof(frame), skdp_flag_encrypted_message, 0x010203U, 0x0000000123456789ULL);

	return wire_result("SKDP AT-01 maximum data frame layout", diagnostic);
}

/*! \brief Invoke the seven wire checks in order for the selected public profile.
 * \return Zero if every named check passes, otherwise one.
 * \note Single-threaded, noninteractive test entry point.
 */
int main(void)
{
	uint32_t passed;

	passed = 0U;
	qsc_consoleutils_print_line("SKDP public wire layout checks");
	qsc_consoleutils_print_safe("Wire profile: ");
	qsc_consoleutils_print_line(SKDP_CONFIG_STRING);

	if (wire_connect_response_test())
	{
		++passed;
	}

	if (wire_exchange_request_test())
	{
		++passed;
	}

	if (wire_exchange_response_test())
	{
		++passed;
	}

	if (wire_establish_request_test())
	{
		++passed;
	}

	if (wire_establish_response_test())
	{
		++passed;
	}

	if (wire_empty_data_test())
	{
		++passed;
	}

	if (wire_maximum_data_test())
	{
		++passed;
	}

	qsc_consoleutils_print_safe("Summary: ");
	qsc_consoleutils_print_uint(passed);
	qsc_consoleutils_print_line("/7 passed");

	return passed == 7U ? 0 : 1;
}
