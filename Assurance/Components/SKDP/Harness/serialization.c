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

/*! \file serialization.c
 * \brief Check the public SKDP credential codecs and a complete connect request.
 * \details The fixtures use the December 2026 QRCS-SKDP-TS byte layouts.
 * All identities, key bytes and public token bytes are synthetic. The checks
 * perform no key derivation, authentication, storage or socket operations.
 */

#include "skdp.h"
#include "consoleutils.h"
#include "intutils.h"
#include "memutils.h"

_Static_assert(SKDP_KID_SIZE == 16U && SKDP_EXP_SIZE == 8U, "Credential field sizes differ from the specification.");
_Static_assert(SKDP_HEADER_SIZE == 21U && SKDP_CONFIG_SIZE == 26U, "Connect field sizes differ from the specification.");

/*! \brief Report one named result for the selected wire profile.
 * \param name Borrowed, NUL-terminated test name.
 * \param diagnostic Borrowed, NUL-terminated failure description or NULL on success.
 * \return True if the test succeeded, otherwise false.
 * \note The main thread writes each verdict sequentially.
 */
static bool serialization_result(const char* name, const char* diagnostic)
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

/*! \brief Decode and reproduce a canonical master credential.
 * \return True only if the identity, key, expiration and complete encoding match.
 * \note The main thread owns the local buffers. The input is a public fixture.
 */
static bool serialization_master_test(void)
{
	static const uint8_t fixture[] =
	{
		0xC1U, 0xC2U, 0xC3U, 0xC4U, 0x00U, 0x00U, 0x00U, 0x00U,
		0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
		0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U,
		0x18U, 0x19U, 0x1AU, 0x1BU, 0x1CU, 0x1DU, 0x1EU, 0x1FU,
		0x20U, 0x21U, 0x22U, 0x23U, 0x24U, 0x25U, 0x26U, 0x27U,
		0x28U, 0x29U, 0x2AU, 0x2BU, 0x2CU, 0x2DU, 0x2EU, 0x2FU,
#if defined(SKDP_PROTOCOL_SEC512)
		0x30U, 0x31U, 0x32U, 0x33U, 0x34U, 0x35U, 0x36U, 0x37U,
		0x38U, 0x39U, 0x3AU, 0x3BU, 0x3CU, 0x3DU, 0x3EU, 0x3FU,
		0x40U, 0x41U, 0x42U, 0x43U, 0x44U, 0x45U, 0x46U, 0x47U,
		0x48U, 0x49U, 0x4AU, 0x4BU, 0x4CU, 0x4DU, 0x4EU, 0x4FU,
#endif
		0x89U, 0x67U, 0x45U, 0x23U, 0x01U, 0x00U, 0x00U, 0x00U
	};
	skdp_master_key key = { 0 };
	uint8_t encoded[sizeof(fixture)];
	const char* diagnostic;

	_Static_assert(sizeof(fixture) == SKDP_MSTKEY_ENCODED_SIZE, "Master credential size mismatch.");
	_Static_assert(sizeof(key.mdk) == sizeof(fixture) - 24U, "Master key width mismatch.");

	diagnostic = NULL;
	qsc_memutils_set_value(encoded, sizeof(encoded), 0xEEU);
	skdp_deserialize_master_key(&key, fixture);
	skdp_serialize_master_key(encoded, &key);

	if (qsc_intutils_verify(key.kid, fixture, 16U) != 0)
	{
		diagnostic = "Master identity differs from the first 16 bytes.";
	}
	else if (qsc_intutils_verify(key.mdk, fixture + 16U, sizeof(key.mdk)) != 0)
	{
		diagnostic = "Master key bytes differ from the credential body.";
	}
	else if (key.expiration != 0x0000000123456789ULL)
	{
		diagnostic = "Master expiration differs from the little-endian field.";
	}
	else if (qsc_intutils_verify(encoded, fixture, sizeof(fixture)) != 0)
	{
		diagnostic = "Master credential did not reserialize byte for byte.";
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(encoded, sizeof(encoded));

	return serialization_result("SKDP AT-13 master credential codec", diagnostic);
}

/*! \brief Decode and reproduce a canonical server credential.
 * \return True only if the identity, key, expiration and complete encoding match.
 * \note The main thread owns the local buffers. The input is a public fixture.
 */
static bool serialization_server_test(void)
{
	static const uint8_t fixture[] =
	{
		0xC1U, 0xC2U, 0xC3U, 0xC4U, 0xC5U, 0xC6U, 0xC7U, 0xC8U,
		0xC9U, 0xCAU, 0xCBU, 0xCCU, 0x00U, 0x00U, 0x00U, 0x00U,
		0x50U, 0x51U, 0x52U, 0x53U, 0x54U, 0x55U, 0x56U, 0x57U,
		0x58U, 0x59U, 0x5AU, 0x5BU, 0x5CU, 0x5DU, 0x5EU, 0x5FU,
		0x60U, 0x61U, 0x62U, 0x63U, 0x64U, 0x65U, 0x66U, 0x67U,
		0x68U, 0x69U, 0x6AU, 0x6BU, 0x6CU, 0x6DU, 0x6EU, 0x6FU,
#if defined(SKDP_PROTOCOL_SEC512)
		0x70U, 0x71U, 0x72U, 0x73U, 0x74U, 0x75U, 0x76U, 0x77U,
		0x78U, 0x79U, 0x7AU, 0x7BU, 0x7CU, 0x7DU, 0x7EU, 0x7FU,
		0x80U, 0x81U, 0x82U, 0x83U, 0x84U, 0x85U, 0x86U, 0x87U,
		0x88U, 0x89U, 0x8AU, 0x8BU, 0x8CU, 0x8DU, 0x8EU, 0x8FU,
#endif
		0x89U, 0x67U, 0x45U, 0x23U, 0x01U, 0x00U, 0x00U, 0x00U
	};
	skdp_server_key key = { 0 };
	uint8_t encoded[sizeof(fixture)];
	const char* diagnostic;

	_Static_assert(sizeof(fixture) == SKDP_SRVKEY_ENCODED_SIZE, "Server credential size mismatch.");
	_Static_assert(sizeof(key.sdk) == sizeof(fixture) - 24U, "Server key width mismatch.");

	diagnostic = NULL;
	qsc_memutils_set_value(encoded, sizeof(encoded), 0xEEU);
	skdp_deserialize_server_key(&key, fixture);
	skdp_serialize_server_key(encoded, &key);

	if (qsc_intutils_verify(key.kid, fixture, 16U) != 0)
	{
		diagnostic = "Server identity differs from the first 16 bytes.";
	}
	else if (qsc_intutils_verify(key.sdk, fixture + 16U, sizeof(key.sdk)) != 0)
	{
		diagnostic = "Server key bytes differ from the credential body.";
	}
	else if (key.expiration != 0x0000000123456789ULL)
	{
		diagnostic = "Server expiration differs from the little-endian field.";
	}
	else if (qsc_intutils_verify(encoded, fixture, sizeof(fixture)) != 0)
	{
		diagnostic = "Server credential did not reserialize byte for byte.";
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(encoded, sizeof(encoded));

	return serialization_result("SKDP AT-13 server credential codec", diagnostic);
}

/*! \brief Decode and reproduce a canonical device credential.
 * \return True only if the identity, key, expiration and complete encoding match.
 * \note The main thread owns the local buffers. The input is a public fixture.
 */
static bool serialization_device_test(void)
{
	static const uint8_t fixture[] =
	{
		0xC1U, 0xC2U, 0xC3U, 0xC4U, 0xC5U, 0xC6U, 0xC7U, 0xC8U,
		0xC9U, 0xCAU, 0xCBU, 0xCCU, 0xCDU, 0xCEU, 0xCFU, 0xD0U,
		0x90U, 0x91U, 0x92U, 0x93U, 0x94U, 0x95U, 0x96U, 0x97U,
		0x98U, 0x99U, 0x9AU, 0x9BU, 0x9CU, 0x9DU, 0x9EU, 0x9FU,
		0xA0U, 0xA1U, 0xA2U, 0xA3U, 0xA4U, 0xA5U, 0xA6U, 0xA7U,
		0xA8U, 0xA9U, 0xAAU, 0xABU, 0xACU, 0xADU, 0xAEU, 0xAFU,
#if defined(SKDP_PROTOCOL_SEC512)
		0xB0U, 0xB1U, 0xB2U, 0xB3U, 0xB4U, 0xB5U, 0xB6U, 0xB7U,
		0xB8U, 0xB9U, 0xBAU, 0xBBU, 0xBCU, 0xBDU, 0xBEU, 0xBFU,
		0xC0U, 0xC1U, 0xC2U, 0xC3U, 0xC4U, 0xC5U, 0xC6U, 0xC7U,
		0xC8U, 0xC9U, 0xCAU, 0xCBU, 0xCCU, 0xCDU, 0xCEU, 0xCFU,
#endif
		0x89U, 0x67U, 0x45U, 0x23U, 0x01U, 0x00U, 0x00U, 0x00U
	};
	skdp_device_key key = { 0 };
	uint8_t encoded[sizeof(fixture)];
	const char* diagnostic;

	_Static_assert(sizeof(fixture) == SKDP_DEVKEY_ENCODED_SIZE, "Device credential size mismatch.");
	_Static_assert(sizeof(key.ddk) == sizeof(fixture) - 24U, "Device key width mismatch.");

	diagnostic = NULL;
	qsc_memutils_set_value(encoded, sizeof(encoded), 0xEEU);
	skdp_deserialize_device_key(&key, fixture);
	skdp_serialize_device_key(encoded, &key);

	if (qsc_intutils_verify(key.kid, fixture, 16U) != 0)
	{
		diagnostic = "Device identity differs from the first 16 bytes.";
	}
	else if (qsc_intutils_verify(key.ddk, fixture + 16U, sizeof(key.ddk)) != 0)
	{
		diagnostic = "Device key bytes differ from the credential body.";
	}
	else if (key.expiration != 0x0000000123456789ULL)
	{
		diagnostic = "Device expiration differs from the little-endian field.";
	}
	else if (qsc_intutils_verify(encoded, fixture, sizeof(fixture)) != 0)
	{
		diagnostic = "Device credential did not reserialize byte for byte.";
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(encoded, sizeof(encoded));

	return serialization_result("SKDP AT-13 device credential codec", diagnostic);
}

/*! \brief Decode and reproduce a specification-derived connect request.
 * \details The header starts with flag 1 and a little-endian payload length.
 * Sequence and UTC are zero. The 16-byte device identity begins at offset 21,
 * the padded wire label at 37 and the 32- or 64-byte public token at 63.
 * \return True on exact field, payload, output length and byte agreement.
 * \note The main thread owns separate input, decoded payload and output buffers.
 */
static bool serialization_connect_test(void)
{
	static const uint8_t kid[16U] =
	{
		0xC1U, 0xC2U, 0xC3U, 0xC4U, 0xC5U, 0xC6U, 0xC7U, 0xC8U,
		0xC9U, 0xCAU, 0xCBU, 0xCCU, 0xCDU, 0xCEU, 0xCFU, 0xD0U
	};
#if defined(SKDP_PROTOCOL_SEC512)
	static const uint8_t profile[] = "r06-skdp-rcs512-keccak512";
	uint8_t fixture[127U] = { 0x01U, 0x6AU };
#elif defined(SKDP_USE_RCS_ENCRYPTION)
	static const uint8_t profile[] = "r05-skdp-rcs256-keccak256";
	uint8_t fixture[95U] = { 0x01U, 0x4AU };
#else
	static const uint8_t profile[] = "r04-skdp-aes256-keccak256";
	uint8_t fixture[95U] = { 0x01U, 0x4AU };
#endif
	skdp_network_packet packet = { 0 };
	uint8_t payload[sizeof(fixture) - 21U];
	uint8_t encoded[sizeof(fixture)];
	const char* diagnostic;

	_Static_assert(sizeof(profile) == 26U, "The wire label must include its final zero.");
	_Static_assert(sizeof(fixture) == SKDP_CONNECT_REQUEST_PACKET_SIZE, "Connect request size mismatch.");
	_Static_assert(sizeof(fixture) - 63U == SKDP_STOK_SIZE, "Public token size mismatch.");

	diagnostic = NULL;
	qsc_memutils_copy(fixture + 21U, kid, sizeof(kid));
	qsc_memutils_copy(fixture + 37U, profile, sizeof(profile));

	for (size_t i = 63U; i < sizeof(fixture); ++i)
	{
		fixture[i] = (uint8_t)(0x40U + i);
	}

	qsc_memutils_set_value(payload, sizeof(payload), 0xEEU);
	qsc_memutils_set_value(encoded, sizeof(encoded), 0xEEU);
	packet.pmessage = payload;

	if (qsc_intutils_verify((const uint8_t*)SKDP_CONFIG_STRING, profile, sizeof(profile)) != 0)
	{
		diagnostic = "The compiled wire identifier differs from the specified profile.";
	}
	else if (skdp_stream_to_packet(fixture, sizeof(fixture), &packet, sizeof(payload)) == false)
	{
		diagnostic = "The complete connect request did not decode.";
	}
	else if (packet.flag != skdp_flag_connect_request || packet.msglen != sizeof(payload) ||
		packet.sequence != 0U || packet.utctime != 0U)
	{
		diagnostic = "The decoded connect header differs from the canonical fields.";
	}
	else if (packet.pmessage != payload || qsc_intutils_verify(payload, fixture + 21U, sizeof(payload)) != 0)
	{
		diagnostic = "The caller-owned connect payload differs from the wire fixture.";
	}
	else if (skdp_packet_to_stream(&packet, encoded) != sizeof(fixture))
	{
		diagnostic = "The serialized connect request has the wrong length.";
	}
	else if (qsc_intutils_verify(encoded, fixture, sizeof(fixture)) != 0)
	{
		diagnostic = "The serialized connect request differs from the complete wire fixture.";
	}

	return serialization_result("SKDP AT-15 connect request codec", diagnostic);
}

/*! \brief Run the four public serialization checks without interactive input.
 * \return Zero when all four checks pass, otherwise one.
 * \note Invoke once on the main thread for a single compiled profile.
 */
int main(void)
{
	uint32_t passed;

	passed = 0U;
	qsc_consoleutils_print_line("SKDP public serialization checks");
	qsc_consoleutils_print_safe("Wire profile: ");
	qsc_consoleutils_print_line(SKDP_CONFIG_STRING);

	if (serialization_master_test())
	{
		++passed;
	}

	if (serialization_server_test())
	{
		++passed;
	}

	if (serialization_device_test())
	{
		++passed;
	}

	if (serialization_connect_test())
	{
		++passed;
	}

	qsc_consoleutils_print_safe("Summary: ");
	qsc_consoleutils_print_uint(passed);
	qsc_consoleutils_print_line("/4 passed");

	return passed == 4U ? 0 : 1;
}
