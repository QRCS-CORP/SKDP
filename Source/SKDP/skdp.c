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

/*! \file skdp.c
 * \brief Native SKDP core implementation.
 */

#include "skdp.h"
#include "skdpplatform.h"
#include "intutils.h"
#include "memutils.h"

#if defined(SKDP_USE_RCS_ENCRYPTION)
#	if defined(SKDP_PROTOCOL_SEC512)
const char SKDP_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r06-skdp-rcs512-keccak512";
const char SKDP_CREDENTIAL_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r03-skdp-rcs512-keccak512";
#	else
const char SKDP_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r05-skdp-rcs256-keccak256";
const char SKDP_CREDENTIAL_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r02-skdp-rcs256-keccak256";
#	endif
#else
const char SKDP_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r04-skdp-aes256-keccak256";
const char SKDP_CREDENTIAL_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r01-skdp-aes256-keccak256";
#endif

const char SKDP_ERROR_STRINGS[SKDP_ERROR_STRING_DEPTH][SKDP_ERROR_STRING_WIDTH] =
{
	"No error was detected.",
	"The cipher authentication has failed.",
	"The kex authentication has failed.",
	"The keep alive check failed.",
	"The communications channel has failed.",
	"The device could not make a connnection to the remote host.",
	"The transmission failed at the kex establish phase.",
	"The input is invalid.",
	"The keep alive has expired with no response.",
	"The key-id is not recognized.",
	"The random generator experienced a failure.",
	"The receiver failed at the network layer.",
	"The transmitter failed at the network layer.",
	"The protocol version is unknown.",
	"The packet was received out of sequence.",
	"The packet valid-time was exceeded",
	"A general failure occurred",
};

void skdp_deserialize_device_key(skdp_device_key* dkey, const uint8_t input[SKDP_DEVKEY_ENCODED_SIZE])
{
	SKDP_ASSERT(dkey != NULL);
	SKDP_ASSERT(input != NULL);

	size_t pos;

	if (dkey != NULL && input != NULL)
	{
		qsc_memutils_copy(dkey->kid, input, SKDP_KID_SIZE);
		pos = SKDP_KID_SIZE;
		qsc_memutils_copy(dkey->ddk, input + pos, SKDP_DDK_SIZE);
		pos += SKDP_DDK_SIZE;
		dkey->expiration = qsc_intutils_le8to64(input + pos);
	}
}

void skdp_serialize_device_key(uint8_t output[SKDP_DEVKEY_ENCODED_SIZE], const skdp_device_key* dkey)
{
	SKDP_ASSERT(output != NULL);
	SKDP_ASSERT(dkey != NULL);

	size_t pos;

	if (output != NULL && dkey != NULL)
	{
		qsc_memutils_copy(output, dkey->kid, SKDP_KID_SIZE);
		pos = SKDP_KID_SIZE;
		qsc_memutils_copy(output + pos, dkey->ddk, SKDP_DDK_SIZE);
		pos += SKDP_DDK_SIZE;
		qsc_intutils_le64to8(output + pos, dkey->expiration);
	}
}

void skdp_deserialize_master_key(skdp_master_key* mkey, const uint8_t input[SKDP_MSTKEY_ENCODED_SIZE])
{
	SKDP_ASSERT(mkey != NULL);
	SKDP_ASSERT(input != NULL);

	size_t pos;

	if (mkey != NULL && input != NULL)
	{
		qsc_memutils_copy(mkey->kid, input, SKDP_KID_SIZE);
		pos = SKDP_KID_SIZE;
		qsc_memutils_copy(mkey->mdk, input + pos, SKDP_MDK_SIZE);
		pos += SKDP_MDK_SIZE;
		mkey->expiration = qsc_intutils_le8to64(input + pos);
	}
}

void skdp_serialize_master_key(uint8_t output[SKDP_MSTKEY_ENCODED_SIZE], const skdp_master_key* mkey)
{
	SKDP_ASSERT(output != NULL);
	SKDP_ASSERT(mkey != NULL);

	size_t pos;

	if (output != NULL && mkey != NULL)
	{
		qsc_memutils_copy(output, mkey->kid, SKDP_KID_SIZE);
		pos = SKDP_KID_SIZE;
		qsc_memutils_copy(output + pos, mkey->mdk, SKDP_MDK_SIZE);
		pos += SKDP_MDK_SIZE;
		qsc_intutils_le64to8(output + pos, mkey->expiration);
	}
}

void skdp_deserialize_server_key(skdp_server_key* skey, const uint8_t input[SKDP_SRVKEY_ENCODED_SIZE])
{
	SKDP_ASSERT(skey != NULL);
	SKDP_ASSERT(input != NULL);

	size_t pos;

	if (skey != NULL && input != NULL)
	{
		qsc_memutils_copy(skey->kid, input, SKDP_KID_SIZE);
		pos = SKDP_KID_SIZE;
		qsc_memutils_copy(skey->sdk, input + pos, SKDP_SDK_SIZE);
		pos += SKDP_SDK_SIZE;
		skey->expiration = qsc_intutils_le8to64(input + pos);
	}
}

void skdp_serialize_server_key(uint8_t output[SKDP_SRVKEY_ENCODED_SIZE], const skdp_server_key* skey)
{
	SKDP_ASSERT(output != NULL);
	SKDP_ASSERT(skey != NULL);

	size_t pos;

	if (output != NULL && skey != NULL)
	{
		qsc_memutils_copy(output, skey->kid, SKDP_KID_SIZE);
		pos = SKDP_KID_SIZE;
		qsc_memutils_copy(output + pos, skey->sdk, SKDP_SDK_SIZE);
		pos += SKDP_SDK_SIZE;
		qsc_intutils_le64to8(output + pos, skey->expiration);
	}
}

bool skdp_generate_master_key(skdp_master_key* mkey, const uint8_t kid[SKDP_KID_SIZE])
{
	SKDP_ASSERT(mkey != NULL);
	SKDP_ASSERT(kid != NULL);

	uint8_t rnd[SKDP_MDK_SIZE] = { 0U };
	uint64_t now;
	bool res;

	res = false;

	if (mkey != NULL && kid != NULL)
	{
		now = skdp_platform_utc_seconds();
		res = (now != 0U && now <= UINT64_MAX - SKDP_KEY_DURATION_SECONDS && skdp_platform_entropy(rnd, sizeof(rnd)) == true);

		if (res == true)
		{
			qsc_memutils_copy(mkey->mdk, rnd, SKDP_MDK_SIZE);
			qsc_memutils_clear(mkey->kid, SKDP_KID_SIZE);
			qsc_memutils_copy(mkey->kid, kid, SKDP_MID_SIZE);
			mkey->expiration = now + SKDP_KEY_DURATION_SECONDS;
		}
	}

	if (res == false && mkey != NULL)
	{
		qsc_memutils_secure_erase(mkey, sizeof(*mkey));
	}

	qsc_memutils_secure_erase(rnd, sizeof(rnd));

	return res;
}

void skdp_generate_server_key(skdp_server_key* skey, const skdp_master_key* mkey, const uint8_t kid[SKDP_KID_SIZE])
{
	SKDP_ASSERT(skey != NULL);
	SKDP_ASSERT(kid != NULL);
	SKDP_ASSERT(mkey != NULL);

	uint8_t kbuf[QSC_KECCAK_STATE_BYTE_SIZE] = { 0U };
	qsc_keccak_state kctx = { 0 };
	uint64_t now;

	now = skdp_platform_utc_seconds();

	if (skey != NULL && kid != NULL && mkey != NULL &&
		qsc_intutils_are_equal8(mkey->kid, kid, SKDP_MID_SIZE) == true &&
		now != 0U && mkey->expiration > now)
	{
		qsc_cshake_initialize(&kctx, SKDP_PERMUTATION_RATE, mkey->mdk, SKDP_MDK_SIZE, (const uint8_t*)SKDP_CREDENTIAL_CONFIG_STRING, SKDP_CONFIG_SIZE, kid, SKDP_MID_SIZE + SKDP_SID_SIZE);
		qsc_cshake_squeezeblocks(&kctx, SKDP_PERMUTATION_RATE, kbuf, 1U);
		qsc_memutils_copy(skey->sdk, kbuf, SKDP_SDK_SIZE);
		qsc_memutils_clear(skey->kid, SKDP_KID_SIZE);
		qsc_memutils_copy(skey->kid, kid, SKDP_MID_SIZE + SKDP_SID_SIZE);
		skey->expiration = mkey->expiration;
		qsc_memutils_secure_erase(&kctx, sizeof(qsc_keccak_state));
	}
	else if (skey != NULL)
	{
		qsc_memutils_secure_erase(skey, sizeof(*skey));
	}

	qsc_memutils_secure_erase(kbuf, sizeof(kbuf));
}

void skdp_generate_device_key(skdp_device_key* dkey, const skdp_server_key* skey, const uint8_t kid[SKDP_KID_SIZE])
{
	SKDP_ASSERT(dkey != NULL);
	SKDP_ASSERT(skey != NULL);
	SKDP_ASSERT(kid != NULL);

	uint8_t kbuf[QSC_KECCAK_STATE_BYTE_SIZE] = { 0U };
	qsc_keccak_state kctx = { 0 };
	uint64_t now;

	now = skdp_platform_utc_seconds();

	if (dkey != NULL && skey != NULL && kid != NULL &&
		qsc_intutils_are_equal8(skey->kid, kid, SKDP_MID_SIZE + SKDP_SID_SIZE) == true &&
		now != 0U && skey->expiration > now)
	{
		qsc_cshake_initialize(&kctx, SKDP_PERMUTATION_RATE, skey->sdk, SKDP_SDK_SIZE, (const uint8_t*)SKDP_CREDENTIAL_CONFIG_STRING, SKDP_CONFIG_SIZE, kid, SKDP_KID_SIZE);
		qsc_cshake_squeezeblocks(&kctx, SKDP_PERMUTATION_RATE, kbuf, 1U);
		qsc_memutils_copy(dkey->ddk, kbuf, SKDP_DDK_SIZE);
		qsc_memutils_clear(dkey->kid, SKDP_KID_SIZE);
		qsc_memutils_copy(dkey->kid, kid, SKDP_KID_SIZE);
		dkey->expiration = skey->expiration;
		qsc_memutils_secure_erase(&kctx, sizeof(qsc_keccak_state));
	}
	else if (dkey != NULL)
	{
		qsc_memutils_secure_erase(dkey, sizeof(*dkey));
	}

	qsc_memutils_secure_erase(kbuf, sizeof(kbuf));
}

const char* skdp_error_to_string(skdp_errors error)
{
	const char* dsc;

	dsc = NULL;

	if ((uint32_t)error < SKDP_ERROR_STRING_DEPTH)
	{
		dsc = SKDP_ERROR_STRINGS[(size_t)error];
	}

	return dsc;
}

skdp_errors skdp_message_to_error(uint8_t message)
{
	skdp_errors err;

	err = (skdp_errors)message;

	if (err == skdp_error_none || err > skdp_error_general_failure)
	{
		err = skdp_error_general_failure;
	}
	
	return err;
}

void skdp_packet_clear(skdp_network_packet* packet)
{
	SKDP_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		if (packet->pmessage != NULL && packet->msglen != 0U && packet->msglen <= SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE)
		{
			qsc_memutils_secure_erase(packet->pmessage, packet->msglen);
		}

		packet->flag = (uint8_t)skdp_flag_none;
		packet->msglen = 0U;
		packet->sequence = 0U;
		packet->utctime = 0U;
	}
}

bool skdp_packet_header_deserialize(const uint8_t* header, size_t headerlen, skdp_network_packet* packet)
{
	SKDP_ASSERT(header != NULL);
	SKDP_ASSERT(packet != NULL);

	bool res;

	res = false;

	if (header != NULL && packet != NULL && headerlen >= SKDP_HEADER_SIZE)
	{
		packet->flag = header[0U];
		packet->msglen = qsc_intutils_le8to32(header + sizeof(uint8_t));
		packet->sequence = qsc_intutils_le8to64(header + sizeof(uint8_t) + sizeof(uint32_t));
		packet->utctime = qsc_intutils_le8to64(header + sizeof(uint8_t) + sizeof(uint32_t) + sizeof(uint64_t));
		res = true;
	}

	return res;
}

void skdp_packet_header_serialize(const skdp_network_packet* packet, uint8_t* header)
{
	SKDP_ASSERT(packet != NULL);
	SKDP_ASSERT(header != NULL);

	if (packet != NULL && header != NULL)
	{
		header[0U] = packet->flag;
		qsc_intutils_le32to8(header + sizeof(uint8_t), packet->msglen);
		qsc_intutils_le64to8(header + sizeof(uint8_t) + sizeof(uint32_t), packet->sequence);
		qsc_intutils_le64to8(header + sizeof(uint8_t) + sizeof(uint32_t) + sizeof(uint64_t), packet->utctime);
	}
}

void skdp_packet_set_utc_time(skdp_network_packet* packet)
{
	SKDP_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		packet->utctime = skdp_platform_utc_seconds();
	}
}

bool skdp_packet_time_valid(const skdp_network_packet* packet)
{
	SKDP_ASSERT(packet != NULL);

	uint64_t ltime;
	bool res;

	res = false;

	if (packet != NULL)
	{
		ltime = skdp_platform_utc_seconds();

		/* two-way variance to account for differences in system clocks */
		if (ltime > 0U && ltime < UINT64_MAX &&
			UINT64_MAX - packet->utctime >= SKDP_PACKET_TIME_THRESHOLD &&
			packet->utctime >= SKDP_PACKET_TIME_THRESHOLD)
		{
			res = (ltime >= packet->utctime - SKDP_PACKET_TIME_THRESHOLD && ltime <= packet->utctime + SKDP_PACKET_TIME_THRESHOLD);
		}
	}

	return res;
}

size_t skdp_packet_to_stream(const skdp_network_packet* packet, uint8_t* pstream)
{
	SKDP_ASSERT(packet != NULL);
	SKDP_ASSERT(pstream != NULL);

	size_t res;

	res = 0U;

	if (packet != NULL && pstream != NULL && packet->msglen <= SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE &&
		(packet->msglen == 0U || packet->pmessage != NULL))
	{
		skdp_packet_header_serialize(packet, pstream);

		if (packet->msglen != 0U)
		{
			qsc_memutils_copy(pstream + SKDP_HEADER_SIZE, packet->pmessage, packet->msglen);
		}

		res = SKDP_HEADER_SIZE + packet->msglen;
	}

	return res;
}

bool skdp_stream_to_packet(const uint8_t* pstream, size_t streamlen, skdp_network_packet* packet, size_t message_capacity)
{
	SKDP_ASSERT(packet != NULL);
	SKDP_ASSERT(pstream != NULL);

	bool res;

	res = false;

	if (packet != NULL)
	{
		packet->flag = skdp_flag_none;
		packet->msglen = 0U;
		packet->sequence = 0U;
		packet->utctime = 0U;

		if (pstream != NULL && streamlen >= SKDP_HEADER_SIZE)
		{
			skdp_network_packet temp = { 0 };

			if (skdp_packet_header_deserialize(pstream, streamlen, &temp) == true &&
				temp.msglen == streamlen - SKDP_HEADER_SIZE &&
				temp.msglen <= message_capacity && temp.msglen <= SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE &&
				(temp.msglen == 0U || packet->pmessage != NULL))
			{
				if (temp.msglen != 0U)
				{
					qsc_memutils_copy(packet->pmessage, pstream + SKDP_HEADER_SIZE, temp.msglen);
				}

				temp.pmessage = packet->pmessage;
				*packet = temp;
				res = true;
			}
		}
	}

	return res;
}
