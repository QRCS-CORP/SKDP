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
 * \details Callers own all buffers, keep inputs stable and grant exclusive
 * access to outputs for each call. Required pointers must be non-null.
 * Debug builds can assert on a null argument before the runtime checks.
 */

#include "skdp.h"
#include "skdpplatform.h"
#include "intutils.h"
#include "memutils.h"

#if defined(SKDP_USE_RCS_ENCRYPTION)
#	if defined(SKDP_PROTOCOL_SEC512)
/*! \brief Fixed-width r06 wire identifier for RCS-512. */
const char SKDP_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r06-skdp-rcs512-keccak512";
/*! \brief r03 credential derivation label retained for RCS-512. */
const char SKDP_CREDENTIAL_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r03-skdp-rcs512-keccak512";
#	else
/*! \brief Fixed-width r05 wire identifier for RCS-256. */
const char SKDP_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r05-skdp-rcs256-keccak256";
/*! \brief r02 credential derivation label retained for RCS-256. */
const char SKDP_CREDENTIAL_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r02-skdp-rcs256-keccak256";
#	endif
#else
/*! \brief Fixed-width r04 wire identifier for AES-256-GCM. */
const char SKDP_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r04-skdp-aes256-keccak256";
/*! \brief r01 credential derivation label retained for AES-256-GCM. */
const char SKDP_CREDENTIAL_CONFIG_STRING[SKDP_CONFIG_SIZE] = "r01-skdp-aes256-keccak256";
#endif

/*! \brief Read-only descriptions indexed by the native error code. */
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

/*! \brief Read the device identity, derivation key and little-endian expiry.
 * \param dkey Exclusive output for one device credential, disjoint from input.
 * \param input Borrowed SKDP_DEVKEY_ENCODED_SIZE bytes in the selected profile.
 * \note The caller checks size and authenticity. No validation status is returned.
 */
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

/*! \brief Encode the device identity, derivation key and little-endian expiry.
 * \param output Exclusive SKDP_DEVKEY_ENCODED_SIZE-byte buffer disjoint from dkey.
 * \param dkey Borrowed device credential.
 * \note The caller checks capacity and protects the unencrypted output.
 */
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

/*! \brief Read the master identity, derivation key and little-endian expiry.
 * \param mkey Exclusive output for one master credential, disjoint from input.
 * \param input Borrowed SKDP_MSTKEY_ENCODED_SIZE bytes in the selected profile.
 * \note The caller checks size and authenticity. No validation status is returned.
 */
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

/*! \brief Encode the master identity, derivation key and little-endian expiry.
 * \param output Exclusive SKDP_MSTKEY_ENCODED_SIZE-byte buffer disjoint from mkey.
 * \param mkey Borrowed master credential.
 * \note The caller checks capacity and protects the unencrypted output.
 */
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

/*! \brief Read the server identity, derivation key and little-endian expiry.
 * \param skey Exclusive output for one server credential, disjoint from input.
 * \param input Borrowed SKDP_SRVKEY_ENCODED_SIZE bytes in the selected profile.
 * \note The caller checks size and authenticity. No validation status is returned.
 */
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

/*! \brief Encode the server identity, derivation key and little-endian expiry.
 * \param output Exclusive SKDP_SRVKEY_ENCODED_SIZE-byte buffer disjoint from skey.
 * \param skey Borrowed server credential.
 * \note The caller checks capacity and protects the unencrypted output.
 */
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

/*! \brief Generate a master credential using platform entropy and UTC.
 * \param mkey Exclusive output for one master credential, disjoint from kid.
 * \param kid Borrowed SKDP_KID_SIZE bytes. Only the master prefix is copied.
 * \return True on success. Invalid input, unavailable time, expiry overflow
 * or entropy failure returns false and erases any supplied destination.
 */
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

/*! \brief Derive the server credential for the first 12 identity bytes.
 * \param skey Exclusive server output disjoint from both inputs.
 * \param mkey Borrowed master credential supplying the prefix and expiry.
 * \param kid Borrowed SKDP_KID_SIZE bytes with the matching master prefix.
 * \note The output inherits the parent expiry. A missing input, prefix
 * mismatch, unavailable UTC or expired parent clears any supplied output.
 */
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

/*! \brief Derive a device credential for the full 16-byte identity.
 * \param dkey Exclusive device output disjoint from both inputs.
 * \param skey Borrowed server credential supplying the prefix and expiry.
 * \param kid Borrowed SKDP_KID_SIZE bytes with the matching server prefix.
 * \note The output inherits the parent expiry. A missing input, prefix
 * mismatch, unavailable UTC or expired parent clears any supplied output.
 */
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

/*! \brief Look up a local error description by table index.
 * \param error Native error code, including skdp_error_none.
 * \return Shared read-only string with static lifetime, or NULL outside the table.
 */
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

/*! \brief Map a received error byte to a nonzero local error.
 * \param message One byte from an error payload.
 * \return The defined nonzero error or skdp_error_general_failure for zero
 * or an unknown value. The mapping uses no mutable state.
 */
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

/*! \brief Reset packet metadata while retaining the caller's payload pointer.
 * \param packet Exclusively owned packet with a validated writable payload span.
 * \note Erasure requires a non-null payload and a length from one through
 * SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE. The caller verifies actual capacity.
 */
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

/*! \brief Decode only the first SKDP_HEADER_SIZE bytes into packet metadata.
 * \param header Borrowed bytes disjoint from packet.
 * \param headerlen Available input bytes.
 * \param packet Exclusive caller-owned output. The payload pointer is preserved.
 * \return True for a complete header. A short header or null pointer returns false
 * without changing the packet. The caller validates the decoded fields.
 */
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

/*! \brief Encode the flag and little-endian length, sequence and UTC fields.
 * \param packet Borrowed packet metadata. The payload is unused.
 * \param header Exclusive output of at least SKDP_HEADER_SIZE bytes, disjoint
 * from packet. The caller verifies capacity before this call.
 */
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

/*! \brief Stamp a packet with the platform UTC reading.
 * \param packet Exclusive caller-owned packet. Only utctime changes.
 * \note An unavailable clock produces zero.
 */
void skdp_packet_set_utc_time(skdp_network_packet* packet)
{
	SKDP_ASSERT(packet != NULL);

	if (packet != NULL)
	{
		packet->utctime = skdp_platform_utc_seconds();
	}
}

/*! \brief Compare local UTC with the inclusive packet time window.
 * \param packet Borrowed packet with a stable UTC field.
 * \return True if local time lies within SKDP_PACKET_TIME_THRESHOLD seconds
 * of the stamp. Invalid input, unavailable UTC or an unrepresentable window
 * returns false.
 */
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

/*! \brief Write one header followed by the declared payload.
 * \param packet Borrowed packet with msglen readable bytes for a nonempty payload.
 * \param pstream Exclusive output of at least SKDP_HEADER_SIZE + msglen bytes,
 * disjoint from the packet and its payload. The caller verifies capacity.
 * \return Bytes written, or zero for a missing required pointer or an oversized payload.
 */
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

/*! \brief Decode one complete frame into separate caller-owned storage.
 * \param pstream Borrowed frame disjoint from both outputs.
 * \param streamlen Total input bytes, including the header.
 * \param packet Exclusive output with writable pmessage for a nonempty payload.
 * \param message_capacity Available payload bytes at pmessage.
 * \return True for an exact frame of permitted size that fits the destination.
 * On failure, reset any supplied metadata and preserve the payload pointer and bytes.
 */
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
