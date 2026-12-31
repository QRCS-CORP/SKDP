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

/*! \file residual.c
 * \brief Offline SKDP endpoint and codec postconditions for the three public profiles.
 * \details All credentials, clock readings, provider results and application bytes are
 * disposable test fixtures. The only peer is a test worker in this process, connected
 * by unnamed pipes. No network peer, host parameters or persistent input are used.
 * GNU link-time doubles apply only to this executable. Never link them into a product.
 *
 * Each RESULT compares two complete, ordered vectors. Error numbers are skdp_errors,
 * counts are bytes or calls as labeled and predicates are 1 for true and 0 for false.
 * A reset endpoint has no credential, traffic state, sequence or establishment flag.
 * A clean exchange also released both pipes. A successful setup step earns no verdict.
 */

#include "skdpinternal.h"
#include "skdpplatform.h"
#include "acp.h"
#include "consoleutils.h"
#include "intutils.h"
#include "memutils.h"
#include "stringutils.h"
#include "timestamp.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

/*! \brief Maximum formatted case vector length in bytes, including the terminator. */
#define RESIDUAL_VECTOR_SIZE 384U

/*! \brief Fixed UTC epoch for synthetic unexpired credentials and fresh packets. */
#define RESIDUAL_UTC 1900000000ULL

/*! \brief One endpoint's test-only clock and deterministic input source. */
typedef struct residual_provider
{
	uint64_t utc;			/*!< Simulated UTC seconds, zero for an unavailable clock. */
	size_t requests;		/*!< Number of entropy requests made by this endpoint. */
	size_t fail_at;			/*!< One-based request to refuse, or zero for normal generation. */
	size_t refused;			/*!< Requested byte count at the simulated provider failure. */
	uint8_t seed;			/*!< Public byte pattern distinct for the two roles. */
} residual_provider;

/*! \brief Isolated provider state for the calling thread, reset before each exchange. */
static _Thread_local residual_provider residual_source;

/*! \brief Supply deterministic fixture bytes or report the specified provider failure.
 * \param output Borrowed output with length writable bytes.
 * \param length Number of requested bytes.
 * \return True for a complete fixture, false on a refused request or invalid argument.
 * \note Test link replacement for qsc_acp_generate. Each thread owns its own schedule.
 */
bool __wrap_qsc_acp_generate(uint8_t* output, size_t length)
{
	bool filled;

	filled = false;

	if (output != NULL && length != 0U)
	{
		++residual_source.requests;

		if (residual_source.requests == residual_source.fail_at)
		{
			residual_source.refused = length;
			qsc_memutils_set_value(output, length, 0xAEU);
		}
		else
		{
			for (size_t i = 0U; i < length; ++i)
			{
				output[i] = (uint8_t)(residual_source.seed + 17U * residual_source.requests + i);
			}

			filled = true;
		}
	}

	return filled;
}

/*! \brief Supply the calling endpoint's test clock in place of the QSC UTC provider.
 * \return Thread-local epoch seconds or the scripted clock failure value.
 */
uint64_t __wrap_qsc_timestamp_epochtime_seconds(void)
{
	return residual_source.utc;
}

/*! \brief Print one expected and observed result with a unique manifest ID.
 * \param id Borrowed NUL-terminated property identifier.
 * \param expected Borrowed NUL-terminated reference vector.
 * \param observed Borrowed RESIDUAL_VECTOR_SIZE-byte formatted result.
 * \param count Return value from snprintf for observed.
 * \return One only for a complete, exact match. Formatting failure gives no credit.
 * \note Only the main thread reports observations, after all endpoint activity stops.
 */
static size_t residual_result(const char* id, const char* expected, const char* observed, int count)
{
	const bool valid = count > 0 && (size_t)count < RESIDUAL_VECTOR_SIZE;
	const bool passed = valid && qsc_stringutils_strings_equal(expected, observed);

	qsc_consoleutils_print_safe("RESULT ");
	qsc_consoleutils_print_safe(id);
	qsc_consoleutils_print_safe(passed ? " PASS expected=" : " FAIL expected=");
	qsc_consoleutils_print_safe(expected);
	qsc_consoleutils_print_safe(" observed=");
	qsc_consoleutils_print_line(valid ? observed : "format_error:1");

	return passed ? 1U : 0U;
}

/*! \brief Check one rejected frame using a nonzero destination and metadata.
 * \param frame Borrowed frame of length readable bytes.
 * \param length Number of input bytes available.
 * \param capacity Caller-advertised payload capacity, at most SKDP_MESSAGE_MAX bytes.
 * \param resets Exclusive count of rejections with the pointer preserved and metadata reset.
 * \param intact Exclusive count of destinations preserved across their entire backing storage.
 * \return The actual decoder decision. A true return is unexpected in this test.
 * \note Each call owns its buffers and uses a separate, bounded source.
 */
static bool residual_decode(const uint8_t* frame, size_t length, size_t capacity, size_t* resets, size_t* intact)
{
	skdp_network_packet packet = { 0 };
	uint8_t data[SKDP_MESSAGE_MAX + 2U];
	uint8_t before[sizeof(data)];
	bool accepted;

	qsc_memutils_set_value(data, sizeof(data), 0x95U);
	qsc_memutils_copy(before, data, sizeof(data));
	packet.pmessage = data + 1U;
	packet.flag = skdp_flag_encrypted_message;
	packet.msglen = 1U;
	packet.sequence = 6U;
	packet.utctime = RESIDUAL_UTC;
	accepted = skdp_stream_to_packet(frame, length, &packet, capacity);

	if (!accepted && packet.pmessage == data + 1U && packet.flag == skdp_flag_none &&
		packet.msglen == 0U && packet.sequence == 0U && packet.utctime == 0U)
	{
		++(*resets);
	}

	if (qsc_intutils_are_equal8(data, before, sizeof(data)))
	{
		++(*intact);
	}

	return accepted;
}

/*! \brief AT-02 checks truncated payload, trailing byte, short capacity and excess protocol length.
 * \return One only for four false decoder results with cleared metadata and unmodified storage.
 * \note Both the oversized fixture and the backing output have space for the extra byte.
 */
static size_t residual_frame_test(void)
{
	const size_t body = SKDP_MESSAGE_SIZE + SKDP_MACTAG_SIZE;
	uint8_t frame[SKDP_MESSAGE_MAX + 1U] = { 0U };
	char vector[RESIDUAL_VECTOR_SIZE];
	size_t resets;
	size_t intact;
	bool truncated;
	bool trailing;
	bool shortbuf;
	bool oversized;
	int count;

	resets = 0U;
	intact = 0U;
	frame[0U] = skdp_flag_encrypted_message;
	qsc_intutils_le32to8(frame + 1U, (uint32_t)body);
	qsc_intutils_le64to8(frame + 5U, 4U);
	qsc_intutils_le64to8(frame + 13U, RESIDUAL_UTC);
	truncated = residual_decode(frame, SKDP_MESSAGE_MAX - 1U, body, &resets, &intact);
	trailing = residual_decode(frame, sizeof(frame), body + 1U, &resets, &intact);
	shortbuf = residual_decode(frame, SKDP_MESSAGE_MAX, body - 1U, &resets, &intact);
	qsc_intutils_le32to8(frame + 1U, (uint32_t)(body + 1U));
	oversized = residual_decode(frame, sizeof(frame), body + 1U, &resets, &intact);

	count = snprintf(vector, sizeof(vector), "truncated:%d,trailing:%d,short_buffer:%d,oversized:%d,resets:%zu,intact:%zu",
		truncated, trailing, shortbuf, oversized, resets, intact);

	return residual_result("AT-02", "truncated:0,trailing:0,short_buffer:0,oversized:0,resets:4,intact:4", vector, count);
}

/*! \brief A single fixed endpoint fixture with no external input or configurable transport. */
typedef struct residual_endpoint
{
	int input;					/*!< Borrowed read descriptor retained through worker join. */
	int output;					/*!< Write descriptor closed by its owning thread to signal EOF. */
	size_t reads;				/*!< Complete callback reads, counting the header and body separately. */
	size_t writes;				/*!< Complete frame writes to the private pipe. */
	bool wrong_phase;			/*!< Supply an unexpected first phase to the server reader. */
	bool lapse;					/*!< Advance only the server clock before the exchange request. */
	bool blank_confirmation;	/*!< Supply the client's fixed invalid confirmation body fixture. */
	bool fixture_used;			/*!< True when the selected local input condition took effect. */
	bool closed;				/*!< True after successful closure of the owned write end. */
} residual_endpoint;

/*! \brief Per-exchange state and independently observable verdicts. */
typedef struct residual_pair
{
	residual_endpoint client;		/*!< Main thread pipe state. */
	residual_endpoint server;		/*!< Worker pipe state, inspected only after join. */
	skdp_client_state device;		/*!< Client session, exclusively accessed by the main thread. */
	skdp_server_state listener;		/*!< Server session, transferred to the worker until join. */
	const char* profile;			/*!< Optional borrowed SKDP_CONFIG_SIZE-byte server profile override. */
	skdp_errors client_error;		/*!< Raw client exchange result. */
	skdp_errors server_error;		/*!< Raw server exchange result. */
	bool expired;					/*!< Use a device credential expiring at the test epoch. */
	bool deny_clock;				/*!< Make UTC unavailable during client setup. */
	size_t deny_entropy;			/*!< Client entropy request to decline, or zero. */
	bool client_reset;				/*!< Complete client state was cleared before explicit close. */
	bool server_reset;				/*!< Complete server state was cleared before explicit close. */
	bool server_complete;			/*!< Server returned with established state and counters at three. */
	skdp_errors release_error;		/*!< Client record result after a refused confirmation. */
	size_t release_length;			/*!< Caller-visible plaintext length after confirmation failure. */
	bool untouched;					/*!< Caller-owned output remained unchanged on channel rejection. */
	bool clean;						/*!< Both roles disposed and all four pipe ends released. */
} residual_pair;

/*! \brief Read exactly one private pipe field for an endpoint.
 * \param context Borrowed residual_endpoint owned by this thread.
 * \param output Writable storage for length bytes, borrowed for this call.
 * \param length Required header or payload length.
 * \return True for complete delivery, false for premature EOF or an I/O error.
 * \note Fixed test inputs apply only to the expected phase and exact field width.
 */
static bool residual_read(void* context, uint8_t* output, size_t length)
{
	residual_endpoint* endpoint = (residual_endpoint*)context;
	size_t offset;

	offset = 0U;

	while (offset < length)
	{
		const ssize_t got = read(endpoint->input, output + offset, length - offset);

		if (got > 0)
		{
			offset += (size_t)got;
		}
		else if (got == 0 || errno != EINTR)
		{
			break;
		}
	}

	if (offset == length)
	{
		++endpoint->reads;

		if (endpoint->wrong_phase && endpoint->reads == 1U && length == SKDP_HEADER_SIZE)
		{
			output[0U] = skdp_flag_connect_response;
			endpoint->fixture_used = true;
		}
		else if (endpoint->lapse && endpoint->reads == 3U && length == SKDP_HEADER_SIZE)
		{
			residual_source.utc += SKDP_PACKET_TIME_THRESHOLD + 1U;
			endpoint->fixture_used = true;
		}
		else if (endpoint->blank_confirmation && endpoint->reads == 6U && length == SKDP_ESTABLISH_RESPONSE_MESSAGE_SIZE)
		{
			/* A complete, unverified fixture must reach the client's confirmation check. */
			qsc_memutils_clear(output, length);
			endpoint->fixture_used = true;
		}
	}

	return offset == length;
}

/*! \brief Submit one complete exchange frame to the private pipe.
 * \param context Borrowed residual_endpoint owned by the calling thread.
 * \param input Borrowed length-byte serialized frame.
 * \param length Frame size, bounded below the POSIX atomic pipe limit.
 * \return True only when the entire frame was written.
 * \note Both read ends remain open until the worker joins. No descriptor is shared for writing.
 */
static bool residual_write(void* context, const uint8_t* input, size_t length)
{
	residual_endpoint* endpoint = (residual_endpoint*)context;
	ssize_t written;

	do
	{
		written = write(endpoint->output, input, length);
	}
	while (written < 0 && errno == EINTR);

	if (written > 0 && (size_t)written == length)
	{
		++endpoint->writes;
	}

	return written > 0 && (size_t)written == length;
}

/*! \brief Run the server exchange on the harness's sole test worker.
 * \param argument Borrowed residual_pair valid through join. Only server fields are used.
 * \return NULL. The caller retrieves the server verdict through the joined fixture.
 * \note This worker has its own clock, entropy source and session. It closes the response pipe on exit.
 */
static void* residual_server(void* argument)
{
	residual_pair* pair = (residual_pair*)argument;
	const skdp_exchange_io io = { &pair->server, residual_read, residual_write, NULL, pair->profile };

	residual_source.utc = RESIDUAL_UTC;
	residual_source.seed = 0x61U;
	pair->server_error = skdp_server_exchange_io(&pair->listener, &io);
	pair->server.closed = close(pair->server.output) == 0;

	return NULL;
}

/*! \brief Initialize a synthetic server credential with a fixed lifetime.
 * \param key Exclusive output for one synthetic credential. The owner erases it after use.
 * \note No shared state. Only the public 12-byte hierarchy prefix is populated.
 */
static void residual_key(skdp_server_key* key)
{
	qsc_memutils_clear(key, sizeof(*key));
	qsc_memutils_set_value(key->kid, SKDP_MID_SIZE + SKDP_SID_SIZE, 0x29U);
	qsc_memutils_set_value(key->sdk, sizeof(key->sdk), 0xD3U);
	key->expiration = RESIDUAL_UTC + 3600U;
}

/*! \brief Perform only the exchange steps needed for the requested endpoint observation.
 * \param pair Exclusively owned zero-initialized fixture with selected input conditions.
 * \note The caller observes the returned fields. A pipe or worker setup failure leaves clean false.
 * A failed join terminates this process before it can reuse storage still owned by the worker.
 */
static void residual_exchange(residual_pair* pair)
{
	const skdp_exchange_io io = { &pair->client, residual_read, residual_write, NULL, SKDP_CONFIG_STRING };
	skdp_server_key key = { 0 };
	skdp_device_key device = { 0 };
	uint8_t kid[SKDP_KID_SIZE] = { 0U };
	int requests[2];
	int responses[2];
	pthread_t worker;

	qsc_memutils_clear(&residual_source, sizeof(residual_source));
	residual_source.utc = RESIDUAL_UTC;
	residual_source.seed = 0x12U;
	residual_key(&key);
	qsc_memutils_copy(kid, key.kid, sizeof(kid));
	kid[SKDP_KID_SIZE - 1U] = 0x03U;
	skdp_generate_device_key(&device, &key, kid);

	if (device.expiration == key.expiration && pipe(requests) == 0)
	{
		if (pipe(responses) == 0)
		{
			if (pair->expired)
			{
				device.expiration = RESIDUAL_UTC;
			}

			skdp_client_initialize(&pair->device, &device);
			skdp_server_initialize(&pair->listener, &key);
			pair->client.input = responses[0];
			pair->client.output = requests[1];
			pair->server.input = requests[0];
			pair->server.output = responses[1];

			if (pair->profile == NULL)
			{
				pair->profile = SKDP_CONFIG_STRING;
			}

			if (pthread_create(&worker, NULL, residual_server, pair) == 0)
			{
				bool released;

				residual_source.fail_at = pair->deny_entropy;

				if (pair->deny_clock)
				{
					residual_source.utc = 0U;
				}

				pair->client_error = skdp_client_exchange_io(&pair->device, &io);
				pair->client.closed = close(pair->client.output) == 0;

				if (pthread_join(worker, NULL) != 0)
				{
					qsc_consoleutils_print_line("Endpoint fixture failed to join the private worker.");
					exit(EXIT_FAILURE);
				}

				released = close(requests[0]) == 0;
				released = close(responses[0]) == 0 && released;
				pair->client_reset = qsc_memutils_zeroed(&pair->device, sizeof(pair->device));
				pair->server_reset = qsc_memutils_zeroed(&pair->listener, sizeof(pair->listener));
				pair->server_complete = pair->listener.exflag == skdp_flag_session_established &&
					pair->listener.txseq == 3U && pair->listener.rxseq == 3U;

				if (pair->client.blank_confirmation && pair->client_reset)
				{
					skdp_network_packet packet = { 0 };
					uint8_t body[SKDP_MACTAG_SIZE + 1U] = { 0U };
					uint8_t output = 0xD7U;

					packet.flag = skdp_flag_encrypted_message;
					packet.sequence = 1U;
					packet.utctime = RESIDUAL_UTC;
					packet.msglen = sizeof(body);
					packet.pmessage = body;
					pair->release_length = 1U;
					pair->release_error = skdp_client_decrypt_packet(&pair->device, &packet, &output, sizeof(output), &pair->release_length);
					pair->untouched = output == 0xD7U;
				}

				skdp_client_connection_close(&pair->device, NULL, skdp_error_none);
				skdp_server_connection_close(&pair->listener, NULL, skdp_error_none);
				pair->clean = released && pair->client.closed && pair->server.closed &&
					qsc_memutils_zeroed(&pair->device, sizeof(pair->device)) &&
					qsc_memutils_zeroed(&pair->listener, sizeof(pair->listener));
			}
			else
			{
				(void)close(requests[0]);
				(void)close(requests[1]);
				(void)close(responses[0]);
				(void)close(responses[1]);
				skdp_client_connection_close(&pair->device, NULL, skdp_error_none);
				skdp_server_connection_close(&pair->listener, NULL, skdp_error_none);
			}
		}
		else
		{
			(void)close(requests[0]);
			(void)close(requests[1]);
		}
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(&device, sizeof(device));
}

/*! \brief AT-03 checks device expiry and an unauthenticated final confirmation.
 * \return One for invalid input at expiry, cipher rejection on confirmation, no client
 * plaintext and complete cleanup. The server finishes its write before client verification.
 * \note The two local fixtures have separate lifetimes and no application traffic.
 */
static size_t residual_confirmation_test(void)
{
	residual_pair expired = { 0 };
	residual_pair confirmation = { 0 };
	char vector[RESIDUAL_VECTOR_SIZE];
	int count;

	expired.expired = true;
	residual_exchange(&expired);
	confirmation.client.blank_confirmation = true;
	residual_exchange(&confirmation);

	count = snprintf(vector, sizeof(vector),
		"expired_client:%u,expired_server:%u,writes:%zu,expired_reset:%d,confirmation:%u,body:%d,client_reset:%d,"
		"server:%u,server_complete:%d,channel:%u,plaintext:%zu,untouched:%d,clean:%d",
		(unsigned int)expired.client_error, (unsigned int)expired.server_error, expired.client.writes,
		expired.client_reset && expired.server_reset, (unsigned int)confirmation.client_error,
		confirmation.client.fixture_used, confirmation.client_reset, (unsigned int)confirmation.server_error,
		confirmation.server_complete, (unsigned int)confirmation.release_error, confirmation.release_length,
		confirmation.untouched, expired.clean && confirmation.clean);

	return residual_result("AT-03",
		"expired_client:7,expired_server:11,writes:0,expired_reset:1,confirmation:1,body:1,client_reset:1,"
		"server:0,server_complete:1,channel:4,plaintext:0,untouched:1,clean:1", vector, count);
}

/*! \brief AT-04 supplies a response flag when the server expects a connection request.
 * \return One only for invalid input after the header alone, no reply, EOF at the client and reset endpoints.
 * \note The fixture owns its two endpoints and discards all pipe data at close.
 */
static size_t residual_phase_test(void)
{
	residual_pair pair = { 0 };
	char vector[RESIDUAL_VECTOR_SIZE];
	int count;

	pair.server.wrong_phase = true;
	residual_exchange(&pair);
	count = snprintf(vector, sizeof(vector), "phase:%d,server:%u,reads:%zu,replies:%zu,client:%u,server_reset:%d,client_reset:%d,clean:%d",
		pair.server.fixture_used, (unsigned int)pair.server_error, pair.server.reads, pair.server.writes,
		(unsigned int)pair.client_error, pair.server_reset, pair.client_reset, pair.clean);

	return residual_result("AT-04", "phase:1,server:7,reads:1,replies:0,client:11,server_reset:1,client_reset:1,clean:1", vector, count);
}

/*! \brief AT-05 advances the server clock by the permitted tolerance plus one second during exchange.
 * \return One for an expired exchange request after a complete hello pair and full rejection cleanup.
 * \note The server consumes the original request once. The clock change is private to that worker.
 */
static size_t residual_freshness_test(void)
{
	residual_pair pair = { 0 };
	char vector[RESIDUAL_VECTOR_SIZE];
	int count;

	pair.server.lapse = true;
	residual_exchange(&pair);
	count = snprintf(vector, sizeof(vector), "late:%d,server:%u,reads:%zu,replies:%zu,client:%u,server_reset:%d,client_reset:%d,clean:%d",
		pair.server.fixture_used, (unsigned int)pair.server_error, pair.server.reads, pair.server.writes,
		(unsigned int)pair.client_error, pair.server_reset, pair.client_reset, pair.clean);

	return residual_result("AT-05", "late:1,server:15,reads:4,replies:1,client:11,server_reset:1,client_reset:1,clean:1", vector, count);
}

/*! \brief AT-06 assigns the server a different public profile label at the identity check.
 * \return One on server profile rejection, no response, client EOF and both state resets.
 * \note This tests the compiled profile field comparison. It uses no second binary or private profile.
 */
static size_t residual_profile_test(void)
{
	residual_pair pair = { 0 };
	char vector[RESIDUAL_VECTOR_SIZE];
	int count;

#if defined(SKDP_PROTOCOL_SEC512)
	pair.profile = "r04-skdp-aes256-keccak256";
#elif defined(SKDP_USE_RCS_ENCRYPTION)
	pair.profile = "r06-skdp-rcs512-keccak512";
#else
	pair.profile = "r05-skdp-rcs256-keccak256";
#endif
	residual_exchange(&pair);
	count = snprintf(vector, sizeof(vector), "alternate:%.3s,server:%u,reads:%zu,replies:%zu,client:%u,server_reset:%d,client_reset:%d,clean:%d",
		pair.profile, (unsigned int)pair.server_error, pair.server.reads, pair.server.writes,
		(unsigned int)pair.client_error, pair.server_reset, pair.client_reset, pair.clean);

#if defined(SKDP_PROTOCOL_SEC512)
	return residual_result("AT-06", "alternate:r04,server:13,reads:2,replies:0,client:11,server_reset:1,client_reset:1,clean:1", vector, count);
#elif defined(SKDP_USE_RCS_ENCRYPTION)
	return residual_result("AT-06", "alternate:r06,server:13,reads:2,replies:0,client:11,server_reset:1,client_reset:1,clean:1", vector, count);
#else
	return residual_result("AT-06", "alternate:r05,server:13,reads:2,replies:0,client:11,server_reset:1,client_reset:1,clean:1", vector, count);
#endif
}

/*! \brief AT-07 compares two isolated in-memory receive contexts using a synthetic record.
 * \return One for rejection and output erasure in the unrelated context, correct delivery in the
 * intended context and unchanged sender counters through both receives.
 * \note Only the main thread owns these disposable states. No network session or stored data is used.
 */
static size_t residual_isolation_test(void)
{
	skdp_client_state sender = { 0 };
	skdp_server_state intended = { 0 };
	skdp_server_state separate = { 0 };
	skdp_network_packet packet = { 0 };
	uint8_t first[SKDP_DTK_SIZE] = { 0x37U };
	uint8_t second[SKDP_DTK_SIZE] = { 0x86U };
	uint8_t server[SKDP_STK_SIZE] = { 0xD1U };
	uint8_t transcript[SKDP_STH_SIZE] = { 0xC4U };
	const uint8_t message[] = { 0x53U, 0x4BU, 0x44U, 0x50U, 0x07U };
	uint8_t payload[sizeof(message) + SKDP_MACTAG_SIZE] = { 0U };
	uint8_t output[sizeof(message)] = { 0U };
	char vector[RESIDUAL_VECTOR_SIZE];
	skdp_errors sent;
	skdp_errors other;
	skdp_errors accepted;
	size_t length;
	size_t released;
	bool erased;
	bool retired;
	bool good;
	bool clean;
	int count;

	residual_source.utc = RESIDUAL_UTC;
	skdp_traffic_initialize(&sender.txcpr, &sender.rxcpr, first, server, transcript, true);
	skdp_traffic_initialize(&intended.txcpr, &intended.rxcpr, first, server, transcript, false);
	skdp_traffic_initialize(&separate.txcpr, &separate.rxcpr, second, server, transcript, false);
	sender.exflag = skdp_flag_session_established;
	sender.txseq = 3U;
	sender.rxseq = 3U;
	intended.exflag = skdp_flag_session_established;
	intended.txseq = 3U;
	intended.rxseq = 3U;
	separate.exflag = skdp_flag_session_established;
	separate.txseq = 3U;
	separate.rxseq = 3U;
	packet.pmessage = payload;
	sent = skdp_client_encrypt_packet(&sender, message, sizeof(message), &packet);
	released = sizeof(output);
	qsc_memutils_set_value(output, sizeof(output), 0xDEU);
	other = skdp_server_decrypt_packet(&separate, &packet, output, sizeof(output), &released);
	erased = qsc_memutils_zeroed(output, sizeof(output));
	retired = separate.exflag == skdp_flag_none && separate.rxseq == 3U && separate.txseq == 3U &&
		qsc_memutils_zeroed(&separate.rxcpr, sizeof(separate.rxcpr)) && qsc_memutils_zeroed(&separate.txcpr, sizeof(separate.txcpr));
	length = 0U;
	accepted = skdp_server_decrypt_packet(&intended, &packet, output, sizeof(output), &length);
	good = length == sizeof(message) && qsc_intutils_are_equal8(output, message, sizeof(message)) &&
		intended.exflag == skdp_flag_session_established && intended.rxseq == 4U && intended.txseq == 3U &&
		sender.exflag == skdp_flag_session_established && sender.txseq == 4U && sender.rxseq == 3U;

	skdp_client_connection_close(&sender, NULL, skdp_error_none);
	skdp_server_connection_close(&intended, NULL, skdp_error_none);
	skdp_server_connection_close(&separate, NULL, skdp_error_none);
	clean = qsc_memutils_zeroed(&sender, sizeof(sender)) && qsc_memutils_zeroed(&intended, sizeof(intended)) &&
		qsc_memutils_zeroed(&separate, sizeof(separate));
	qsc_memutils_secure_erase(first, sizeof(first));
	qsc_memutils_secure_erase(second, sizeof(second));
	qsc_memutils_secure_erase(server, sizeof(server));
	qsc_memutils_secure_erase(transcript, sizeof(transcript));
	qsc_memutils_secure_erase(output, sizeof(output));
	count = snprintf(vector, sizeof(vector),
		"sender:%u,other:%u,released:%zu,erased:%d,retired:%d,intended:%u,bytes:%zu,isolated:%d,clean:%d",
		(unsigned int)sent, (unsigned int)other, released, erased, retired, (unsigned int)accepted, length, good, clean);

	return residual_result("AT-07", "sender:0,other:1,released:0,erased:1,retired:1,intended:0,bytes:5,isolated:1,clean:1", vector, count);
}

#if !defined(SKDP_USE_RCS_ENCRYPTION)
/*! \brief Main-thread-only state for the shared blocking I/O contract on r04. */
typedef struct residual_transfer
{
	int descriptor;									/*!< Pipe descriptor identifying this fixture only. */
	uint8_t input[SKDP_CONNECT_REQUEST_PACKET_SIZE];	/*!< Synthetic request bytes. */
	uint8_t output[SKDP_CONNECT_RESPONSE_PACKET_SIZE];	/*!< Bounded response collection. */
	size_t available;								/*!< Bytes available before EOF or disconnect. */
	size_t received;								/*!< Bytes delivered to the receiver. */
	size_t sent;									/*!< Bytes collected from the sender. */
	size_t interruptions;							/*!< Scripted retryable interruptions observed. */
	size_t short_reads;								/*!< Partial positive receive results supplied. */
	size_t short_writes;							/*!< Partial positive send results supplied. */
	bool disconnect;								/*!< Use a disconnection error in place of EOF. */
	bool refuse_write;								/*!< Report an unavailable writer after the first fragment. */
	bool stopped;									/*!< The requested terminal transport event occurred. */
	bool reset;										/*!< Full server state was reset by the exchange driver. */
	bool closed;									/*!< Both underlying pipe descriptors were released. */
	skdp_errors error;								/*!< Result from the public server's exchange driver. */
} residual_transfer;

/*! \brief Borrowed only during synchronous I/O on the main thread, otherwise NULL. */
static residual_transfer* residual_active;

/*! \brief Socket refusals observed by the main thread in AT-12.
 * \note The linker redirects socket calls after compilation. Volatile preserves
 * the reads across those calls. Only the main thread may access this counter.
 */
static volatile size_t residual_denials;

/*! \brief Model POSIX descriptor exhaustion without creating or contacting any socket.
 * \param domain Ignored address family.
 * \param type Ignored socket type.
 * \param protocol Ignored protocol selector.
 * \return Always minus one with errno set to EMFILE. No fallback is available.
 * \note Linked into the r04 test executable only. The main thread owns the count.
 */
int __wrap_socket(int domain, int type, int protocol)
{
	(void)domain;
	(void)type;
	(void)protocol;
	++residual_denials;
	errno = EMFILE;

	return -1;
}

/*! \brief Provide bounded fragments and one interruption to the real QSC receive loop.
 * \param descriptor Borrowed fixture descriptor, never forwarded to a network operation.
 * \param output Writable length-byte region owned by the caller.
 * \param length Positive requested byte count.
 * \param flags Ignored POSIX flags.
 * \return Up to four bytes, zero for EOF or minus one with a scripted error.
 * \note Only the main thread installs and uses the active fixture.
 */
ssize_t __wrap_recv(int descriptor, void* output, size_t length, int flags)
{
	residual_transfer* stream = residual_active;
	ssize_t result;

	(void)flags;
	result = -1;

	if (stream == NULL || descriptor != stream->descriptor || output == NULL || length == 0U)
	{
		errno = EBADF;
	}
	else if (stream->received == 4U && stream->interruptions == 0U)
	{
		++stream->interruptions;
		errno = EINTR;
	}
	else if (stream->received < stream->available)
	{
		size_t take;

		take = stream->available - stream->received;

		if (take > 4U)
		{
			take = 4U;
		}

		if (take > length)
		{
			take = length;
		}
		else if (take < length)
		{
			++stream->short_reads;
		}

		qsc_memutils_copy(output, stream->input + stream->received, take);
		stream->received += take;
		result = (ssize_t)take;
	}
	else
	{
		stream->stopped = true;

		if (stream->disconnect)
		{
			errno = ECONNRESET;
		}
		else
		{
			result = 0;
		}
	}

	return result;
}

/*! \brief Collect response fragments from the real QSC send loop.
 * \param descriptor Borrowed fixture descriptor, never forwarded to a network operation.
 * \param input Borrowed length-byte response segment.
 * \param length Positive requested byte count.
 * \param flags Ignored POSIX flags.
 * \return Up to five bytes or minus one if the descriptor, size or scripted writer fails.
 * \note Only the main thread accesses the bounded collection buffer.
 */
ssize_t __wrap_send(int descriptor, const void* input, size_t length, int flags)
{
	residual_transfer* stream = residual_active;
	ssize_t result;

	(void)flags;
	result = -1;

	if (stream == NULL || descriptor != stream->descriptor || input == NULL || length == 0U ||
		length > sizeof(stream->output) - stream->sent)
	{
		errno = EBADF;
	}
	else if (stream->refuse_write && stream->sent != 0U)
	{
		stream->stopped = true;
		errno = EPIPE;
	}
	else
	{
		const size_t take = length > 5U ? 5U : length;

		if (take < length)
		{
			++stream->short_writes;
		}

		qsc_memutils_copy(stream->output + stream->sent, input, take);
		stream->sent += take;
		result = (ssize_t)take;
	}

	return result;
}

/*! \brief Exercise the blocking read and write adapters using one bounded local fixture.
 * \param stream Exclusive zero-initialized fixture with the requested byte limit and stop condition.
 * \note The main thread owns a fresh pipe solely for descriptor lifetime. The test doubles
 * supply all transfers. Setup failure leaves the release and state assertions false.
 */
static void residual_transfer_run(residual_transfer* stream)
{
	skdp_server_key key = { 0 };
	skdp_server_state state = { 0 };
	skdp_network_packet request = { 0 };
	qsc_socket sock = { 0 };
	const skdp_exchange_io io = { &sock, skdp_legacy_read, skdp_legacy_write, NULL, SKDP_CONFIG_STRING };
	int ends[2];

	if (stream->available <= sizeof(stream->input) && pipe(ends) == 0)
	{
		bool closed;

		qsc_memutils_clear(&residual_source, sizeof(residual_source));
		residual_source.utc = RESIDUAL_UTC;
		residual_source.seed = 0x32U;
		residual_key(&key);
		request.flag = skdp_flag_connect_request;
		request.msglen = SKDP_CONNECT_REQUEST_MESSAGE_SIZE;
		skdp_packet_header_serialize(&request, stream->input);
		qsc_memutils_copy(stream->input + SKDP_HEADER_SIZE, key.kid, SKDP_KID_SIZE);
		stream->input[SKDP_HEADER_SIZE + SKDP_KID_SIZE - 1U] = 0x09U;
		qsc_memutils_copy(stream->input + SKDP_HEADER_SIZE + SKDP_KID_SIZE, SKDP_CONFIG_STRING, SKDP_CONFIG_SIZE);
		qsc_memutils_set_value(stream->input + SKDP_HEADER_SIZE + SKDP_KID_SIZE + SKDP_CONFIG_SIZE, SKDP_STOK_SIZE, 0x83U);
		stream->descriptor = ends[0];
		sock.connection = ends[0];
		sock.connection_status = qsc_socket_state_connected;
		skdp_server_initialize(&state, &key);
		residual_active = stream;
		stream->error = skdp_server_exchange_io(&state, &io);
		residual_active = NULL;
		stream->reset = qsc_memutils_zeroed(&state, sizeof(state));
		closed = qsc_socket_close_socket(&sock) == qsc_socket_exception_success;
		closed = close(ends[1]) == 0 && closed;
		stream->closed = closed && sock.connection == QSC_UNINITIALIZED_SOCKET &&
			sock.connection_status == qsc_socket_state_none && fcntl(ends[0], F_GETFD) == -1 && errno == EBADF &&
			fcntl(ends[1], F_GETFD) == -1 && errno == EBADF;
		skdp_server_connection_close(&state, NULL, skdp_error_none);
		qsc_memutils_secure_erase(&key, sizeof(key));
	}
}

/*! \brief AT-09 checks fragmented delivery with EINTR recovery, early EOF and a body disconnect.
 * \return One for a complete hello reply before EOF and both incomplete requests refused
 * without reply. Each path must finish with receive failure, reset state and closed descriptors.
 * \note The main thread uses bounded synchronous QSC calls. Counts refer to the r04 wire sizes.
 */
static size_t residual_transfer_test(void)
{
	residual_transfer full = { 0 };
	residual_transfer early = { 0 };
	residual_transfer partial = { 0 };
	skdp_network_packet reply = { 0 };
	char vector[RESIDUAL_VECTOR_SIZE];
	bool delivered;
	bool clean;
	int count;

	full.available = sizeof(full.input);
	residual_transfer_run(&full);
	early.available = 7U;
	residual_transfer_run(&early);
	partial.available = SKDP_HEADER_SIZE + 3U;
	partial.disconnect = true;
	residual_transfer_run(&partial);

	delivered = full.short_reads > 0U && full.short_writes > 0U && full.interruptions == 1U &&
		full.sent == sizeof(full.output) && skdp_packet_header_deserialize(full.output, full.sent, &reply) &&
		reply.flag == skdp_flag_connect_response && reply.sequence == 0U && reply.utctime == 0U &&
		reply.msglen == SKDP_CONNECT_RESPONSE_MESSAGE_SIZE &&
		qsc_intutils_are_equal8(full.output + SKDP_HEADER_SIZE + SKDP_KID_SIZE, (const uint8_t*)SKDP_CONFIG_STRING, SKDP_CONFIG_SIZE);
	clean = full.stopped && early.stopped && partial.stopped && full.reset && early.reset && partial.reset &&
		full.closed && early.closed && partial.closed;
	count = snprintf(vector, sizeof(vector),
		"full_rx:%zu,full_tx:%zu,retried:%d,next_eof:%u,early_rx:%zu,early_tx:%zu,early_eof:%u,"
		"partial_rx:%zu,partial_tx:%zu,disconnect:%u,clean:%d",
		full.received, full.sent, delivered, (unsigned int)full.error, early.received, early.sent,
		(unsigned int)early.error, partial.received, partial.sent, (unsigned int)partial.error, clean);

	return residual_result("AT-09",
		"full_rx:95,full_tx:95,retried:1,next_eof:11,early_rx:7,early_tx:0,early_eof:11,"
		"partial_rx:24,partial_tx:0,disconnect:11,clean:1", vector, count);
}
#endif

/*! \brief AT-10 refuses challenge entropy after traffic initialization in each compiled profile.
 * \return One for the expected provider failure width, client random failure, peer EOF and cleanup.
 * The r04 job also checks the shared UTC and interrupted writer outcomes.
 * \note Only disposable fixtures see these provider results. No production service is modified.
 */
static size_t residual_service_test(void)
{
	residual_pair entropy = { 0 };
	char vector[RESIDUAL_VECTOR_SIZE];
	int count;

	entropy.deny_entropy = 3U;
	residual_exchange(&entropy);

#if !defined(SKDP_USE_RCS_ENCRYPTION)
	residual_pair clock = { 0 };
	residual_transfer writer = { 0 };
	const size_t refused = residual_source.refused;

	clock.deny_clock = true;
	residual_exchange(&clock);
	writer.available = sizeof(writer.input);
	writer.refuse_write = true;
	residual_transfer_run(&writer);
	count = snprintf(vector, sizeof(vector),
		"refused:%zu,client:%u,server:%u,requests:%zu,reset:%d,clock:%u,clock_peer:%u,clock_reset:%d,"
		"writer:%u,sent:%zu,stopped:%d,clean:%d",
		refused, (unsigned int)entropy.client_error, (unsigned int)entropy.server_error, entropy.client.writes,
		entropy.client_reset && entropy.server_reset, (unsigned int)clock.client_error, (unsigned int)clock.server_error,
		clock.client_reset && clock.server_reset && clock.client.writes == 0U, (unsigned int)writer.error,
		writer.sent, writer.stopped, entropy.clean && clock.clean && writer.reset && writer.closed);

	return residual_result("AT-10",
		"refused:32,client:10,server:11,requests:2,reset:1,clock:7,clock_peer:11,clock_reset:1,"
		"writer:12,sent:5,stopped:1,clean:1", vector, count);
#else
	count = snprintf(vector, sizeof(vector), "refused:%zu,client:%u,server:%u,requests:%zu,reset:%d,clean:%d",
		residual_source.refused, (unsigned int)entropy.client_error, (unsigned int)entropy.server_error,
		entropy.client.writes, entropy.client_reset && entropy.server_reset, entropy.clean);

#	if defined(SKDP_PROTOCOL_SEC512)
	return residual_result("AT-10", "refused:64,client:10,server:11,requests:2,reset:1,clean:1", vector, count);
#	else
	return residual_result("AT-10", "refused:32,client:10,server:11,requests:2,reset:1,clean:1", vector, count);
#	endif
#endif
}

#if !defined(SKDP_USE_RCS_ENCRYPTION)
/*! \brief AT-12 checks both public endpoints at a modeled descriptor allocation limit.
 * \return One for two EMFILE refusals, two connection errors and no live handle or session.
 * Returns zero on an endpoint mismatch or a failed fixture probe.
 * \note A failed probe reports HOLD without calling either endpoint. The main thread
 * excludes the probe from the endpoint count and closes any unexpected probe descriptor.
 * No descriptor limit is changed and no socket can be allocated by the double.
 */
static size_t residual_limit_test(void)
{
	const char expected[] = "emfile:2,client:5,server:5,reset:1,released:1";
	const qsc_ipinfo_ipv4_address local = { 0 };
	skdp_server_key key = { 0 };
	skdp_device_key device = { 0 };
	skdp_client_state client = { 0 };
	skdp_server_state server = { 0 };
	qsc_socket accepted = { 0 };
	qsc_socket connected = { 0 };
	char vector[RESIDUAL_VECTOR_SIZE];
	skdp_errors client_error;
	skdp_errors server_error;
	size_t probe_denials;
	bool reset;
	bool released;
	int probe;
	int probe_error;
	int count;

	residual_denials = 0U;
	probe = socket(AF_UNSPEC, SOCK_STREAM, 0);
	probe_error = (probe == -1) ? errno : 0;
	probe_denials = residual_denials;

	if (probe != -1 || probe_error != EMFILE || probe_denials != 1U)
	{
		if (probe >= 0)
		{
			(void)close(probe);
		}

		count = snprintf(vector, sizeof(vector), "probe:%d,errno:%d,denials:%zu,endpoints:0", probe, probe_error, probe_denials);
		qsc_consoleutils_print_safe("RESULT AT-12 HOLD expected=");
		qsc_consoleutils_print_safe(expected);
		qsc_consoleutils_print_safe(" observed=");
		qsc_consoleutils_print_line(count > 0 && (size_t)count < sizeof(vector) ? vector : "probe_format_error:1,endpoints:0");

		return 0U;
	}

	residual_denials = 0U;
	residual_source.utc = RESIDUAL_UTC;
	residual_key(&key);
	skdp_generate_device_key(&device, &key, key.kid);
	skdp_client_initialize(&client, &device);
	skdp_server_initialize(&server, &key);
	client_error = skdp_client_connect_ipv4(&client, &connected, &local, 0U);
	server_error = skdp_server_listen_ipv4(&server, &accepted, &local, 0U);

	reset = device.expiration == RESIDUAL_UTC + 3600U && qsc_memutils_zeroed(&client, sizeof(client)) &&
		qsc_memutils_zeroed(&server, sizeof(server));
	released = accepted.connection == QSC_UNINITIALIZED_SOCKET && connected.connection == QSC_UNINITIALIZED_SOCKET &&
		accepted.connection_status == qsc_socket_state_none && connected.connection_status == qsc_socket_state_none;
	skdp_client_connection_close(&client, NULL, skdp_error_none);
	skdp_server_connection_close(&server, NULL, skdp_error_none);
	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(&device, sizeof(device));
	count = snprintf(vector, sizeof(vector), "emfile:%zu,client:%u,server:%u,reset:%d,released:%d",
		residual_denials, (unsigned int)client_error, (unsigned int)server_error, reset, released);

	return residual_result("AT-12", expected, vector, count);
}
#endif

/*! \brief Run the assigned public conformance cases directly in manifest order.
 * \return EXIT_SUCCESS only when every assigned observation matched its reference vector.
 * \note No user input. The hosted runner bounds this process and retains all diagnostic output.
 */
int main(void)
{
#if defined(SKDP_USE_RCS_ENCRYPTION)
	const size_t assigned = 7U;
#else
	const size_t assigned = 9U;
#endif
	size_t passed;

	qsc_consoleutils_print_safe("SKDP residual public conformance ");
	qsc_consoleutils_print_line(SKDP_CONFIG_STRING);
	passed = residual_frame_test();
	passed += residual_confirmation_test();
	passed += residual_phase_test();
	passed += residual_freshness_test();
	passed += residual_profile_test();
	passed += residual_isolation_test();
#if !defined(SKDP_USE_RCS_ENCRYPTION)
	passed += residual_transfer_test();
#endif
	passed += residual_service_test();
#if !defined(SKDP_USE_RCS_ENCRYPTION)
	passed += residual_limit_test();
#endif

	qsc_memutils_secure_erase(&residual_source, sizeof(residual_source));
	(void)printf("SUMMARY %zu/%zu %s\n", passed, assigned, passed == assigned ? "PASS" : "FAIL");

	return passed == assigned ? EXIT_SUCCESS : EXIT_FAILURE;
}
