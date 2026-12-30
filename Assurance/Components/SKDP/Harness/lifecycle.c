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

/*! \file lifecycle.c
 * \brief Check successive public SKDP connections on the IPv4 loopback interface.
 * \details Each endpoint keeps one credential, state object and socket object for
 * both sessions. The runner supplies two ports, signals each ready listener to
 * the client through stdin and bounds the blocking calls. Credentials and
 * plaintexts are synthetic. The public handshake uses native platform services.
 */

#include "skdpclient.h"
#include "skdpserver.h"
#include "consoleutils.h"
#include "intutils.h"
#include "ipinfo.h"
#include "memutils.h"
#include "socketbase.h"
#include "stringutils.h"
#include <errno.h>
#include <stdio.h>

#if defined(QSC_SYSTEM_OS_POSIX)
#	include <fcntl.h>
#else
#	error The lifecycle descriptor check requires POSIX file descriptors.
#endif

/*! \brief Public test identity shared by the two endpoint processes. */
static const uint8_t lifecycle_kid[SKDP_KID_SIZE] =
{
	0x53U, 0x4BU, 0x44U, 0x50U, 0x4CU, 0x49U, 0x46U, 0x45U,
	0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x07U
};

/*! \brief Parse a decimal loopback port in host byte order.
 * \param text Borrowed NUL-terminated command-line argument.
 * \return A nonzero 16-bit port or zero on invalid input.
 * \note No shared state.
 */
static uint16_t lifecycle_port(const char* text)
{
	uint32_t value;

	value = 0U;

	for (size_t i = 0U; text[i] != '\0'; ++i)
	{
		if (i >= 5U || text[i] < '0' || text[i] > '9')
		{
			value = 0U;
			break;
		}

		value = (value * 10U) + (uint32_t)(text[i] - '0');
	}

	return value <= UINT16_MAX ? (uint16_t)value : 0U;
}

/*! \brief Prepare the shared server credential once in this process.
 * \param key Exclusive output for one server credential. The caller erases it after use.
 * \return True if the derived identity and lifetime match the fixture.
 * \note Only the main thread owns the local master credential.
 */
static bool lifecycle_server_key(skdp_server_key* key)
{
	skdp_master_key master = { 0 };

	qsc_memutils_copy(master.kid, lifecycle_kid, SKDP_MID_SIZE);
	master.expiration = UINT64_MAX;

	for (size_t i = 0U; i < sizeof(master.mdk); ++i)
	{
		master.mdk[i] = (uint8_t)(0x51U + i);
	}

	skdp_generate_server_key(key, &master, lifecycle_kid);
	qsc_memutils_secure_erase(&master, sizeof(master));

	return key->expiration == UINT64_MAX &&
		qsc_intutils_are_equal8(key->kid, lifecycle_kid, SKDP_MID_SIZE + SKDP_SID_SIZE);
}

/*! \brief Verify a complete outbound application packet and send its serialized bytes.
 * \param sock Borrowed connected socket with exclusive write access.
 * \param packet Borrowed encrypted packet with length plus SKDP_MACTAG_SIZE readable bytes.
 * \param length Expected plaintext size in bytes, at most SKDP_MESSAGE_SIZE.
 * \param sequence Expected application sequence.
 * \return True only on matching metadata, exact encoding length and full transmission.
 * \note The endpoint thread owns all state. No buffer is retained.
 */
static bool lifecycle_send(const qsc_socket* sock, const skdp_network_packet* packet, size_t length, uint64_t sequence)
{
	uint8_t frame[SKDP_MESSAGE_MAX];
	bool sent;

	sent = false;

	if (length <= SKDP_MESSAGE_SIZE && packet->flag == skdp_flag_encrypted_message &&
		packet->sequence == sequence && packet->msglen == length + SKDP_MACTAG_SIZE)
	{
		const size_t size = skdp_packet_to_stream(packet, frame);

		if (size == SKDP_HEADER_SIZE + length + SKDP_MACTAG_SIZE)
		{
			sent = qsc_socket_send_all(sock, frame, size, qsc_socket_send_flag_none) == size;
		}
	}

	return sent;
}

/*! \brief Receive the exact frame expected for one application message.
 * \param sock Borrowed connected socket with exclusive read access.
 * \param packet Exclusive output with caller-owned storage for length plus SKDP_MACTAG_SIZE bytes.
 * \param length Expected plaintext size in bytes, at most SKDP_MESSAGE_SIZE.
 * \param sequence Expected application sequence.
 * \return False on an incomplete transfer, decoding error or unexpected metadata.
 * \note The output remains owned by the calling endpoint thread.
 */
static bool lifecycle_receive(const qsc_socket* sock, skdp_network_packet* packet, size_t length, uint64_t sequence)
{
	uint8_t frame[SKDP_MESSAGE_MAX];
	bool received;

	received = false;

	if (length <= SKDP_MESSAGE_SIZE)
	{
		const size_t body = length + SKDP_MACTAG_SIZE;
		const size_t size = SKDP_HEADER_SIZE + body;

		received = qsc_socket_receive_all(sock, frame, size, qsc_socket_receive_flag_none) == size &&
			skdp_stream_to_packet(frame, size, packet, body) && packet->flag == skdp_flag_encrypted_message &&
			packet->sequence == sequence && packet->msglen == body;
	}

	return received;
}

/*! \brief Transfer two labeled application records in each direction of one connection.
 * \param client Exclusive established client state, or NULL for the server.
 * \param server Exclusive established server state, or NULL for the client.
 * \param sock Connected loopback socket borrowed until the records complete.
 * \param session Session marker, one or two.
 * \return NULL on success or a static diagnostic describing the failed step.
 * \note Exactly one endpoint state is supplied. Only the owning thread accesses it.
 */
static const char* lifecycle_records(skdp_client_state* client, skdp_server_state* server, const qsc_socket* sock, uint8_t session)
{
	const char* diagnostic;

	diagnostic = NULL;

	for (uint8_t sequence = 4U; sequence <= 5U; ++sequence)
	{
		const uint8_t request[] = { 0x43U, session, sequence, 0x00U, 0xC1U, 0x82U, 0x33U };
		const uint8_t reply[] = { 0x53U, session, sequence, 0x00U, 0xD2U, 0x93U, 0x44U, 0xF5U };
		skdp_network_packet packet = { 0 };
		uint8_t payload[sizeof(reply) + SKDP_MACTAG_SIZE] = { 0U };
		uint8_t plain[sizeof(reply)] = { 0U };
		size_t length;

		_Static_assert(sizeof(request) <= sizeof(reply), "Record storage must hold both messages.");

		packet.pmessage = payload;
		length = 0U;

		if (client != NULL)
		{
			if (skdp_client_encrypt_packet(client, request, sizeof(request), &packet) != skdp_error_none ||
				client->txseq != sequence || !lifecycle_send(sock, &packet, sizeof(request), sequence))
			{
				diagnostic = "Client request encryption, sequence or full send failed.";
			}
			else if (!lifecycle_receive(sock, &packet, sizeof(reply), sequence) ||
				skdp_client_decrypt_packet(client, &packet, plain, sizeof(plain), &length) != skdp_error_none ||
				length != sizeof(reply) || !qsc_intutils_are_equal8(plain, reply, sizeof(reply)))
			{
				diagnostic = "Client reply framing, authentication, length or session marker differs.";
			}
			else if (client->rxseq != sequence || client->txseq != sequence || client->exflag != skdp_flag_session_established)
			{
				diagnostic = "Client state did not advance both record counters.";
			}
		}
		else if (server != NULL)
		{
			if (!lifecycle_receive(sock, &packet, sizeof(request), sequence) ||
				skdp_server_decrypt_packet(server, &packet, plain, sizeof(plain), &length) != skdp_error_none ||
				length != sizeof(request) || !qsc_intutils_are_equal8(plain, request, sizeof(request)))
			{
				diagnostic = "Server request framing, authentication, length or session marker differs.";
			}
			else if (server->rxseq != sequence ||
				skdp_server_encrypt_packet(server, reply, sizeof(reply), &packet) != skdp_error_none ||
				!lifecycle_send(sock, &packet, sizeof(reply), sequence))
			{
				diagnostic = "Server reply encryption, sequence or full send failed.";
			}
			else if (server->rxseq != sequence || server->txseq != sequence || server->exflag != skdp_flag_session_established)
			{
				diagnostic = "Server state did not advance both record counters.";
			}
		}
		else
		{
			diagnostic = "No established endpoint was supplied.";
		}

		qsc_memutils_secure_erase(plain, sizeof(plain));

		if (diagnostic != NULL)
		{
			break;
		}
	}

	return diagnostic;
}

/*! \brief Confirm that the original connected descriptor and its socket metadata were released.
 * \param sock Borrowed socket immediately after the public close call.
 * \param descriptor Live POSIX descriptor saved before closing.
 * \return True if the descriptor is closed and both QSC connection fields are reset.
 * \note The single endpoint thread opens no other descriptor before this check.
 */
static bool lifecycle_released(const qsc_socket* sock, socket_t descriptor)
{
	int result;

	errno = 0;
	result = fcntl(descriptor, F_GETFD);

	return result == -1 && errno == EBADF && descriptor != QSC_UNINITIALIZED_SOCKET &&
		sock->connection == QSC_UNINITIALIZED_SOCKET && sock->connection_status == qsc_socket_state_none;
}

/*! \brief Accept one client, exchange marked records and inspect the disposed server state.
 * \param state Exclusive fresh or disposed state reused by the server process.
 * \param sock Exclusive socket object reused after each successful close.
 * \param key Borrowed immutable server credential, disjoint from state.
 * \param port Host-order IPv4 loopback port selected for this session.
 * \param session Session marker, one or two.
 * \return NULL on success or a static error identifying the failed lifecycle step.
 * \note This blocking call runs on the endpoint thread. The runner owns the timeout.
 */
static const char* lifecycle_server_session(skdp_server_state* state, qsc_socket* sock, const skdp_server_key* key, uint16_t port, uint8_t session)
{
	const qsc_ipinfo_ipv4_address address = qsc_ipinfo_ipv4_address_loopback();
	const char* diagnostic;

	diagnostic = NULL;
	skdp_server_initialize(state, key);

	if (state->exflag != skdp_flag_none || state->rxseq != 0U || state->txseq != 0U ||
		state->expiration != key->expiration || !qsc_intutils_are_equal8(state->kid, key->kid, SKDP_KID_SIZE))
	{
		diagnostic = "Server initialization did not restore the credential and reset both counters.";
		skdp_server_connection_close(state, NULL, skdp_error_none);
	}
	else if (skdp_server_listen_ipv4(state, sock, &address, port) != skdp_error_none)
	{
		diagnostic = "Server listen or handshake failed.";
	}
	else
	{
		const socket_t descriptor = sock->connection;

		if (sock->connection_status != qsc_socket_state_connected || fcntl(descriptor, F_GETFD) == -1 ||
			state->exflag != skdp_flag_session_established || state->rxseq != 3U || state->txseq != 3U)
		{
			diagnostic = "Server establishment did not yield a live socket and counters at three.";
		}
		else
		{
			diagnostic = lifecycle_records(NULL, state, sock, session);
		}

		skdp_server_connection_close(state, sock, skdp_error_none);

		if (!lifecycle_released(sock, descriptor))
		{
			diagnostic = "Server close did not release the connected descriptor and socket metadata.";
		}
		else if (state->exflag != skdp_flag_none || state->rxseq != 0U || state->txseq != 0U || state->expiration != 0U ||
			!qsc_memutils_zeroed(state->kid, sizeof(state->kid)) || !qsc_memutils_zeroed(state->did, sizeof(state->did)) ||
			!qsc_memutils_zeroed(state->dsh, sizeof(state->dsh)) || !qsc_memutils_zeroed(state->ssh, sizeof(state->ssh)) ||
			!qsc_memutils_zeroed(state->sdk, sizeof(state->sdk)) || !qsc_memutils_zeroed(&state->rxcpr, sizeof(state->rxcpr)) ||
			!qsc_memutils_zeroed(&state->txcpr, sizeof(state->txcpr)))
		{
			diagnostic = "Server close did not reset session metadata, credentials or traffic state.";
		}
	}

	return diagnostic;
}

/*! \brief Await one runner byte, connect and inspect client state after the marked exchange.
 * \param state Exclusive fresh or disposed state reused by the client process.
 * \param sock Exclusive socket object reused after each successful close.
 * \param key Borrowed immutable device credential, disjoint from state.
 * \param port Host-order IPv4 loopback port selected for this session.
 * \param session Session marker, one or two, also the expected ASCII digit on stdin.
 * \return NULL on success or a static error identifying the failed lifecycle step.
 * \note The client thread owns stdin and all state. The runner bounds the blocking calls.
 */
static const char* lifecycle_client_session(skdp_client_state* state, qsc_socket* sock, const skdp_device_key* key, uint16_t port, uint8_t session)
{
	const qsc_ipinfo_ipv4_address address = qsc_ipinfo_ipv4_address_loopback();
	const char* diagnostic;

	diagnostic = NULL;

	if (qsc_consoleutils_get_char() != (char)('0' + session))
	{
		diagnostic = "Missing or incorrect listener readiness byte.";
	}
	else
	{
		skdp_client_initialize(state, key);

		if (state->exflag != skdp_flag_none || state->rxseq != 0U || state->txseq != 0U ||
			state->expiration != key->expiration || !qsc_intutils_are_equal8(state->kid, key->kid, SKDP_KID_SIZE))
		{
			diagnostic = "Client initialization did not restore the credential and reset both counters.";
			skdp_client_connection_close(state, NULL, skdp_error_none);
		}
		else if (skdp_client_connect_ipv4(state, sock, &address, port) != skdp_error_none)
		{
			diagnostic = "Client connect or handshake failed.";
		}
		else
		{
			const socket_t descriptor = sock->connection;

			if (sock->connection_status != qsc_socket_state_connected || fcntl(descriptor, F_GETFD) == -1 ||
				state->exflag != skdp_flag_session_established || state->rxseq != 3U || state->txseq != 3U)
			{
				diagnostic = "Client establishment did not yield a live socket and counters at three.";
			}
			else
			{
				diagnostic = lifecycle_records(state, NULL, sock, session);
			}

			skdp_client_connection_close(state, sock, skdp_error_none);

			if (!lifecycle_released(sock, descriptor))
			{
				diagnostic = "Client close did not release the connected descriptor and socket metadata.";
			}
			else if (state->exflag != skdp_flag_none || state->rxseq != 0U || state->txseq != 0U || state->expiration != 0U ||
				!qsc_memutils_zeroed(state->kid, sizeof(state->kid)) || !qsc_memutils_zeroed(state->ddk, sizeof(state->ddk)) ||
				!qsc_memutils_zeroed(state->dsh, sizeof(state->dsh)) || !qsc_memutils_zeroed(state->ssh, sizeof(state->ssh)) ||
				!qsc_memutils_zeroed(&state->rxcpr, sizeof(state->rxcpr)) || !qsc_memutils_zeroed(&state->txcpr, sizeof(state->txcpr)))
			{
				diagnostic = "Client close did not reset session metadata, credentials or traffic state.";
			}
		}
	}

	return diagnostic;
}

/*! \brief Record one completed session before permitting a restart.
 * \param session Session marker, one or two.
 * \return NULL on success or a static diagnostic if the log cannot be flushed.
 * \note Only the main thread writes stdout.
 */
static const char* lifecycle_progress(uint8_t session)
{
	qsc_consoleutils_print_safe("Session ");
	qsc_consoleutils_print_uint(session);
	qsc_consoleutils_print_line(": records 4 and 5 verified, state and descriptor released");

	return fflush(stdout) == 0 ? NULL : "Could not flush the session log.";
}

/*! \brief Exercise two successive connections with one server state, socket and credential.
 * \param first Nonzero host-order loopback port for session one.
 * \param second Distinct nonzero host-order loopback port for session two.
 * \return NULL when both sessions and their cleanup checks pass, otherwise a static diagnostic.
 * \note The server thread owns all local storage and erases the fixture before returning.
 */
static const char* lifecycle_server_test(uint16_t first, uint16_t second)
{
	skdp_server_key key = { 0 };
	skdp_server_state state = { 0 };
	qsc_socket sock = { 0 };
	const char* diagnostic;

	if (lifecycle_server_key(&key))
	{
		diagnostic = lifecycle_server_session(&state, &sock, &key, first, 1U);

		if (diagnostic == NULL)
		{
			diagnostic = lifecycle_progress(1U);
		}

		if (diagnostic == NULL)
		{
			diagnostic = lifecycle_server_session(&state, &sock, &key, second, 2U);
		}

		if (diagnostic == NULL)
		{
			diagnostic = lifecycle_progress(2U);
		}
	}
	else
	{
		diagnostic = "Server credential preparation failed.";
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(&state, sizeof(state));

	return diagnostic;
}

/*! \brief Exercise two successive connections with one client state, socket and device credential.
 * \param first Nonzero host-order loopback port for session one.
 * \param second Distinct nonzero host-order loopback port for session two.
 * \return NULL when both sessions and their cleanup checks pass, otherwise a static diagnostic.
 * \note The client thread owns all local storage and erases both credentials after use.
 */
static const char* lifecycle_client_test(uint16_t first, uint16_t second)
{
	skdp_server_key server = { 0 };
	skdp_device_key key = { 0 };
	skdp_client_state state = { 0 };
	qsc_socket sock = { 0 };
	const char* diagnostic;

	if (lifecycle_server_key(&server))
	{
		skdp_generate_device_key(&key, &server, lifecycle_kid);
	}

	qsc_memutils_secure_erase(&server, sizeof(server));

	if (key.expiration == UINT64_MAX && qsc_intutils_are_equal8(key.kid, lifecycle_kid, SKDP_KID_SIZE))
	{
		diagnostic = lifecycle_client_session(&state, &sock, &key, first, 1U);

		if (diagnostic == NULL)
		{
			diagnostic = lifecycle_progress(1U);
		}

		if (diagnostic == NULL)
		{
			diagnostic = lifecycle_client_session(&state, &sock, &key, second, 2U);
		}

		if (diagnostic == NULL)
		{
			diagnostic = lifecycle_progress(2U);
		}
	}
	else
	{
		diagnostic = "Device credential preparation failed.";
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(&state, sizeof(state));

	return diagnostic;
}

/*! \brief Run the selected endpoint through both successive IPv4 sessions.
 * \param argc Argument count including executable name.
 * \param argv Borrowed executable name, role and two distinct decimal loopback ports.
 * \return Zero on success, one on test failure or two for invalid arguments.
 * \note The external runner coordinates the two single-threaded processes and their deadline.
 */
int main(int argc, char* argv[])
{
	uint16_t first;
	uint16_t second;
	bool server;
	int status;

	first = 0U;
	second = 0U;
	server = false;
	status = 2;

	if (argc == 4)
	{
		server = qsc_stringutils_strings_equal(argv[1], "server");

		if (server || qsc_stringutils_strings_equal(argv[1], "client"))
		{
			first = lifecycle_port(argv[2]);
			second = lifecycle_port(argv[3]);
		}
	}

	if (first == 0U || second == 0U || first == second)
	{
		qsc_consoleutils_print_line("Usage: skdp-lifecycle server|client <port1> <port2>");
	}
	else
	{
		const char* diagnostic;

		qsc_consoleutils_print_line("SKDP public successive IPv4 sessions");
		qsc_consoleutils_print_safe("Wire profile: ");
		qsc_consoleutils_print_line(SKDP_CONFIG_STRING);
		qsc_consoleutils_print_line(server ? "Endpoint: server" : "Endpoint: client");

		if (server)
		{
			diagnostic = lifecycle_server_test(first, second);
		}
		else
		{
			diagnostic = lifecycle_client_test(first, second);
		}

		if (diagnostic == NULL)
		{
			qsc_consoleutils_print_line(server ? "PASS: SKDP AT-07 AT-12 AT-14 server lifecycle" : "PASS: SKDP AT-07 AT-12 AT-14 client lifecycle");
			qsc_consoleutils_print_line("Summary: 1/1 passed");
			status = 0;
		}
		else
		{
			qsc_consoleutils_print_line(server ? "FAIL: SKDP AT-07 AT-12 AT-14 server lifecycle" : "FAIL: SKDP AT-07 AT-12 AT-14 client lifecycle");
			qsc_consoleutils_print_line(diagnostic);
			qsc_consoleutils_print_line("Summary: 0/1 passed");
			status = 1;
		}
	}

	return status;
}
