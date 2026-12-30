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

/*! \file interop.c
 * \brief Exercise a public SKDP handshake and the first data record in each direction.
 * \details Run one process per role on the same host and profile. The external
 * runner owns startup ordering and the timeout for blocking calls. All fixture
 * inputs are public test data. No key files or external addresses are used.
 */

#include "skdpinternal.h"
#include "consoleutils.h"
#include "ipinfo.h"
#include "stringutils.h"

/*! \brief Fixed test identity with a four-byte master and an eight-byte server prefix. */
static const uint8_t interop_kid[SKDP_KID_SIZE] =
{
	0x53U, 0x4BU, 0x44U, 0x50U, 0x54U, 0x45U, 0x53U, 0x54U,
	0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x02U
};

/*! \brief Binary client plaintext including an embedded zero. */
static const uint8_t interop_request[] = { 0x43U, 0x00U, 0x32U, 0x53U, 0xFFU };

/*! \brief Distinct binary server plaintext with a different length. */
static const uint8_t interop_reply[] = { 0x53U, 0x32U, 0x43U, 0x00U, 0x80U, 0x01U };

/*! \brief Parse a nonzero decimal TCP port without truncation.
 * \param text Borrowed NUL-terminated command-line argument.
 * \return The port in host byte order, or zero for invalid input.
 * \note Uses only local state.
 */
static uint16_t interop_port(const char* text)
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

/*! \brief Derive the same disposable server credential in each process.
 * \param key Exclusive caller-owned output for one server key. Erase after use.
 * \return True if the fixture expiration and server identity were preserved.
 * \note The deterministic master exists only during this call. SKDP supplies
 * its own fresh handshake randomness. Call once on the endpoint thread.
 */
static bool interop_server_key(skdp_server_key* key)
{
	skdp_master_key master = { 0 };

	qsc_memutils_copy(master.kid, interop_kid, SKDP_MID_SIZE);
	master.expiration = UINT64_MAX;

	for (size_t i = 0U; i < sizeof(master.mdk); ++i)
	{
		master.mdk[i] = (uint8_t)(i + 1U);
	}

	skdp_generate_server_key(key, &master, interop_kid);
	qsc_memutils_secure_erase(&master, sizeof(master));

	return key->expiration == UINT64_MAX && qsc_intutils_are_equal8(key->kid, interop_kid, SKDP_MID_SIZE + SKDP_SID_SIZE);
}

/*! \brief Serialize and fully transmit the first protected application packet.
 * \param sock Borrowed connected socket with exclusive write access.
 * \param packet Borrowed packet with a readable ciphertext and tag.
 * \param length Expected plaintext length in bytes, at most SKDP_MESSAGE_SIZE.
 * \return False on incorrect metadata, serialization failure or incomplete send.
 * \note The calling endpoint owns socket cleanup. No buffers are retained.
 */
static bool interop_send(const qsc_socket* sock, const skdp_network_packet* packet, size_t length)
{
	uint8_t frame[SKDP_MESSAGE_MAX] = { 0U };
	size_t size;
	bool sent;

	sent = false;

	if (length <= SKDP_MESSAGE_SIZE && packet->flag == skdp_flag_encrypted_message &&
		packet->sequence == 4U && packet->msglen == length + SKDP_MACTAG_SIZE)
	{
		size = skdp_packet_to_stream(packet, frame);

		if (size == SKDP_HEADER_SIZE + length + SKDP_MACTAG_SIZE)
		{
			sent = qsc_socket_send_all(sock, frame, size, qsc_socket_send_flag_none) == size;
		}
	}

	return sent;
}

/*! \brief Accept one loopback client, validate its request and send a reply.
 * \param ipv6 True selects ::1. False selects 127.0.0.1.
 * \param port Nonzero local TCP port in host byte order.
 * \return NULL on success, otherwise a static diagnostic owned by this module.
 * \note A single thread owns all state and closes the socket before returning.
 */
static const char* interop_server_test(bool ipv6, uint16_t port)
{
	skdp_server_key key = { 0 };
	skdp_server_state state = { 0 };
	skdp_network_packet incoming = { 0 };
	skdp_network_packet outgoing = { 0 };
	qsc_socket sock = { 0 };
	uint8_t frame[SKDP_MESSAGE_MAX] = { 0U };
	uint8_t plain[sizeof(interop_request)] = { 0U };
	uint8_t cipher[sizeof(interop_reply) + SKDP_MACTAG_SIZE] = { 0U };
	const char* diagnostic;
	skdp_errors result;
	size_t length;

	diagnostic = NULL;
	length = 0U;
	outgoing.pmessage = cipher;

	if (interop_server_key(&key) == false)
	{
		diagnostic = "Server fixture derivation failed.";
	}
	else
	{
		skdp_server_initialize(&state, &key);
		qsc_memutils_secure_erase(&key, sizeof(key));

		if (ipv6)
		{
			const qsc_ipinfo_ipv6_address address = qsc_ipinfo_ipv6_address_loopback();

			result = skdp_server_listen_ipv6(&state, &sock, &address, port);
		}
		else
		{
			const qsc_ipinfo_ipv4_address address = qsc_ipinfo_ipv4_address_loopback();

			result = skdp_server_listen_ipv4(&state, &sock, &address, port);
		}

		if (result != skdp_error_none)
		{
			diagnostic = "Server listen or handshake failed.";
		}
		else if (state.exflag != skdp_flag_session_established || state.rxseq != 3U || state.txseq != 3U)
		{
			diagnostic = "Server establishment state or counters differ.";
		}
		else if (!skdp_receive_frame(&sock, frame, sizeof(frame), &incoming) || incoming.sequence != 4U)
		{
			diagnostic = "Server did not receive request frame 4.";
		}
		else if (skdp_server_decrypt_packet(&state, &incoming, plain, sizeof(plain), &length) != skdp_error_none ||
			length != sizeof(interop_request) || !qsc_intutils_are_equal8(plain, interop_request, sizeof(interop_request)))
		{
			diagnostic = "Server request authentication or plaintext check failed.";
		}
		else if (skdp_server_encrypt_packet(&state, interop_reply, sizeof(interop_reply), &outgoing) != skdp_error_none ||
			!interop_send(&sock, &outgoing, sizeof(interop_reply)))
		{
			diagnostic = "Server encryption or transmission of reply frame 4 failed.";
		}
		else if (state.rxseq != 4U || state.txseq != 4U || state.exflag != skdp_flag_session_established)
		{
			diagnostic = "Server record counters or session state differ.";
		}

		if (result == skdp_error_none)
		{
			skdp_server_connection_close(&state, &sock, skdp_error_none);

			if (diagnostic == NULL && (sock.connection != QSC_UNINITIALIZED_SOCKET || sock.connection_status != qsc_socket_state_none ||
				state.exflag != skdp_flag_none || state.rxseq != 0U || state.txseq != 0U ||
				!qsc_memutils_zeroed(&state.rxcpr, sizeof(state.rxcpr)) || !qsc_memutils_zeroed(&state.txcpr, sizeof(state.txcpr))))
			{
				diagnostic = "Server close did not reset the socket and traffic state.";
			}
		}
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(&state, sizeof(state));
	qsc_memutils_secure_erase(plain, sizeof(plain));

	return diagnostic;
}

/*! \brief Connect to the loopback server, send a request and validate the reply.
 * \param ipv6 True selects ::1. False selects 127.0.0.1.
 * \param port Nonzero local TCP port in host byte order.
 * \return NULL on success, otherwise a static diagnostic owned by this module.
 * \note A single thread owns all state and closes the socket before returning.
 */
static const char* interop_client_test(bool ipv6, uint16_t port)
{
	skdp_server_key server = { 0 };
	skdp_device_key key = { 0 };
	skdp_client_state state = { 0 };
	skdp_network_packet incoming = { 0 };
	skdp_network_packet outgoing = { 0 };
	qsc_socket sock = { 0 };
	uint8_t frame[SKDP_MESSAGE_MAX] = { 0U };
	uint8_t plain[sizeof(interop_reply)] = { 0U };
	uint8_t cipher[sizeof(interop_request) + SKDP_MACTAG_SIZE] = { 0U };
	const char* diagnostic;
	skdp_errors result;
	size_t length;

	diagnostic = NULL;
	length = 0U;
	outgoing.pmessage = cipher;

	if (interop_server_key(&server))
	{
		skdp_generate_device_key(&key, &server, interop_kid);
	}

	qsc_memutils_secure_erase(&server, sizeof(server));

	if (key.expiration != UINT64_MAX || !qsc_intutils_are_equal8(key.kid, interop_kid, SKDP_KID_SIZE))
	{
		diagnostic = "Client fixture derivation failed.";
	}
	else
	{
		skdp_client_initialize(&state, &key);
		qsc_memutils_secure_erase(&key, sizeof(key));

		if (ipv6)
		{
			const qsc_ipinfo_ipv6_address address = qsc_ipinfo_ipv6_address_loopback();

			result = skdp_client_connect_ipv6(&state, &sock, &address, port);
		}
		else
		{
			const qsc_ipinfo_ipv4_address address = qsc_ipinfo_ipv4_address_loopback();

			result = skdp_client_connect_ipv4(&state, &sock, &address, port);
		}

		if (result != skdp_error_none)
		{
			diagnostic = "Client connect or handshake failed.";
		}
		else if (state.exflag != skdp_flag_session_established || state.rxseq != 3U || state.txseq != 3U)
		{
			diagnostic = "Client establishment state or counters differ.";
		}
		else if (skdp_client_encrypt_packet(&state, interop_request, sizeof(interop_request), &outgoing) != skdp_error_none ||
			!interop_send(&sock, &outgoing, sizeof(interop_request)))
		{
			diagnostic = "Client encryption or transmission of request frame 4 failed.";
		}
		else if (!skdp_receive_frame(&sock, frame, sizeof(frame), &incoming) || incoming.sequence != 4U)
		{
			diagnostic = "Client did not receive reply frame 4.";
		}
		else if (skdp_client_decrypt_packet(&state, &incoming, plain, sizeof(plain), &length) != skdp_error_none ||
			length != sizeof(interop_reply) || !qsc_intutils_are_equal8(plain, interop_reply, sizeof(interop_reply)))
		{
			diagnostic = "Client reply authentication or plaintext check failed.";
		}
		else if (state.rxseq != 4U || state.txseq != 4U || state.exflag != skdp_flag_session_established)
		{
			diagnostic = "Client record counters or session state differ.";
		}

		if (result == skdp_error_none)
		{
			skdp_client_connection_close(&state, &sock, skdp_error_none);

			if (diagnostic == NULL && (sock.connection != QSC_UNINITIALIZED_SOCKET || sock.connection_status != qsc_socket_state_none ||
				state.exflag != skdp_flag_none || state.rxseq != 0U || state.txseq != 0U ||
				!qsc_memutils_zeroed(&state.rxcpr, sizeof(state.rxcpr)) || !qsc_memutils_zeroed(&state.txcpr, sizeof(state.txcpr))))
			{
				diagnostic = "Client close did not reset the socket and traffic state.";
			}
		}
	}

	qsc_memutils_secure_erase(&key, sizeof(key));
	qsc_memutils_secure_erase(&state, sizeof(state));
	qsc_memutils_secure_erase(plain, sizeof(plain));

	return diagnostic;
}

/*! \brief Run one noninteractive endpoint of the SKDP loopback test.
 * \param argc Number of arguments, including the executable name.
 * \param argv Borrowed command-line strings for the role, address family and port.
 * \return Zero on success, one for a failed endpoint, or two for invalid usage.
 * \note Invoke once on the main thread. A complete result requires both roles.
 */
int main(int argc, char* argv[])
{
	const char* diagnostic;
	uint16_t port;
	bool server;
	bool ipv6;
	int status;

	status = 2;
	port = 0U;
	server = false;
	ipv6 = false;

	if (argc == 4)
	{
		server = qsc_stringutils_strings_equal(argv[1], "server");
		ipv6 = qsc_stringutils_strings_equal(argv[2], "ipv6");

		if ((server || qsc_stringutils_strings_equal(argv[1], "client")) &&
			(ipv6 || qsc_stringutils_strings_equal(argv[2], "ipv4")))
		{
			port = interop_port(argv[3]);
		}
	}

	if (port == 0U)
	{
		qsc_consoleutils_print_line("Usage: skdp-interop server|client ipv4|ipv6 <port>");
	}
	else
	{
		qsc_consoleutils_print_line("SKDP two-process loopback interoperability");
		qsc_consoleutils_print_safe("Wire profile: ");
		qsc_consoleutils_print_line(SKDP_CONFIG_STRING);
		qsc_consoleutils_print_safe("Address family: ");
		qsc_consoleutils_print_line(argv[2]);

		if (server)
		{
			diagnostic = interop_server_test(ipv6, port);
		}
		else
		{
			diagnostic = interop_client_test(ipv6, port);
		}

		if (diagnostic == NULL)
		{
			qsc_consoleutils_print_line(server ? "PASS: SKDP interop server" : "PASS: SKDP interop client");
			qsc_consoleutils_print_line("Summary: 1/1 passed");
			status = 0;
		}
		else
		{
			qsc_consoleutils_print_line(server ? "FAIL: SKDP interop server" : "FAIL: SKDP interop client");
			qsc_consoleutils_print_line(diagnostic);
			qsc_consoleutils_print_line("Summary: 0/1 passed");
			status = 1;
		}
	}

	return status;
}
