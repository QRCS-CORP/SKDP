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

/*! \file skdptestconsole.h
 * \brief Interactive completion support for native SKDP qualification runners.
 */
#ifndef SKDP_TEST_CONSOLE_H
/*! \brief Include guard for the test-only console support. */
#define SKDP_TEST_CONSOLE_H

#include "consoleutils.h"
#if defined(_WIN32)
#	include <windows.h>
#else
#	include <stdlib.h>
#	include <unistd.h>
#endif

/*! \brief Wait for a key at the end of an interactive test run.
 * \details Skip the wait when either console stream is redirected or CI or
 * SKDP_TEST_NO_PAUSE is set to a nonempty value. Call once on the main thread
 * after all test resources and workers have been released. Does not change
 * the test result. On Windows, require real console handles rather than devices
 * such as NUL. No process-global state is modified by this helper.
 */
static void skdp_test_exit_wait(void)
{
#if defined(_WIN32)
	DWORD mode;

	if (GetEnvironmentVariableA("CI", NULL, 0U) != 0U ||
		GetEnvironmentVariableA("SKDP_TEST_NO_PAUSE", NULL, 0U) != 0U ||
		GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) == 0 ||
		GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode) == 0)
	{
		return;
	}
#else
	const char* ci;
	const char* nopause;

	ci = getenv("CI");
	nopause = getenv("SKDP_TEST_NO_PAUSE");

	if ((ci != NULL && ci[0U] != '\0') || (nopause != NULL && nopause[0U] != '\0') ||
		isatty(STDIN_FILENO) == 0 || isatty(STDOUT_FILENO) == 0)
	{
		return;
	}
#endif

	qsc_consoleutils_print_line("Press any key to exit...");
	(void)qsc_consoleutils_get_wait();
}

#endif
