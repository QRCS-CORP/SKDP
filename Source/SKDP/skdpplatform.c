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

#include "skdpplatform.h"
#include "memutils.h"

#if !defined(SKDP_PLATFORM_CUSTOM)
#	include "acp.h"
#	include "timestamp.h"
#	if defined(QSC_SYSTEM_OS_WINDOWS)
#		include <Windows.h>
#	elif defined(QSC_SYSTEM_OS_POSIX)
#		include <time.h>
#	endif
#endif

/*! \file skdpplatform.c
 * \brief Default and build-selected native platform services.
 */

/*! \brief Fill the requested span using the selected entropy provider.
 * \param output Exclusive caller-owned output of at least length bytes.
 * \param length Positive byte count.
 * \return True on complete generation. A null output or zero length returns
 * false without calling the provider. Provider failure erases the span and returns false.
 * \note Concurrent requests require disjoint buffers and a thread-safe provider.
 */
bool skdp_platform_entropy(uint8_t* output, size_t length)
{
	bool res;

	res = false;

	if (output != NULL && length != 0U)
	{
#if defined(SKDP_PLATFORM_CUSTOM)
		res = skdp_port_entropy(output, length);
#else
		res = qsc_acp_generate(output, length);
#endif

		if (!res)
		{
			qsc_memutils_secure_erase(output, length);
		}
	}

	return res;
}

/*! \brief Read the selected UTC clock without caching its value.
 * \return Unix seconds, with zero and UINT64_MAX readings mapped to zero.
 * \note Concurrent callers rely on the clock provider's synchronization.
 */
uint64_t skdp_platform_utc_seconds(void)
{
	uint64_t now;

#if defined(SKDP_PLATFORM_CUSTOM)
	now = skdp_port_utc_seconds();
#else
	now = qsc_timestamp_epochtime_seconds();
#endif

	return now != UINT64_MAX ? now : 0U;
}

/*! \brief Read the custom counter or convert the native monotonic clock to milliseconds.
 * \return Milliseconds from the clock's own origin, or UINT64_MAX for an
 * unavailable clock, a failed read or an invalid conversion.
 * \note Native conversions use local state. Custom ports own synchronization.
 */
uint64_t skdp_platform_monotonic_ms(void)
{
#if defined(SKDP_PLATFORM_CUSTOM)
	return skdp_port_monotonic_ms();
#elif defined(QSC_SYSTEM_OS_WINDOWS)
	LARGE_INTEGER counter;
	LARGE_INTEGER frequency;
	uint64_t seconds;
	uint64_t remainder;
	uint64_t fraction;
	uint64_t freq;
	uint64_t res;

	res = UINT64_MAX;

	if (QueryPerformanceCounter(&counter) != 0 && counter.QuadPart >= 0 &&
		QueryPerformanceFrequency(&frequency) != 0 && frequency.QuadPart > 0)
	{
		freq = (uint64_t)frequency.QuadPart;
		seconds = (uint64_t)counter.QuadPart / freq;
		remainder = (uint64_t)counter.QuadPart % freq;

		if (remainder <= UINT64_MAX / 1000U)
		{
			fraction = (remainder * 1000U) / freq;

			if (seconds <= (UINT64_MAX - fraction) / 1000U)
			{
				res = (seconds * 1000U) + fraction;
			}
		}
	}

	return res;
#elif defined(QSC_SYSTEM_OS_POSIX)
	struct timespec now;
	uint64_t fraction;
	uint64_t res;

	res = UINT64_MAX;

	if (clock_gettime(CLOCK_MONOTONIC, &now) == 0 && now.tv_sec >= 0 &&
		now.tv_nsec >= 0 && now.tv_nsec < 1000000000L)
	{
		fraction = (uint64_t)now.tv_nsec / 1000000U;

		if ((uint64_t)now.tv_sec <= (UINT64_MAX - fraction) / 1000U)
		{
			res = ((uint64_t)now.tv_sec * 1000U) + fraction;
		}
	}

	return res;
#else
	return UINT64_MAX;
#endif
}
