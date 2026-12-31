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

/*! \file skdpplatform.h
 * \brief Build-selected platform entropy and clock contract for native SKDP.
 * \details Default builds use QSC entropy/UTC and OS monotonic milliseconds.
 * Define SKDP_PLATFORM_CUSTOM when building all SKDP modules and link exactly
 * one trusted implementation of the three skdp_port_* functions. The provider
 * owns synchronization for concurrent calls from independent sessions.
 * There is no runtime fallback. These hooks belong to the native port interface.
 */
#ifndef SKDP_PLATFORM_H
/*! \brief Platform interface include guard. */
#define SKDP_PLATFORM_H

#include "skdpcommon.h"

QSC_CPLUSPLUS_ENABLED_START

#if defined(SKDP_PLATFORM_CUSTOM)
/*! \brief Fill a cryptographic random buffer from the selected trusted provider.
 * \param output Exclusive caller-owned buffer of at least length bytes,
 * disjoint from provider state. The provider must not retain the pointer.
 * \param length Positive byte count.
 * \return True only on complete cryptographically secure generation. Return
 * false on failure so skdp_platform_entropy can erase the output span.
 * \note The provider must be bounded, thread-safe and initialized before use.
 * No fallback or deterministic test source is permitted in a deployed build.
 */
bool skdp_port_entropy(uint8_t* output, size_t length);

/*! \brief Obtain trusted UTC Unix seconds from the selected platform.
 * \return Positive UTC seconds below UINT64_MAX, or zero if time is unavailable or untrusted.
 * \note Thread-safe and bounded. Do not use untrusted network timestamps,
 * reboot-relative uptime, or a fixed value. The port owns clock trust.
 */
uint64_t skdp_port_utc_seconds(void);

/*! \brief Obtain a continuous nondecreasing millisecond counter.
 * \return Milliseconds, including zero, or UINT64_MAX on failure.
 * \note Thread-safe and bounded. Use a wide counter with no reset or wrap while
 * SKDP is active. Account for any suspend interval required by local policy.
 */
uint64_t skdp_port_monotonic_ms(void);
#endif

/*! \brief Generate cryptographic random bytes using the selected provider.
 * \param output Exclusive caller-owned buffer of at least length bytes.
 * \param length Positive byte count.
 * \return True for a complete fill. A null output or zero length returns
 * false without writing. Provider failure erases the span and returns false.
 * \note Concurrent calls require distinct buffers and a thread-safe provider.
 */
bool skdp_platform_entropy(uint8_t* output, size_t length);

/*! \brief Read trusted UTC seconds using the build-selected port.
 * \return Unix seconds, or zero if the provider returns zero or UINT64_MAX.
 * \note Concurrent reads depend on the selected provider's synchronization.
 */
uint64_t skdp_platform_utc_seconds(void);

/*! \brief Read a single monotonic timestamp in milliseconds.
 * \return Milliseconds from the selected clock's origin, including zero,
 * or UINT64_MAX on failure or unsupported platforms.
 * \note Compare readings from the same clock. Custom ports own synchronization.
 */
uint64_t skdp_platform_monotonic_ms(void);

QSC_CPLUSPLUS_ENABLED_END

#endif
