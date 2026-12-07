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
