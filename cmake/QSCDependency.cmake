# Use a matching external QSC static library or build the SKDP-required QSC
# modules from a caller-supplied checkout. No dependency is downloaded here.
set(QSC_ROOT "" CACHE PATH "QSC checkout or directory containing QSC sources")
set(QSC_INCLUDE_DIR "" CACHE PATH "Directory containing matching qsccommon.h")
set(QSC_LIBRARY "" CACHE FILEPATH "Matching QSC static library (PIC for a shared SDK build)")

if(QSC_INCLUDE_DIR OR QSC_LIBRARY)
	if(NOT EXISTS "${QSC_INCLUDE_DIR}/qsccommon.h" OR NOT EXISTS "${QSC_LIBRARY}")
		message(FATAL_ERROR "Supply both valid QSC_INCLUDE_DIR and QSC_LIBRARY paths.")
	endif()
	set(SKDP_QSC_LINK "${QSC_LIBRARY}")
elseif(QSC_ROOT)
	foreach(candidate "${QSC_ROOT}/Source/QSC" "${QSC_ROOT}/QSC" "${QSC_ROOT}")
		if(EXISTS "${candidate}/qsccommon.h")
			set(QSC_INCLUDE_DIR "${candidate}")
			break()
		endif()
	endforeach()
	if(NOT EXISTS "${QSC_INCLUDE_DIR}/qsccommon.h")
		message(FATAL_ERROR "QSC_ROOT must identify a checkout containing qsccommon.h and matching sources.")
	endif()

	# Explicit dependency closure for the native protocol, platform services,
	# provisioning and console tests. Unrelated QSC protocols are not built.
	set(qsc_modules
		acp aes arrayutils async consoleutils cpuidex csp intutils ipinfo
		memutils netutils rcs rdp sha2 sha3 socket socketbase socketclient
		socketserver stringutils sysutils timerex timestamp
	)
	set(qsc_sources "")
	foreach(module IN LISTS qsc_modules)
		set(source "${QSC_INCLUDE_DIR}/${module}.c")
		if(NOT EXISTS "${source}")
			message(FATAL_ERROR "Required QSC source missing: ${source}")
		endif()
		list(APPEND qsc_sources "${source}")
	endforeach()

	add_library(skdp_qsc_support STATIC ${qsc_sources})
	target_include_directories(skdp_qsc_support PUBLIC "${QSC_INCLUDE_DIR}")
	target_compile_features(skdp_qsc_support PUBLIC c_std_11)
	set_target_properties(skdp_qsc_support PROPERTIES POSITION_INDEPENDENT_CODE ON)
	if(MSVC)
		set_property(TARGET skdp_qsc_support PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
		target_compile_features(skdp_qsc_support PUBLIC c_std_17)
	elseif(NOT WIN32)
		target_compile_definitions(skdp_qsc_support PRIVATE _DEFAULT_SOURCE)
	endif()
	set(SKDP_QSC_LINK skdp_qsc_support)
else()
	message(FATAL_ERROR "Set QSC_ROOT or supply QSC_INCLUDE_DIR and QSC_LIBRARY.")
endif()
