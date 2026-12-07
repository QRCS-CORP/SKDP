cmake_minimum_required(VERSION 3.20)
project(SKDP LANGUAGES C)

# Native projects are stored below Source/ in the GitHub repository.
set(SKDP_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/Source")
if(NOT EXISTS "${SKDP_SOURCE_DIR}/SKDP/skdpplatform.c" OR NOT EXISTS "${SKDP_SOURCE_DIR}/SKDP/skdpinternal.h")
	message(FATAL_ERROR "The complete R01 public library is required under Source/SKDP. Update the source tree before building.")
endif()

include(cmake/QSCDependency.cmake)

set(SKDP_PROFILE "AES256" CACHE STRING "Compile-time SKDP protocol profile")
set_property(CACHE SKDP_PROFILE PROPERTY STRINGS AES256 RCS256 RCS512)

add_library(SKDP STATIC
	"${SKDP_SOURCE_DIR}/SKDP/skdp.c"
	"${SKDP_SOURCE_DIR}/SKDP/skdpclient.c"
	"${SKDP_SOURCE_DIR}/SKDP/skdpserver.c"
	"${SKDP_SOURCE_DIR}/SKDP/skdpplatform.c"
)
target_compile_features(SKDP PUBLIC c_std_11)
target_include_directories(SKDP PUBLIC "${SKDP_SOURCE_DIR}/SKDP" "${QSC_INCLUDE_DIR}")
if(SKDP_PROFILE STREQUAL "RCS256")
	target_compile_definitions(SKDP PUBLIC SKDP_USE_RCS_ENCRYPTION)
elseif(SKDP_PROFILE STREQUAL "RCS512")
	target_compile_definitions(SKDP PUBLIC SKDP_USE_RCS_ENCRYPTION SKDP_PROTOCOL_SEC512)
elseif(NOT SKDP_PROFILE STREQUAL "AES256")
	message(FATAL_ERROR "Unknown SKDP_PROFILE: ${SKDP_PROFILE}")
endif()

find_package(Threads REQUIRED)
target_link_libraries(SKDP PUBLIC "${SKDP_QSC_LINK}" Threads::Threads)
if(WIN32)
	target_link_libraries(SKDP PUBLIC ws2_32 iphlpapi bcrypt advapi32 ncrypt shlwapi user32 netapi32 psapi)
else()
	target_compile_definitions(SKDP PUBLIC _DEFAULT_SOURCE)
	target_link_libraries(SKDP PUBLIC m)
endif()

include(CTest)
if(BUILD_TESTING)
	if(NOT EXISTS "${SKDP_SOURCE_DIR}/Tests/skdpsessiontest.c")
		message(FATAL_ERROR "The R01 protocol regression runner is required under Source/Tests.")
	endif()
	add_executable(skdpsessiontest "${SKDP_SOURCE_DIR}/Tests/skdpsessiontest.c")
	target_link_libraries(skdpsessiontest PRIVATE SKDP)
	add_test(NAME skdp_session COMMAND skdpsessiontest)
	set_tests_properties(skdp_session PROPERTIES TIMEOUT 90 ENVIRONMENT "SKDP_TEST_NO_PAUSE=1")
endif()

if(MSVC)
	set_property(TARGET SKDP PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
	target_compile_features(SKDP PUBLIC c_std_17)
	if(BUILD_TESTING)
		set_property(TARGET skdpsessiontest PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
	endif()
endif()
