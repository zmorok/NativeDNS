set(NATIVEDNS_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${NATIVEDNS_GENERATED_DIR}/nativedns")

configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/src/version.hpp.in"
  "${NATIVEDNS_GENERATED_DIR}/version.hpp"
  @ONLY
)
configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/include/nativedns/build_identity.hpp.in"
  "${NATIVEDNS_GENERATED_DIR}/nativedns/build_identity.hpp"
  @ONLY
)

set(NATIVEDNS_CORE_COMMON_SOURCES
  src/core_api.cpp
  src/logger.cpp
  src/rules.cpp
  src/config.cpp
  src/dns_packet.cpp
  src/dns_secure.cpp
  src/dnscrypt.cpp
  src/router.cpp
  src/host.cpp
  src/interception_diagnostics.cpp
  src/ipc_wire.cpp
  src/fault_injection.cpp
  src/network.cpp
  src/text.cpp
  src/network_preflight.cpp
  src/network_preparation.cpp
)

if(WIN32)
  set(NATIVEDNS_CORE_PLATFORM_SOURCES
    src/platform/windows/platform.cpp
    src/platform/windows/process_control.cpp
    src/platform/windows/network.cpp
    src/platform/windows/network_policy.cpp
    src/platform/windows/recovery_store.cpp
    src/platform/windows/network_preparation.cpp
    src/platform/windows/interception_conflicts.cpp
    src/platform/windows/dns_transport.cpp
    src/platform/windows/local_proxy.cpp
    src/platform/windows/firewall.cpp
    src/platform/windows/tcp_dns_proxy.cpp
    src/platform/windows/windivert_interception.cpp
    src/platform/windows/interception_factory.cpp
    src/platform/windows/ipc.cpp
    src/platform/windows/autostart.cpp
    src/platform/windows/service.cpp
  )
else()
  set(NATIVEDNS_CORE_PLATFORM_SOURCES
    src/platform/linux/platform.cpp
    src/platform/linux/process_control.cpp
    src/platform/linux/network.cpp
    src/platform/linux/network_preflight.cpp
    src/platform/linux/dns_transport.cpp
    src/platform/linux/local_proxy.cpp
    src/platform/linux/linux_interception.cpp
    src/platform/linux/ipc.cpp
    src/platform/linux/autostart.cpp
    src/platform/linux/service.cpp
  )
endif()

add_library(NativeDNS.Core.Objects OBJECT ${NATIVEDNS_CORE_COMMON_SOURCES} ${NATIVEDNS_CORE_PLATFORM_SOURCES})
target_include_directories(
  NativeDNS.Core.Objects
  PUBLIC include "${NATIVEDNS_GENERATED_DIR}"
)
target_link_libraries(NativeDNS.Core.Objects PRIVATE CURL::libcurl Sodium::sodium)
if(WIN32)
  target_link_libraries(NativeDNS.Core.Objects PRIVATE WinDivert.Headers)
endif()
set_target_properties(NativeDNS.Core.Objects PROPERTIES POSITION_INDEPENDENT_CODE ON)

if(NATIVEDNS_MODULAR)
  target_compile_definitions(NativeDNS.Core.Objects PRIVATE NATIVEDNS_EXPORTS)
  add_library(NativeDNS.Core SHARED $<TARGET_OBJECTS:NativeDNS.Core.Objects>)
  target_compile_definitions(NativeDNS.Core INTERFACE NATIVEDNS_IMPORTS)
  set_target_properties(NativeDNS.Core PROPERTIES OUTPUT_NAME NativeDNSCore)
else()
  add_library(NativeDNS.Core STATIC $<TARGET_OBJECTS:NativeDNS.Core.Objects>)
endif()

add_library(NativeDNS.Core.Internal STATIC $<TARGET_OBJECTS:NativeDNS.Core.Objects>)
foreach(target NativeDNS.Core NativeDNS.Core.Internal)
  target_include_directories(${target} PUBLIC include "${NATIVEDNS_GENERATED_DIR}")
  target_link_libraries(${target} PUBLIC CURL::libcurl Sodium::sodium)
  if(WIN32)
    target_link_libraries(${target} PUBLIC ole32 oleaut32 uuid taskschd advapi32 shell32 ws2_32 normaliz iphlpapi fwpuclnt)
  else()
    target_link_libraries(${target} PUBLIC pthread)
  endif()
endforeach()

add_executable(NativeDNS.CoreHost host/main.cpp)
target_compile_definitions(NativeDNS.CoreHost PRIVATE NATIVEDNS_DIAGNOSTIC_DEFAULT=$<BOOL:${NATIVEDNS_DIAGNOSTIC_BUILD}>)
target_link_libraries(NativeDNS.CoreHost PRIVATE NativeDNS.Core.Internal)
set_target_properties(NativeDNS.CoreHost PROPERTIES OUTPUT_NAME NativeDNSCoreHost)
if(WIN32)
  set_target_properties(NativeDNS.CoreHost PROPERTIES OUTPUT_NAME NativeDNS.CoreHost WIN32_EXECUTABLE TRUE)
  if(MSVC)
    target_link_options(NativeDNS.CoreHost PRIVATE /ENTRY:mainCRTStartup)
  endif()
  nativedns_copy_windivert_runtime(NativeDNS.CoreHost)
  nativedns_copy_sodium_runtime(NativeDNS.CoreHost)

  add_library(NativeDNS.CoreHost.Module SHARED host/main.cpp)
  target_compile_definitions(NativeDNS.CoreHost.Module PRIVATE
    NATIVEDNS_COREHOST_MODULE
    NATIVEDNS_DIAGNOSTIC_DEFAULT=$<BOOL:${NATIVEDNS_DIAGNOSTIC_BUILD}>)
  target_link_libraries(NativeDNS.CoreHost.Module PRIVATE NativeDNS.Core.Internal)
  set_target_properties(NativeDNS.CoreHost.Module PROPERTIES OUTPUT_NAME NativeDNS.CoreHost)
endif()
