file(TO_CMAKE_PATH "${CMAKE_SOURCE_DIR}/NativeDNS.GUI/resources/nativedns.ico" NATIVEDNS_ICON_PATH)
set(NATIVEDNS_LAUNCHER_GENERATED_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${NATIVEDNS_LAUNCHER_GENERATED_DIR}")

configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/launcher_gui.rc.in"
  "${NATIVEDNS_LAUNCHER_GENERATED_DIR}/launcher_gui.rc"
  @ONLY
)
configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/launcher_service.rc.in"
  "${NATIVEDNS_LAUNCHER_GENERATED_DIR}/launcher_service.rc"
  @ONLY
)

add_executable(NativeDNS.Launcher WIN32 windows_main.cpp "${NATIVEDNS_LAUNCHER_GENERATED_DIR}/launcher_gui.rc")
target_include_directories(NativeDNS.Launcher PRIVATE ../NativeDNS.GUI)
target_link_libraries(NativeDNS.Launcher PRIVATE shell32 user32)
# The unified entry point loads packaged dynamic CRT/Qt/Core modules from bin/.
set_target_properties(NativeDNS.Launcher PROPERTIES
  OUTPUT_NAME "${NATIVEDNS_GUI_OUTPUT_NAME}"
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
install(TARGETS NativeDNS.Launcher RUNTIME DESTINATION . COMPONENT Runtime)

add_executable(NativeDNS.Service.Launcher WIN32 windows_main.cpp "${NATIVEDNS_LAUNCHER_GENERATED_DIR}/launcher_service.rc")
target_compile_definitions(NativeDNS.Service.Launcher PRIVATE NATIVEDNS_SERVICE_LAUNCHER)
target_link_libraries(NativeDNS.Service.Launcher PRIVATE shell32 user32)
set_target_properties(NativeDNS.Service.Launcher PROPERTIES
  OUTPUT_NAME "${NATIVEDNS_SERVICE_OUTPUT_NAME}"
  MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
install(TARGETS NativeDNS.Service.Launcher RUNTIME DESTINATION bin COMPONENT Runtime)
