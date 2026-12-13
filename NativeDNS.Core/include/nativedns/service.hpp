#pragma once
#include <cstdint>
#include <filesystem>
#include <string>

namespace nd::service {
enum class State { not_installed, stopped, start_pending, stop_pending, running, unknown };

struct Status {
    bool installed = false;
    State state = State::not_installed;
    uint32_t pid = 0;
    std::string detail;
};

bool supported() noexcept;
const char* state_name(State state) noexcept;
const char* service_security_descriptor_sddl() noexcept;
Status query_status();
void install(const std::filesystem::path& service_exe, const std::filesystem::path& config_path);
void uninstall();
void start(uint32_t timeout_ms = 15000);
void stop(uint32_t timeout_ms = 15000);
void restart(uint32_t timeout_ms = 20000);
int run_service_dispatcher(const std::filesystem::path& config_path, bool diagnostic_logging);
} // namespace nd::service
