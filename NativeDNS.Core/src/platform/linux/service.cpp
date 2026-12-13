#include <nativedns/service.hpp>
#include <nativedns/config.hpp>

namespace nd::service {
bool supported() noexcept {
    return false;
}

const char* state_name(State state) noexcept {
    switch (state) {
        case State::not_installed:
            return "not_installed";
        case State::stopped:
            return "stopped";
        case State::start_pending:
            return "start_pending";
        case State::stop_pending:
            return "stop_pending";
        case State::running:
            return "running";
        case State::unknown:
            return "unknown";
    }
    return "unknown";
}

const char* service_security_descriptor_sddl() noexcept {
    return "";
}

Status query_status() {
    return {false, State::not_installed, 0, "Windows service is unsupported on Linux"};
}

void install(const std::filesystem::path&, const std::filesystem::path&) {
    throw Error("SERVICE", "Windows service is unsupported on this platform");
}

void uninstall() {
    throw Error("SERVICE", "Windows service is unsupported on this platform");
}

void start(uint32_t) {
    throw Error("SERVICE", "Windows service is unsupported on this platform");
}

void stop(uint32_t) {
    throw Error("SERVICE", "Windows service is unsupported on this platform");
}

void restart(uint32_t) {
    throw Error("SERVICE", "Windows service is unsupported on this platform");
}

int run_service_dispatcher(const std::filesystem::path&, bool) {
    throw Error("SERVICE", "Windows service is unsupported on this platform");
}
} // namespace nd::service
