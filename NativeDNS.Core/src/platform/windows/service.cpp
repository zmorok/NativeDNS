#include <nativedns/service.hpp>
#include <nativedns/build_identity.hpp>
#include <nativedns/config.hpp>
#include <nativedns/host.hpp>
#include <nativedns/ipc.hpp>
#include <nativedns/logger.hpp>
#include <nativedns/network.hpp>
#include <nativedns/platform.hpp>
#include <windows.h>
#include <sddl.h>
#include <atomic>
#include <chrono>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace nd::service {
namespace {
constexpr char kServiceSddl[] = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCSWRPWPLO;;;IU)";

struct ScHandle {
    SC_HANDLE value = nullptr;
    ScHandle() = default;
    explicit ScHandle(SC_HANDLE handle) : value(handle) {
    }
    ~ScHandle() {
        reset();
    }
    ScHandle(const ScHandle&) = delete;
    ScHandle& operator=(const ScHandle&) = delete;
    void reset(SC_HANDLE handle = nullptr) {
        if (value)
            CloseServiceHandle(value);
        value = handle;
    }
    explicit operator bool() const noexcept {
        return value != nullptr;
    }
};

std::wstring service_name_w() {
    return widen(nd::build::service_name);
}

std::wstring service_display_name_w() {
    return widen(nd::build::service_display_name);
}

std::wstring quote_arg(const std::wstring& value) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (const wchar_t ch : value) {
        if (ch == L'\\') {
            ++slashes;
            continue;
        }
        if (ch == L'\"') {
            result.append(slashes * 2 + 1, L'\\');
            result.push_back(ch);
            slashes = 0;
            continue;
        }
        result.append(slashes, L'\\');
        slashes = 0;
        result.push_back(ch);
    }
    result.append(slashes * 2, L'\\');
    result.push_back(L'\"');
    return result;
}

[[noreturn]] void throw_win32(const char* operation, DWORD code = GetLastError()) {
    const char* err_code = (code == ERROR_ACCESS_DENIED) ? "ELEVATION_REQUIRED" : "SERVICE";
    throw Error(err_code, std::string(operation) + " failed: Win32=" + std::to_string(code));
}

State map_win32_state(DWORD current_state) noexcept {
    switch (current_state) {
        case SERVICE_STOPPED:
            return State::stopped;
        case SERVICE_START_PENDING:
            return State::start_pending;
        case SERVICE_STOP_PENDING:
            return State::stop_pending;
        case SERVICE_RUNNING:
            return State::running;
        default:
            return State::unknown;
    }
}

Status query_handle_status(SC_HANDLE service) {
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(
            service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed))
        throw_win32("QueryServiceStatusEx");
    Status result;
    result.installed = true;
    result.state = map_win32_state(ssp.dwCurrentState);
    result.pid = ssp.dwProcessId;
    return result;
}

bool wait_for_state(SC_HANDLE service, State target, uint32_t timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const auto current = query_handle_status(service);
        if (current.state == target)
            return true;
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void log_service_failure(const char* code, const std::string& message) noexcept {
    try {
        Logger logger(16);
        logger.configure_file(
            true,
            Level::errors_only,
            timestamped_log_path(platform::application_root_directory() / "logs"));
        logger.write(Level::errors_only, code, message);
    } catch (...) {
    }
}

struct DispatcherRuntime {
    std::filesystem::path config_path;
    bool diagnostic_logging = false;
    SERVICE_STATUS_HANDLE status_handle = nullptr;
    SERVICE_STATUS status{};
    std::mutex host_mutex;
    CoreHost* active_host = nullptr;
    std::atomic_bool stop_requested = false;
};

DispatcherRuntime* g_runtime = nullptr;

void update_scm_status(DWORD current_state,
                       DWORD win32_exit_code = NO_ERROR,
                       DWORD specific_exit_code = 0,
                       DWORD wait_hint = 0) noexcept {
    if (!g_runtime || !g_runtime->status_handle)
        return;
    static DWORD check_point = 1;
    g_runtime->status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_runtime->status.dwCurrentState = current_state;
    g_runtime->status.dwWin32ExitCode = win32_exit_code;
    g_runtime->status.dwServiceSpecificExitCode = specific_exit_code;
    g_runtime->status.dwWaitHint = wait_hint;
    if (current_state == SERVICE_RUNNING) {
        g_runtime->status.dwControlsAccepted =
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT;
        g_runtime->status.dwCheckPoint = 0;
    } else if (current_state == SERVICE_STOPPED) {
        g_runtime->status.dwControlsAccepted = 0;
        g_runtime->status.dwCheckPoint = 0;
    } else {
        g_runtime->status.dwControlsAccepted = 0;
        g_runtime->status.dwCheckPoint = check_point++;
    }
    (void)SetServiceStatus(g_runtime->status_handle, &g_runtime->status);
}

DWORD WINAPI service_ctrl_handler(DWORD control, DWORD event_type, LPVOID, LPVOID) {
    if (!g_runtime)
        return ERROR_CALL_NOT_IMPLEMENTED;
    switch (control) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN: {
            g_runtime->stop_requested = true;
            update_scm_status(SERVICE_STOP_PENDING, NO_ERROR, 0, 10000);
            std::lock_guard lock(g_runtime->host_mutex);
            if (g_runtime->active_host)
                g_runtime->active_host->request_shutdown();
            return NO_ERROR;
        }
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        case SERVICE_CONTROL_POWEREVENT:
            if (event_type == PBT_APMRESUMEAUTOMATIC || event_type == PBT_APMRESUMESUSPEND)
                NetworkMonitor::shared().notify_power_resume();
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

nd::Server default_original() {
    nd::Server s;
    s.id = 1;
    s.name = "System fallback";
    s.protocol = nd::Protocol::udp;
    s.ip = "1.1.1.1";
    s.port = 53;
    s.timeout_ms = 3000;
    return s;
}

void WINAPI service_main(DWORD, LPWSTR*) {
    if (!g_runtime)
        return;
    const auto name_w = service_name_w();
    g_runtime->status_handle =
        RegisterServiceCtrlHandlerExW(name_w.c_str(), &service_ctrl_handler, nullptr);
    if (!g_runtime->status_handle)
        return;

    update_scm_status(SERVICE_START_PENDING, NO_ERROR, 0, 10000);

    DWORD win32_exit = NO_ERROR;
    DWORD specific_exit = 0;
    try {
        platform::initialize_application_paths();
        platform::ProcessInstanceLock instance_lock(
            nd::core_instance_name, platform::InstanceScope::machine);
        if (!instance_lock.acquired())
            throw Error("SERVICE", "Another NativeDNS CoreHost/Service instance is already running");

        auto config_path = g_runtime->config_path;
        if (config_path.empty()) {
            config_path = platform::default_config_path();
            if (!std::filesystem::exists(config_path)) {
                try {
                    const auto legacy_dir =
                        nd::build::is_dev ? std::filesystem::path{} : platform::user_config_directory();
                    (void)migrate_config_if_needed(
                        config_path, platform::config_directory(), nd::build::config_prefix, legacy_dir);
                } catch (...) {
                }
            }
            if (!std::filesystem::exists(config_path)) {
                std::filesystem::create_directories(config_path.parent_path());
                save_config(default_config(), config_path);
            }
        }

        platform::elevate_service_process_priority();
        bool reported_running = false;
        while (!g_runtime->stop_requested) {
            auto config = load_config(config_path);
            std::jthread shutdown_deadline;
            CoreHost host(std::move(config),
                          default_original(),
                          0,
                          nd::core_pipe_name,
                          InterceptionMode::transparent,
                          config_path,
                          g_runtime->diagnostic_logging);
            shutdown_deadline = platform::watch_shutdown_deadline(
                [signal = host.shutdown_signal()] { return signal->load(); });
            {
                std::lock_guard lock(g_runtime->host_mutex);
                g_runtime->active_host = &host;
                if (g_runtime->stop_requested)
                    host.request_shutdown();
            }
            host.start();
            if (!reported_running && !g_runtime->stop_requested) {
                update_scm_status(SERVICE_RUNNING);
                reported_running = true;
            }
            try {
                host.wait_for_shutdown();
            } catch (const std::exception& error) {
                host.request_shutdown();
                host.logger().write(Level::errors_only, "CORE_RUNTIME_FAILED", error.what());
                {
                    std::lock_guard lock(g_runtime->host_mutex);
                    g_runtime->active_host = nullptr;
                }
                host.stop();
                throw;
            }
            {
                std::lock_guard lock(g_runtime->host_mutex);
                g_runtime->active_host = nullptr;
            }
            const bool restart_requested = host.restart_requested() && !g_runtime->stop_requested;
            host.logger().write(
                Level::normal, "CORE_SHUTDOWN_REQUESTED", "Graceful shutdown requested");
            host.stop();
            if (!restart_requested)
                break;
        }
    } catch (const Error& e) {
        log_service_failure(e.code.c_str(), e.what());
        win32_exit = ERROR_SERVICE_SPECIFIC_ERROR;
        specific_exit = 10;
    } catch (const std::exception& e) {
        log_service_failure("INTERNAL", e.what());
        win32_exit = ERROR_SERVICE_SPECIFIC_ERROR;
        specific_exit = 11;
    }

    update_scm_status(SERVICE_STOPPED, win32_exit, specific_exit);
}
} // namespace

bool supported() noexcept {
    return true;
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
    return kServiceSddl;
}

Status query_status() {
    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm)
        throw_win32("OpenSCManager");
    const auto name_w = service_name_w();
    ScHandle service(OpenServiceW(scm.value, name_w.c_str(), SERVICE_QUERY_STATUS));
    if (!service) {
        const DWORD err = GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            return {false, State::not_installed, 0, {}};
        throw_win32("OpenService", err);
    }
    return query_handle_status(service.value);
}

void install(const std::filesystem::path& service_exe, const std::filesystem::path& config_path) {
    if (!std::filesystem::is_regular_file(service_exe))
        throw Error("SERVICE", "Service executable does not exist");
    const auto abs_exe = std::filesystem::absolute(service_exe).lexically_normal();
    const auto abs_cfg = std::filesystem::absolute(config_path).lexically_normal();
    const std::wstring cmdline =
        quote_arg(abs_exe.wstring()) + L" --service --config " + quote_arg(abs_cfg.wstring());

    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
    if (!scm)
        throw_win32("OpenSCManager");

    const auto name_w = service_name_w();
    const auto display_w = service_display_name_w();
    ScHandle service(CreateServiceW(scm.value,
                                    name_w.c_str(),
                                    display_w.c_str(),
                                    SERVICE_ALL_ACCESS,
                                    SERVICE_WIN32_OWN_PROCESS,
                                    SERVICE_AUTO_START,
                                    SERVICE_ERROR_NORMAL,
                                    cmdline.c_str(),
                                    nullptr,
                                    nullptr,
                                    nullptr,
                                    nullptr,
                                    nullptr));
    if (!service) {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_EXISTS)
            throw_win32("CreateService", err);
        service.reset(OpenServiceW(
            scm.value, name_w.c_str(), SERVICE_CHANGE_CONFIG | WRITE_DAC | SERVICE_QUERY_CONFIG));
        if (!service)
            throw_win32("OpenService");
        if (!ChangeServiceConfigW(service.value,
                                  SERVICE_WIN32_OWN_PROCESS,
                                  SERVICE_AUTO_START,
                                  SERVICE_ERROR_NORMAL,
                                  cmdline.c_str(),
                                  nullptr,
                                  nullptr,
                                  nullptr,
                                  nullptr,
                                  nullptr,
                                  display_w.c_str()))
            throw_win32("ChangeServiceConfig");
    }

    const std::wstring desc_text =
        nd::build::is_dev ? L"NativeDNS transparent DNS interception service (Dev)"
                          : L"NativeDNS transparent DNS interception service";
    SERVICE_DESCRIPTIONW description{};
    description.lpDescription = const_cast<LPWSTR>(desc_text.c_str());
    (void)ChangeServiceConfig2W(service.value, SERVICE_CONFIG_DESCRIPTION, &description);

    SC_ACTION actions[3]{
        {SC_ACTION_RESTART, 2000},
        {SC_ACTION_RESTART, 5000},
        {SC_ACTION_RESTART, 10000},
    };
    SERVICE_FAILURE_ACTIONSW failure{};
    failure.dwResetPeriod = 300;
    failure.cActions = 3;
    failure.lpsaActions = actions;
    (void)ChangeServiceConfig2W(service.value, SERVICE_CONFIG_FAILURE_ACTIONS, &failure);

    const std::wstring sddl = widen(kServiceSddl);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
        throw_win32("ConvertStringSecurityDescriptorToSecurityDescriptor");
    const BOOL dacl_ok = SetServiceObjectSecurity(service.value, DACL_SECURITY_INFORMATION, sd);
    const DWORD dacl_err = dacl_ok ? ERROR_SUCCESS : GetLastError();
    LocalFree(sd);
    if (!dacl_ok)
        throw_win32("SetServiceObjectSecurity", dacl_err);
}

void uninstall() {
    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm)
        throw_win32("OpenSCManager");
    const auto name_w = service_name_w();
    ScHandle service(
        OpenServiceW(scm.value, name_w.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE));
    if (!service) {
        const DWORD err = GetLastError();
        if (err == ERROR_SERVICE_DOES_NOT_EXIST)
            return;
        throw_win32("OpenService", err);
    }
    const auto current = query_handle_status(service.value);
    if (current.state != State::stopped) {
        SERVICE_STATUS status{};
        if (ControlService(service.value, SERVICE_CONTROL_STOP, &status) ||
            GetLastError() == ERROR_SERVICE_NOT_ACTIVE) {
            (void)wait_for_state(service.value, State::stopped, 15000);
        }
    }
    if (!DeleteService(service.value)) {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_MARKED_FOR_DELETE)
            throw_win32("DeleteService", err);
    }
}

void start(uint32_t timeout_ms) {
    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm)
        throw_win32("OpenSCManager");
    const auto name_w = service_name_w();
    ScHandle service(OpenServiceW(scm.value, name_w.c_str(), SERVICE_START | SERVICE_QUERY_STATUS));
    if (!service)
        throw_win32("OpenService");
    const auto current = query_handle_status(service.value);
    if (current.state == State::running)
        return;
    if (current.state != State::start_pending) {
        if (!StartServiceW(service.value, 0, nullptr)) {
            const DWORD err = GetLastError();
            if (err != ERROR_SERVICE_ALREADY_RUNNING)
                throw_win32("StartService", err);
        }
    }
    if (!wait_for_state(service.value, State::running, timeout_ms))
        throw Error("SERVICE", "Timed out waiting for NativeDNS Service to start");
}

void stop(uint32_t timeout_ms) {
    ScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm)
        throw_win32("OpenSCManager");
    const auto name_w = service_name_w();
    ScHandle service(OpenServiceW(scm.value, name_w.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (!service)
        throw_win32("OpenService");
    const auto current = query_handle_status(service.value);
    if (current.state == State::stopped)
        return;
    if (current.state != State::stop_pending) {
        SERVICE_STATUS status{};
        if (!ControlService(service.value, SERVICE_CONTROL_STOP, &status)) {
            const DWORD err = GetLastError();
            if (err != ERROR_SERVICE_NOT_ACTIVE)
                throw_win32("ControlService(STOP)", err);
            return;
        }
    }
    if (!wait_for_state(service.value, State::stopped, timeout_ms))
        throw Error("SERVICE", "Timed out waiting for NativeDNS Service to stop");
}

void restart(uint32_t timeout_ms) {
    const uint32_t half = timeout_ms / 2 > 0 ? timeout_ms / 2 : timeout_ms;
    stop(half);
    start(half);
}

int run_service_dispatcher(const std::filesystem::path& config_path, bool diagnostic_logging) {
    DispatcherRuntime runtime;
    runtime.config_path = config_path;
    runtime.diagnostic_logging = diagnostic_logging;
    g_runtime = &runtime;

    auto name_w = service_name_w();
    SERVICE_TABLE_ENTRYW table[]{
        {name_w.data(), &service_main},
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        const DWORD err = GetLastError();
        g_runtime = nullptr;
        if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT)
            throw Error("SERVICE", "Must be started by the Windows Service Control Manager");
        throw_win32("StartServiceCtrlDispatcher", err);
    }
    g_runtime = nullptr;
    return runtime.status.dwServiceSpecificExitCode ? static_cast<int>(runtime.status.dwServiceSpecificExitCode)
                                                  : 0;
}
} // namespace nd::service
