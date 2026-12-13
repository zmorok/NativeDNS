#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>

namespace nd::updater {

using StatusProgressCallback = std::function<void(int percent, const std::wstring& status)>;

bool wait_for_process_exit(uint32_t pid, uint32_t timeout_ms);
void stop_core_host_gracefully(const std::filesystem::path& install_dir, uint32_t timeout_ms = 12000);

void apply_portable_update(const std::filesystem::path& zip_path,
                           const std::filesystem::path& install_dir,
                           const std::filesystem::path& temp_work_dir,
                           bool russian_ui = false,
                           const StatusProgressCallback& progress = {},
                           int move_retries = 40,
                           uint32_t retry_delay_ms = 200);

struct UpdaterLogPaths {
    std::filesystem::path updater_log;
    std::filesystem::path installer_log;
};

UpdaterLogPaths resolve_updater_log_paths(const std::filesystem::path& install_dir,
                                          const std::filesystem::path& fallback_dir = {});
void append_updater_log(const std::filesystem::path& log_path, const std::string& message);

class UpdateCancelledError : public std::runtime_error {
public:
    explicit UpdateCancelledError(const std::string& message, uint32_t exit_code = 0)
        : std::runtime_error(message), exit_code_(exit_code) {}

    uint32_t exit_code() const noexcept { return exit_code_; }

private:
    uint32_t exit_code_ = 0;
};

bool is_inno_setup_cancelled_exit_code(uint32_t exit_code) noexcept;

std::string format_inno_setup_exit_error(uint32_t exit_code, bool russian_ui = false);

std::wstring build_inno_setup_arguments(const std::filesystem::path& install_dir,
                                        const std::filesystem::path& log_path = {});

void run_executable_installer(const std::filesystem::path& setup_exe,
                              const std::filesystem::path& install_dir,
                              bool russian_ui = false,
                              const std::filesystem::path& installer_log_path = {},
                              const std::filesystem::path& updater_log_path = {});

void relaunch_application(const std::filesystem::path& install_dir,
                          const std::wstring& extra_args = {},
                          bool russian_ui = false);

} // namespace nd::updater
