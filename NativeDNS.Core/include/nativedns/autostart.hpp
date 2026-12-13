#pragma once
#include <cstddef>
#include <filesystem>
#include <string>

namespace nd {
struct AutostartStatus {
    bool enabled = false;
    bool needs_repair = false;
    std::filesystem::path executable;
    std::string arguments;
};

enum class LegacyPortableRemovalOutcome {
    skipped,
    removed_directory,
    cleaned_entries
};

struct LegacyPortableCleanupResult {
    size_t stopped_processes = 0;
    size_t removed_directories = 0;
    size_t cleaned_mixed_directories = 0;
    bool removed_tasks = false;
};

void enable_autostart(const std::filesystem::path& executable,
                      const std::filesystem::path& config,
                      const std::filesystem::path& gui_executable = {});
void disable_autostart();
AutostartStatus autostart_status();
bool start_autostart_core(const std::filesystem::path& executable,
                          const std::filesystem::path& config);
void cleanup_legacy_scheduled_tasks();
LegacyPortableRemovalOutcome remove_legacy_portable_directory(
    const std::filesystem::path& candidate_dir,
    const std::filesystem::path& current_install_dir);
LegacyPortableCleanupResult cleanup_legacy_portable_installations(
    const std::filesystem::path& current_install_dir);
} // namespace nd
