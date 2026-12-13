#include "apply_update.hpp"
#include "zip_extract.hpp"
#include <nativedns/build_identity.hpp>

#include <windows.h>
#include <shellapi.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <set>
#include <stdexcept>
#include <thread>
#include <vector>

namespace nd::updater {
namespace {

std::wstring quote_arg(const std::wstring& value) {
    std::wstring out = L"\"";
    size_t slashes = 0;
    for (wchar_t ch : value) {
        if (ch == L'\\') {
            ++slashes;
            continue;
        }
        out.append(ch == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        out.push_back(ch);
        slashes = 0;
    }
    out.append(slashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

std::wstring lower_name(const std::filesystem::path& p) {
    std::wstring s = p.filename().wstring();
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
        return c >= L'A' && c <= L'Z' ? static_cast<wchar_t>(c + 32) : c;
    });
    return s;
}

std::string narrow_utf8(const std::wstring& value) {
    if (value.empty())
        return {};
    const int n = WideCharToMultiByte(CP_UTF8,
                                      0,
                                      value.data(),
                                      static_cast<int>(value.size()),
                                      nullptr,
                                      0,
                                      nullptr,
                                      nullptr);
    if (n <= 0)
        return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::string text_utf8(bool ru, const char* en, const char* ru_text) {
    return ru ? std::string(ru_text) : std::string(en);
}

void copy_or_move_entry(const std::filesystem::path& src,
                        const std::filesystem::path& dst,
                        bool russian_ui) {
    std::error_code ec;
    std::filesystem::rename(src, dst, ec);
    if (!ec)
        return;
    // Cross-volume fallback (e.g. %TEMP% on C: -> portable install on D:).
    std::filesystem::copy(
        src,
        dst,
        std::filesystem::copy_options::recursive | std::filesystem::copy_options::overwrite_existing,
        ec);
    if (ec) {
        const std::string name = narrow_utf8(dst.filename().wstring());
        throw std::runtime_error(
            text_utf8(russian_ui,
                      "Portable update stage failed: cannot install updated entry ",
                      "Этап обновления (portable): не удалось установить обновлённый элемент ") +
            name + ": " + ec.message());
    }
}

void move_with_retry(const std::filesystem::path& src,
                     const std::filesystem::path& dst,
                     bool russian_ui,
                     int max_attempts = 40,
                     uint32_t retry_delay_ms = 200) {
    std::error_code ec;
    const int attempts = std::max(1, max_attempts);
    for (int attempt = 0; attempt < attempts; ++attempt) {
        ec.clear();
        std::filesystem::rename(src, dst, ec);
        if (!ec)
            return;
        if (attempt + 1 < attempts && retry_delay_ms > 0)
            std::this_thread::sleep_for(std::chrono::milliseconds(retry_delay_ms));
    }
    const std::string name = narrow_utf8(src.filename().wstring());
    throw std::runtime_error(
        text_utf8(russian_ui,
                  "Portable update stage failed: file or directory is locked and cannot be replaced (",
                  "Этап обновления (portable): файл или папка заняты другим процессом (") +
        name + "): " + ec.message());
}

std::wstring widen_ascii(const char* value) {
    if (!value)
        return {};
    std::wstring out;
    for (const char* p = value; *p; ++p)
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*p)));
    return out;
}

void run_hidden_helper(const std::filesystem::path& exe,
                       const std::wstring& args,
                       const std::filesystem::path& work_dir,
                       DWORD wait_ms) {
    std::wstring cmd = quote_arg(exe.wstring());
    if (!args.empty()) {
        cmd.push_back(L' ');
        cmd += args;
    }
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(exe.c_str(),
                       cmd.data(),
                       nullptr,
                       nullptr,
                       FALSE,
                       CREATE_NO_WINDOW,
                       nullptr,
                       work_dir.c_str(),
                       &si,
                       &pi)) {
        WaitForSingleObject(pi.hProcess, wait_ms);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

bool is_core_host_lock_free() {
    const std::wstring lock_name = L"Global\\" + widen_ascii(nd::build::core_instance_name);
    HANDLE mutex = CreateMutexW(nullptr, FALSE, lock_name.c_str());
    if (!mutex) {
        if (GetLastError() == ERROR_ACCESS_DENIED)
            return false;
        return true;
    }
    const bool free_now = GetLastError() != ERROR_ALREADY_EXISTS;
    CloseHandle(mutex);
    return free_now;
}

std::wstring text(bool ru, const wchar_t* en, const wchar_t* ru_text) {
    return ru ? std::wstring(ru_text) : std::wstring(en);
}

std::string format_local_timestamp(const SYSTEMTIME& st) {
    char buf[32]{};
    std::snprintf(buf,
                  sizeof(buf),
                  "[%02u.%02u.%04u %02u:%02u:%02u]",
                  static_cast<unsigned>(st.wDay),
                  static_cast<unsigned>(st.wMonth),
                  static_cast<unsigned>(st.wYear),
                  static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute),
                  static_cast<unsigned>(st.wSecond));
    return std::string(buf);
}

std::wstring format_log_filename_stamp(const SYSTEMTIME& st, DWORD pid) {
    char buf[48]{};
    std::snprintf(buf,
                  sizeof(buf),
                  "%02u%02u%02u-%02u%02u%04u-%lu",
                  static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute),
                  static_cast<unsigned>(st.wSecond),
                  static_cast<unsigned>(st.wDay),
                  static_cast<unsigned>(st.wMonth),
                  static_cast<unsigned>(st.wYear),
                  static_cast<unsigned long>(pid));
    return widen_ascii(buf);
}

bool try_prepare_log_dir(const std::filesystem::path& dir, const std::wstring& probe_name) {
    if (dir.empty())
        return false;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec || !std::filesystem::is_directory(dir, ec))
        return false;
    std::ofstream probe(dir / probe_name, std::ios::binary | std::ios::app);
    return probe.is_open();
}

} // namespace

bool wait_for_process_exit(uint32_t pid, uint32_t timeout_ms) {
    if (!pid || pid == GetCurrentProcessId())
        return true;
    HANDLE process = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!process)
        return true;
    const DWORD result = WaitForSingleObject(process, timeout_ms);
    CloseHandle(process);
    return result == WAIT_OBJECT_0;
}

void stop_core_host_gracefully(const std::filesystem::path& install_dir, uint32_t timeout_ms) {
    if (is_core_host_lock_free())
        return;
    std::error_code ec;
    const auto service_exe = install_dir / L"bin" / widen_ascii(nd::build::service_exe_name);
    if (std::filesystem::is_regular_file(service_exe, ec))
        run_hidden_helper(service_exe, L"--stop-service --quiet", install_dir, 10000);

    if (!is_core_host_lock_free()) {
        auto entry = install_dir / widen_ascii(nd::build::gui_exe_name);
        if (!std::filesystem::is_regular_file(entry, ec))
            entry = install_dir / L"NativeDNS.exe";
        if (std::filesystem::is_regular_file(entry, ec))
            run_hidden_helper(entry, L"--cli core shutdown --quiet", install_dir, 8000);
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (is_core_host_lock_free()) {
            // Brief settle pause so WinDivert64.sys and binary handles fully close.
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

void apply_portable_update(const std::filesystem::path& zip_path,
                           const std::filesystem::path& install_dir,
                           const std::filesystem::path& temp_work_dir,
                           bool russian_ui,
                           const StatusProgressCallback& progress,
                           int move_retries,
                           uint32_t retry_delay_ms) {
    auto report = [&](int pct, const std::wstring& msg) {
        if (progress)
            progress(pct, msg);
    };

    std::error_code ec;
    if (!std::filesystem::is_directory(install_dir, ec)) {
        throw std::runtime_error(
            text_utf8(russian_ui,
                      "Portable update stage failed: target installation directory does not exist.",
                      "Этап обновления (portable): целевая папка установки не существует."));
    }

    const auto staged_dir = temp_work_dir / L"staged";
    std::filesystem::remove_all(staged_dir, ec);
    std::filesystem::create_directories(staged_dir);

    report(15, text(russian_ui, L"Extracting update archive...", L"Распаковка архива обновления..."));
    extract_zip_archive(zip_path, staged_dir, [&](const ExtractProgress& p) {
        const int frac =
            p.bytes_total > 0
                ? static_cast<int>((p.bytes_done * 50ULL) / p.bytes_total)
                : (p.files_total > 0 ? static_cast<int>((p.files_done * 50ULL) / p.files_total) : 0);
        report(15 + std::clamp(frac, 0, 50),
               text(russian_ui, L"Extracting update archive...", L"Распаковка архива обновления..."));
    });

    const auto package_root = locate_package_root(staged_dir);
    for (const auto& required : {std::filesystem::path(L"NativeDNS.exe"),
                                 std::filesystem::path(L"bin") / L"NativeDNS.GUI.dll",
                                 std::filesystem::path(L"bin") / L"NativeDNS.CoreHost.dll",
                                 std::filesystem::path(L"bin") / L"drivers" / L"WinDivert64.sys"}) {
        if (!std::filesystem::is_regular_file(package_root / required, ec)) {
            throw std::runtime_error(
                text_utf8(russian_ui,
                          "Portable update stage failed: extracted update package is missing ",
                          "Этап обновления (portable): в распакованном архиве отсутствует файл ") +
                narrow_utf8(required.wstring()));
        }
    }

    // Ensure portable distribution marker is present in the staged payload.
    {
        std::ofstream marker(package_root / L"bin" / L"distribution", std::ios::binary | std::ios::trunc);
        marker << "portable\n";
    }

    report(70, text(russian_ui, L"Applying update files...", L"Применение файлов обновления..."));

    // Collect managed top-level entries from the new package (never touch logs/).
    std::vector<std::filesystem::path> new_entries;
    std::set<std::wstring> managed_names;
    for (const auto& item : std::filesystem::directory_iterator(package_root)) {
        const auto lname = lower_name(item.path());
        if (lname == L"logs" || lname == L"._update_backup")
            continue;
        new_entries.push_back(item.path());
        managed_names.insert(lname);
    }

    // Also retire legacy 0.4.x layout items when upgrading to the unified bin/ layout.
    static const std::set<std::wstring> legacy_managed = {
        L"nativedns.debug.exe",
        L"app",
        L"licenses",
        L"examples",
        L"platforms",
        L"styles",
        L"iconengines",
        L"imageformats",
        L"tls",
        L"generic",
        L"networkinformation"};
    for (const auto& legacy : legacy_managed)
        managed_names.insert(legacy);

    const auto backup_dir = install_dir / L"._update_backup";
    std::filesystem::remove_all(backup_dir, ec);
    std::filesystem::create_directories(backup_dir);

    std::vector<std::wstring> backed_up;
    std::vector<std::wstring> installed;
    try {
        // Phase 1: Move existing managed entries into backup (preserving logs/ and user files).
        for (const auto& item : std::filesystem::directory_iterator(install_dir)) {
            const auto name = item.path().filename().wstring();
            const auto lname = lower_name(item.path());
            if (lname == L"logs" || lname == L"._update_backup")
                continue;
            if (!managed_names.contains(lname))
                continue;
            move_with_retry(item.path(), backup_dir / name, russian_ui, move_retries, retry_delay_ms);
            backed_up.push_back(name);
        }

        report(82, text(russian_ui, L"Installing new version...", L"Установка новой версии..."));

        // Phase 2: Move or copy staged package entries into install_dir.
        for (const auto& src : new_entries) {
            const auto name = src.filename().wstring();
            installed.push_back(name);
            copy_or_move_entry(src, install_dir / name, russian_ui);
        }
    } catch (...) {
        // Rollback: remove partially installed entries and restore everything from backup_dir.
        for (const auto& name : installed)
            std::filesystem::remove_all(install_dir / name, ec);
        for (const auto& name : backed_up) {
            ec.clear();
            std::filesystem::rename(backup_dir / name, install_dir / name, ec);
        }
        std::filesystem::remove_all(backup_dir, ec);
        std::filesystem::remove_all(staged_dir, ec);
        throw;
    }

    report(94, text(russian_ui, L"Cleaning up temporary files...", L"Очистка временных файлов..."));
    std::filesystem::remove_all(backup_dir, ec);
    std::filesystem::remove_all(staged_dir, ec);
}

UpdaterLogPaths resolve_updater_log_paths(const std::filesystem::path& install_dir,
                                          const std::filesystem::path& fallback_dir) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    const std::wstring stamp = format_log_filename_stamp(st, GetCurrentProcessId());
    const std::wstring updater_name = L"NativeDNS-Updater-" + stamp + L".log";
    const std::wstring installer_name = L"NativeDNS-Setup-" + stamp + L".log";

    if (!install_dir.empty()) {
        const auto logs_dir = install_dir / L"logs";
        if (try_prepare_log_dir(logs_dir, updater_name))
            return {logs_dir / updater_name, logs_dir / installer_name};
    }

    std::error_code ec;
    const auto fb = fallback_dir.empty() ? std::filesystem::temp_directory_path(ec) : fallback_dir;
    if (!fb.empty() && try_prepare_log_dir(fb, updater_name))
        return {fb / updater_name, fb / installer_name};

    return {};
}

void append_updater_log(const std::filesystem::path& log_path, const std::string& message) {
    if (log_path.empty())
        return;
    try {
        std::error_code ec;
        if (log_path.has_parent_path())
            std::filesystem::create_directories(log_path.parent_path(), ec);
        std::ofstream out(log_path, std::ios::binary | std::ios::app);
        if (!out.is_open())
            return;
        SYSTEMTIME st{};
        GetLocalTime(&st);
        out << format_local_timestamp(st) << ' ' << message << "\r\n";
    } catch (...) {
    }
}

bool is_inno_setup_cancelled_exit_code(uint32_t exit_code) noexcept {
    return exit_code == 2;
}

std::string format_inno_setup_exit_error(uint32_t exit_code, bool russian_ui) {
    switch (exit_code) {
        case 1:
            return text_utf8(russian_ui,
                             "Installer stage failed: Setup failed to initialize (exit code 1).",
                             "Этап установки: не удалось инициализировать установщик (код 1).");
        case 2:
            return text_utf8(
                russian_ui,
                "Installer stage cancelled before installation started (UAC administrator prompt "
                "was declined or timed out, or setup was cancelled; exit code 2).",
                "Этап установки: установка отменена до начала (запрос прав администратора UAC был "
                "отклонён или истёк по времени, либо установка отменена; код 2).");
        case 3:
            return text_utf8(
                russian_ui,
                "Installer stage failed while preparing to install (exit code 3).",
                "Этап установки: критическая ошибка при подготовке к установке (код 3).");
        case 4:
            return text_utf8(
                russian_ui,
                "Installer stage failed with a fatal error during installation (exit code 4).",
                "Этап установки: критическая ошибка во время установки файлов (код 4).");
        case 5:
            return text_utf8(
                russian_ui,
                "Installer stage cancelled by the user during installation (exit code 5).",
                "Этап установки: установка прервана пользователем во время выполнения (код 5).");
        case 6:
            return text_utf8(
                russian_ui,
                "Installer stage was terminated by the debugger or system (exit code 6).",
                "Этап установки: процесс установщика был принудительно завершён (код 6).");
        case 7:
            return text_utf8(
                russian_ui,
                "Installer stage failed while preparing to install; a system restart is required "
                "(exit code 7).",
                "Этап установки: ошибка подготовки к установке, требуется перезагрузка компьютера "
                "(код 7).");
        case 8:
            return text_utf8(
                russian_ui,
                "Installer stage failed during installation; a system restart is required to "
                "complete changes (exit code 8).",
                "Этап установки: ошибка во время установки, требуется перезагрузка компьютера "
                "(код 8).");
        default:
            return text_utf8(
                       russian_ui,
                       "Installer stage failed: NativeDNS installer exited with unexpected code ",
                       "Этап установки: установщик NativeDNS завершился с непредвиденным кодом ") +
                   std::to_string(exit_code) + ".";
    }
}

std::wstring build_inno_setup_arguments(const std::filesystem::path& install_dir,
                                        const std::filesystem::path& log_path) {
    std::wstring args = L"/SILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /DIR=" +
                        quote_arg(install_dir.wstring());
    if (!log_path.empty())
        args += L" /LOG=" + quote_arg(log_path.wstring());
    return args;
}

void run_executable_installer(const std::filesystem::path& setup_exe,
                              const std::filesystem::path& install_dir,
                              bool russian_ui,
                              const std::filesystem::path& installer_log_path,
                              const std::filesystem::path& updater_log_path) {
    const std::wstring params = build_inno_setup_arguments(install_dir, installer_log_path);
    append_updater_log(updater_log_path,
                       "Launching installer: exe=\"" + narrow_utf8(setup_exe.wstring()) +
                           "\" install_dir=\"" + narrow_utf8(install_dir.wstring()) +
                           "\" installer_log=\"" +
                           narrow_utf8(installer_log_path.wstring()) + "\"");

    SHELLEXECUTEINFOW info{sizeof(info)};
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = L"runas";
    info.lpFile = setup_exe.c_str();
    info.lpParameters = params.c_str();
    info.lpDirectory = setup_exe.parent_path().c_str();
    info.nShow = SW_SHOWNORMAL;

    if (!ShellExecuteExW(&info)) {
        const DWORD err = GetLastError();
        append_updater_log(updater_log_path,
                           "ShellExecuteExW failed: Win32=" + std::to_string(err));
        if (err == ERROR_CANCELLED) {
            throw UpdateCancelledError(
                text_utf8(russian_ui,
                          "Installer stage cancelled: administrator elevation (UAC) was declined "
                          "or timed out.",
                          "Этап установки: запрос прав администратора (UAC) был отклонён или "
                          "истёк по времени."),
                0);
        }
        throw std::runtime_error(
            text_utf8(russian_ui,
                      "Installer stage failed: cannot start NativeDNS installer (Win32=",
                      "Этап установки: не удалось запустить установщик NativeDNS (Win32=") +
            std::to_string(err) + ").");
    }
    if (!info.hProcess) {
        append_updater_log(updater_log_path, "Installer did not return a process handle.");
        throw std::runtime_error(
            text_utf8(russian_ui,
                      "Installer stage failed: installer did not return a process handle.",
                      "Этап установки: система не вернула дескриптор процесса установщика."));
    }

    WaitForSingleObject(info.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(info.hProcess, &exit_code);
    CloseHandle(info.hProcess);
    append_updater_log(updater_log_path,
                       "Installer process exited with code " + std::to_string(exit_code));
    if (exit_code != 0) {
        const auto code = static_cast<uint32_t>(exit_code);
        const std::string message = format_inno_setup_exit_error(code, russian_ui);
        if (is_inno_setup_cancelled_exit_code(code))
            throw UpdateCancelledError(message, code);
        throw std::runtime_error(message);
    }
}

void relaunch_application(const std::filesystem::path& install_dir,
                          const std::wstring& extra_args,
                          bool russian_ui) {
    const auto exe = install_dir / widen_ascii(nd::build::gui_exe_name);
    std::wstring cmd = quote_arg(exe.wstring());
    if (!extra_args.empty()) {
        cmd.push_back(L' ');
        cmd += extra_args;
    }
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(),
                        cmd.data(),
                        nullptr,
                        nullptr,
                        FALSE,
                        0,
                        nullptr,
                        install_dir.c_str(),
                        &si,
                        &pi)) {
        const DWORD err = GetLastError();
        throw std::runtime_error(
            text_utf8(russian_ui,
                      "Relaunch stage failed: updated NativeDNS could not be started (Win32=",
                      "Этап перезапуска: не удалось запустить обновлённый NativeDNS (Win32=") +
            std::to_string(err) + ").");
    }
    (void)AllowSetForegroundWindow(pi.dwProcessId);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

} // namespace nd::updater
