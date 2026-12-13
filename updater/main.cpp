#include "apply_update.hpp"
#include <nativedns/build_identity.hpp>

#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#pragma comment(linker, \
    "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace {

constexpr UINT kMsgProgress = WM_APP + 1;
constexpr UINT kMsgFinished = WM_APP + 2;

struct Options {
    std::wstring mode;
    std::filesystem::path install_dir;
    std::filesystem::path package_path;
    uint32_t wait_pid = 0;
    std::wstring relaunch_args;
    bool russian = false;
    bool cleanup_package = false;
    bool quiet = false;
    bool layout_check = false;
};

struct UiState {
    HWND hwnd = nullptr;
    HWND label = nullptr;
    HWND bar = nullptr;
    HFONT font = nullptr;
    std::mutex mutex;
    std::wstring status_text;
    int percent = 0;
    bool failed = false;
    bool cancelled = false;
    bool relaunched_previous = false;
    std::wstring error_text;
};

std::wstring widen_ascii(const char* value) {
    if (!value)
        return {};
    std::wstring out;
    for (const char* p = value; *p; ++p)
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*p)));
    return out;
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

std::wstring widen_utf8(const std::string& text) {
    if (text.empty())
        return {};
    const int n = MultiByteToWideChar(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (n <= 0)
        return std::wstring(text.begin(), text.end());
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), n);
    return out;
}

void write_stdout(const char* text) {
    const HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        (void)WriteFile(h, text, static_cast<DWORD>(std::strlen(text)), &written, nullptr);
    }
}

void schedule_self_cleanup() {
    wchar_t path[32768]{};
    const DWORD n = GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    if (!n || n >= std::size(path))
        return;
    const std::filesystem::path exe(path, path + n);
    const auto parent = exe.parent_path();
    const auto name = parent.filename().wstring();
    if (name.starts_with(L"NativeDNS-Updater-")) {
        (void)MoveFileExW(exe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        (void)MoveFileExW(parent.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

LRESULT CALLBACK window_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* state = reinterpret_cast<UiState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            const auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return 0;
        }
        case kMsgProgress: {
            if (state) {
                std::wstring text;
                int pct = 0;
                {
                    std::lock_guard lock(state->mutex);
                    text = state->status_text;
                    pct = state->percent;
                }
                if (state->label)
                    SetWindowTextW(state->label, text.c_str());
                if (state->bar) {
                    if (pct < 0) {
                        const LONG_PTR style = GetWindowLongPtrW(state->bar, GWL_STYLE);
                        if ((style & PBS_MARQUEE) == 0) {
                            SetWindowLongPtrW(state->bar, GWL_STYLE, style | PBS_MARQUEE);
                            SendMessageW(state->bar, PBM_SETMARQUEE, TRUE, 30);
                        }
                    } else {
                        const LONG_PTR style = GetWindowLongPtrW(state->bar, GWL_STYLE);
                        if ((style & PBS_MARQUEE) != 0) {
                            SendMessageW(state->bar, PBM_SETMARQUEE, FALSE, 0);
                            SetWindowLongPtrW(state->bar, GWL_STYLE, style & ~PBS_MARQUEE);
                        }
                        SendMessageW(state->bar, PBM_SETPOS, static_cast<WPARAM>(pct), 0);
                    }
                }
            }
            return 0;
        }
        case kMsgFinished: {
            DestroyWindow(hwnd);
            return 0;
        }
        case WM_CLOSE:
            // Do not allow closing mid-update while files are being swapped.
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

Options parse_options() {
    Options opt;
    int argc = 0;
    auto** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv)
        throw std::runtime_error("Cannot parse updater command line");
    std::vector<std::wstring> args;
    for (int i = 1; i < argc; ++i)
        args.emplace_back(argv[i]);
    LocalFree(argv);

    for (size_t i = 0; i < args.size(); ++i) {
        const auto& a = args[i];
        if (a == L"--layout-check" || a == L"--version")
            opt.layout_check = true;
        else if (a == L"--quiet")
            opt.quiet = true;
        else if (a == L"--cleanup-package")
            opt.cleanup_package = true;
        else if (a == L"--mode" && i + 1 < args.size())
            opt.mode = args[++i];
        else if (a == L"--install-dir" && i + 1 < args.size())
            opt.install_dir = args[++i];
        else if (a == L"--package" && i + 1 < args.size())
            opt.package_path = args[++i];
        else if (a == L"--wait-pid" && i + 1 < args.size())
            opt.wait_pid = static_cast<uint32_t>(std::stoul(args[++i]));
        else if (a == L"--relaunch-args" && i + 1 < args.size())
            opt.relaunch_args = args[++i];
        else if (a == L"--lang" && i + 1 < args.size())
            opt.russian = (args[++i] == L"ru");
    }
    return opt;
}

} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    Options opt;
    try {
        opt = parse_options();
    } catch (const std::exception& e) {
        MessageBoxW(nullptr, widen_utf8(e.what()).c_str(), L"NativeDNS Updater", MB_OK | MB_ICONERROR);
        return 2;
    }

    if (opt.layout_check) {
        write_stdout("NativeDNS Updater\n");
        return 0;
    }

    if ((opt.mode != L"portable" && opt.mode != L"executable") || opt.install_dir.empty() ||
        opt.package_path.empty()) {
        if (!opt.quiet) {
            const wchar_t* msg =
                opt.russian
                    ? L"Updater.exe запускается автоматически из окна «Проверить обновления» в NativeDNS."
                    : L"Updater.exe is launched automatically from NativeDNS Check for updates.";
            MessageBoxW(nullptr, msg, L"NativeDNS Updater", MB_OK | MB_ICONINFORMATION);
        }
        return 1;
    }

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_PROGRESS_CLASS};
    InitCommonControlsEx(&icc);

    UiState ui;
    const wchar_t* cls_name = L"NativeDNSUpdaterWindow";
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = &window_proc;
    wc.hInstance = instance;
    wc.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(1));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = cls_name;
    RegisterClassExW(&wc);

    const int width = 440;
    const int height = 135;
    const int x = (GetSystemMetrics(SM_CXSCREEN) - width) / 2;
    const int y = (GetSystemMetrics(SM_CYSCREEN) - height) / 2;
    const std::wstring title_str =
        opt.russian ? (L"Обновление " + widen_ascii(nd::build::app_name))
                    : (L"Updating " + widen_ascii(nd::build::app_name));
    const wchar_t* title = title_str.c_str();

    ui.hwnd = CreateWindowExW(WS_EX_APPWINDOW,
                              cls_name,
                              title,
                              WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                              x,
                              y,
                              width,
                              height,
                              nullptr,
                              nullptr,
                              instance,
                              &ui);

    ui.font = CreateFontW(-14,
                          0,
                          0,
                          0,
                          FW_NORMAL,
                          FALSE,
                          FALSE,
                          FALSE,
                          DEFAULT_CHARSET,
                          OUT_DEFAULT_PRECIS,
                          CLIP_DEFAULT_PRECIS,
                          CLEARTYPE_QUALITY,
                          DEFAULT_PITCH | FF_SWISS,
                          L"Segoe UI");

    const wchar_t* initial = opt.russian ? L"Ожидание закрытия NativeDNS..." : L"Waiting for NativeDNS to close...";
    ui.label = CreateWindowExW(0,
                               L"STATIC",
                               initial,
                               WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX,
                               18,
                               18,
                               width - 44,
                               24,
                               ui.hwnd,
                               nullptr,
                               instance,
                               nullptr);
    ui.bar = CreateWindowExW(0,
                             PROGRESS_CLASSW,
                             nullptr,
                             WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
                             18,
                             52,
                             width - 44,
                             24,
                             ui.hwnd,
                             nullptr,
                             instance,
                             nullptr);
    if (ui.font)
        SendMessageW(ui.label, WM_SETFONT, reinterpret_cast<WPARAM>(ui.font), TRUE);
    SendMessageW(ui.bar, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

    if (!opt.quiet) {
        ShowWindow(ui.hwnd, SW_SHOWNORMAL);
        UpdateWindow(ui.hwnd);
    }

    const auto log_paths = nd::updater::resolve_updater_log_paths(opt.install_dir);
    nd::updater::append_updater_log(
        log_paths.updater_log,
        "Updater started: mode=" + narrow_utf8(opt.mode) +
            " install_dir=\"" + narrow_utf8(opt.install_dir.wstring()) +
            "\" package=\"" + narrow_utf8(opt.package_path.wstring()) +
            "\" wait_pid=" + std::to_string(opt.wait_pid) +
            " lang=" + (opt.russian ? "ru" : "en") +
            " cleanup_package=" + (opt.cleanup_package ? "1" : "0") +
            " installer_log=\"" + narrow_utf8(log_paths.installer_log.wstring()) + "\"");

    auto post_progress = [&](int pct, const std::wstring& status) {
        {
            std::lock_guard lock(ui.mutex);
            ui.percent = pct;
            ui.status_text = status;
        }
        PostMessageW(ui.hwnd, kMsgProgress, 0, 0);
    };

    std::jthread worker([&] {
        try {
            post_progress(5,
                          opt.russian ? L"Ожидание закрытия NativeDNS..."
                                      : L"Waiting for NativeDNS to close...");
            nd::updater::append_updater_log(
                log_paths.updater_log,
                "Waiting for NativeDNS GUI exit (pid=" + std::to_string(opt.wait_pid) + ")");
            const bool exited = nd::updater::wait_for_process_exit(opt.wait_pid, 15000);
            nd::updater::append_updater_log(
                log_paths.updater_log,
                exited ? "NativeDNS GUI process exited." : "Timed out waiting for NativeDNS GUI exit.");

            nd::updater::append_updater_log(log_paths.updater_log, "Stopping CoreHost gracefully...");
            nd::updater::stop_core_host_gracefully(opt.install_dir, 12000);
            nd::updater::append_updater_log(log_paths.updater_log, "CoreHost stop phase finished.");

            if (opt.mode == L"executable") {
                post_progress(-1,
                              opt.russian ? L"Запуск установщика NativeDNS..."
                                          : L"Running NativeDNS installer...");
                nd::updater::run_executable_installer(opt.package_path,
                                                      opt.install_dir,
                                                      opt.russian,
                                                      log_paths.installer_log,
                                                      log_paths.updater_log);
            } else {
                const auto work_dir =
                    std::filesystem::temp_directory_path() /
                    (L"NativeDNS-Updater-Work-" + std::to_wstring(GetCurrentProcessId()));
                nd::updater::append_updater_log(
                    log_paths.updater_log,
                    "Applying portable update: work_dir=\"" + narrow_utf8(work_dir.wstring()) +
                        "\"");
                nd::updater::apply_portable_update(
                    opt.package_path, opt.install_dir, work_dir, opt.russian, post_progress);
                std::error_code ec;
                std::filesystem::remove_all(work_dir, ec);
                nd::updater::append_updater_log(log_paths.updater_log, "Portable update applied.");
            }

            if (opt.cleanup_package) {
                std::error_code ec;
                std::filesystem::remove(opt.package_path, ec);
                nd::updater::append_updater_log(
                    log_paths.updater_log,
                    ec ? ("Package cleanup failed: " + ec.message()) : "Package cleanup finished.");
            }

            post_progress(100,
                          opt.russian ? L"Запуск обновлённого NativeDNS..."
                                      : L"Starting updated NativeDNS...");
            nd::updater::append_updater_log(log_paths.updater_log, "Relaunching NativeDNS...");
            nd::updater::relaunch_application(opt.install_dir, opt.relaunch_args, opt.russian);
            nd::updater::append_updater_log(log_paths.updater_log, "Updater finished successfully.");
        } catch (const nd::updater::UpdateCancelledError& error) {
            nd::updater::append_updater_log(log_paths.updater_log,
                                            std::string("Updater cancelled: ") + error.what());
            bool relaunched = false;
            try {
                post_progress(100,
                              opt.russian ? L"Возврат к текущей версии NativeDNS..."
                                          : L"Restarting current NativeDNS...");
                nd::updater::relaunch_application(
                    opt.install_dir, opt.relaunch_args, opt.russian);
                relaunched = true;
                nd::updater::append_updater_log(
                    log_paths.updater_log, "Previous NativeDNS version relaunched after cancel.");
            } catch (const std::exception& relaunch_err) {
                nd::updater::append_updater_log(
                    log_paths.updater_log,
                    std::string("Failed to relaunch NativeDNS after cancel: ") +
                        relaunch_err.what());
            }
            std::lock_guard lock(ui.mutex);
            ui.failed = true;
            ui.cancelled = true;
            ui.relaunched_previous = relaunched;
            ui.error_text = widen_utf8(error.what());
        } catch (const std::exception& error) {
            nd::updater::append_updater_log(log_paths.updater_log,
                                            std::string("Updater failed: ") + error.what());
            std::lock_guard lock(ui.mutex);
            ui.failed = true;
            ui.error_text = widen_utf8(error.what());
        }
        PostMessageW(ui.hwnd, kMsgFinished, 0, 0);
    });

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (worker.joinable())
        worker.join();
    if (ui.font)
        DeleteObject(ui.font);

    schedule_self_cleanup();

    if (ui.failed) {
        if (!opt.quiet) {
            std::wstring body;
            if (ui.cancelled) {
                const std::wstring prefix =
                    opt.russian ? L"Обновление не было установлено:\n\n"
                                : L"The update was not installed:\n\n";
                body = prefix + ui.error_text;
                if (ui.relaunched_previous) {
                    body += opt.russian
                                ? L"\n\nПредыдущая версия NativeDNS запущена снова. Вы можете "
                                  L"повторить установку через «Проверить обновления»."
                                : L"\n\nThe previous version of NativeDNS has been restarted. You "
                                  L"can retry via \"Check for updates\".";
                } else {
                    body += opt.russian
                                ? L"\n\nНе удалось автоматически перезапустить NativeDNS. "
                                  L"Запустите приложение вручную и повторите установку через "
                                  L"«Проверить обновления»."
                                : L"\n\nCould not restart NativeDNS automatically. Please start "
                                  L"it manually and retry via \"Check for updates\".";
                }
            } else {
                const std::wstring prefix =
                    opt.russian ? L"Не удалось установить обновление:\n\n"
                                : L"Failed to apply the update:\n\n";
                body = prefix + ui.error_text;
            }
            if (!log_paths.updater_log.empty()) {
                body += opt.russian ? L"\n\nЛог обновления:\n" : L"\n\nUpdater log:\n";
                body += log_paths.updater_log.wstring();
            }
            if (opt.mode == L"executable" && !log_paths.installer_log.empty()) {
                std::error_code ec;
                if (std::filesystem::is_regular_file(log_paths.installer_log, ec)) {
                    body += opt.russian ? L"\nЛог установщика:\n" : L"\nInstaller log:\n";
                    body += log_paths.installer_log.wstring();
                }
            }
            MessageBoxW(nullptr,
                        body.c_str(),
                        title,
                        MB_OK | (ui.cancelled ? MB_ICONWARNING : MB_ICONERROR) | MB_SETFOREGROUND);
        }
        return 1;
    }
    return 0;
}
