#include <nativedns/autostart.hpp>
#include <nativedns/build_identity.hpp>
#include <nativedns/config.hpp>
#include <nativedns/ipc.hpp>
#include <nativedns/platform.hpp>
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <taskschd.h>
#include <oleauto.h>
#include <algorithm>
#include <chrono>
#include <fstream>
#include <set>
#include <thread>
#include <vector>

namespace nd {
namespace {
constexpr wchar_t run_subkey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
constexpr wchar_t legacy_core_task_name[] = L"NativeDNS Core";
constexpr wchar_t legacy_gui_task_name[] = L"NativeDNS GUI";

std::wstring quote_argument(const std::wstring& value) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (const wchar_t character : value) {
        if (character == L'\\') {
            ++slashes;
            continue;
        }
        if (character == L'\"') {
            result.append(slashes * 2 + 1, L'\\');
            result.push_back(character);
            slashes = 0;
            continue;
        }
        result.append(slashes, L'\\');
        slashes = 0;
        result.push_back(character);
    }
    result.append(slashes * 2, L'\\');
    result.push_back(L'\"');
    return result;
}

template <class T> struct ComPtr {
    T* value = nullptr;
    ~ComPtr() {
        if (value)
            value->Release();
    }
    ComPtr() = default;
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    T** put() {
        return &value;
    }
    T* operator->() const {
        return value;
    }
};

struct Bstr {
    BSTR value = nullptr;
    explicit Bstr(const wchar_t* text) : value(SysAllocString(text)) {
    }
    ~Bstr() {
        SysFreeString(value);
    }
};

struct ComApartment {
    bool initialized = false;
    ComApartment() {
        const HRESULT result = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (SUCCEEDED(result))
            initialized = true;
    }
    ~ComApartment() {
        if (initialized)
            CoUninitialize();
    }
};

struct UniqueHandle {
    HANDLE value = nullptr;
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) : value(handle) {
    }
    ~UniqueHandle() {
        if (value)
            CloseHandle(value);
    }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : value(other.value) {
        other.value = nullptr;
    }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            if (value)
                CloseHandle(value);
            value = other.value;
            other.value = nullptr;
        }
        return *this;
    }
    explicit operator bool() const noexcept {
        return value != nullptr;
    }
};

bool equals_icase(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size())
        return false;
    return CompareStringOrdinal(a.data(),
                                static_cast<int>(a.size()),
                                b.data(),
                                static_cast<int>(b.size()),
                                TRUE) == CSTR_EQUAL;
}

std::wstring lower_ascii(std::wstring s) {
    for (wchar_t& ch : s) {
        if (ch >= L'A' && ch <= L'Z')
            ch = static_cast<wchar_t>(ch + 32);
    }
    return s;
}

std::filesystem::path normalize_for_compare(const std::filesystem::path& path) {
    if (path.empty())
        return {};
    std::error_code ec;
    auto canonical = std::filesystem::weakly_canonical(path, ec);
    if (ec)
        canonical = std::filesystem::absolute(path, ec);
    if (ec)
        canonical = path;
    canonical = canonical.lexically_normal();
    std::wstring text = canonical.wstring();
    while (text.size() > 3 && (text.back() == L'\\' || text.back() == L'/'))
        text.pop_back();
    if (text.size() == 2 && text[1] == L':')
        text.push_back(L'\\');
    return std::filesystem::path(text);
}

bool paths_equal(const std::filesystem::path& a, const std::filesystem::path& b) {
    const auto na = normalize_for_compare(a);
    const auto nb = normalize_for_compare(b);
    if (na.empty() || nb.empty())
        return false;
    return equals_icase(na.wstring(), nb.wstring());
}

bool is_same_or_subpath(const std::filesystem::path& parent, const std::filesystem::path& child) {
    const auto np = normalize_for_compare(parent);
    const auto nc = normalize_for_compare(child);
    if (np.empty() || nc.empty())
        return false;
    const std::wstring ps = np.wstring();
    const std::wstring cs = nc.wstring();
    if (equals_icase(ps, cs))
        return true;
    if (cs.size() <= ps.size())
        return false;
    if (!equals_icase(std::wstring_view(cs).substr(0, ps.size()), ps))
        return false;
    return ps.back() == L'\\' || cs[ps.size()] == L'\\' || cs[ps.size()] == L'/';
}

bool is_reparse_point(const std::filesystem::path& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::filesystem::path candidate_root_from_exe(const std::filesystem::path& exe_path) {
    if (exe_path.empty())
        return {};
    const auto parent = exe_path.parent_path();
    if (equals_icase(parent.filename().wstring(), L"bin")) {
        const auto parent2 = parent.parent_path();
        if (equals_icase(parent2.filename().wstring(), L"app"))
            return parent2.parent_path();
        return parent2;
    }
    return parent;
}

std::vector<std::filesystem::path> collect_legacy_task_roots() {
    std::vector<std::filesystem::path> roots;
    try {
        ComApartment apartment;
        ComPtr<ITaskService> service;
        if (FAILED(CoCreateInstance(
                CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(service.put()))))
            return roots;
        VARIANT empty;
        VariantInit(&empty);
        if (FAILED(service->Connect(empty, empty, empty, empty)))
            return roots;
        ComPtr<ITaskFolder> root;
        Bstr folder(L"\\");
        if (!folder.value || FAILED(service->GetFolder(folder.value, root.put())))
            return roots;
        for (const wchar_t* task_name : {legacy_core_task_name, legacy_gui_task_name}) {
            Bstr name(task_name);
            ComPtr<IRegisteredTask> task;
            if (!name.value || FAILED(root->GetTask(name.value, task.put())))
                continue;
            ComPtr<ITaskDefinition> def;
            if (FAILED(task->get_Definition(def.put())))
                continue;
            ComPtr<IActionCollection> actions;
            if (FAILED(def->get_Actions(actions.put())))
                continue;
            LONG count = 0;
            if (FAILED(actions->get_Count(&count)))
                continue;
            for (LONG i = 1; i <= count; ++i) {
                ComPtr<IAction> action;
                if (FAILED(actions->get_Item(i, action.put())))
                    continue;
                ComPtr<IExecAction> exec;
                if (FAILED(action->QueryInterface(IID_PPV_ARGS(exec.put()))))
                    continue;
                BSTR exe_bstr = nullptr;
                if (SUCCEEDED(exec->get_Path(&exe_bstr)) && exe_bstr) {
                    const std::filesystem::path exe_path(exe_bstr);
                    SysFreeString(exe_bstr);
                    if (!exe_path.empty())
                        roots.push_back(candidate_root_from_exe(exe_path));
                }
            }
        }
    } catch (...) {
    }
    return roots;
}

bool has_core_host_cmdline_flag(HANDLE process) {
    struct NtUnicodeString {
        USHORT length = 0;
        USHORT max_length = 0;
        PWSTR buffer = nullptr;
    };
    using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const auto query_fn = []() -> NtQueryInformationProcessFn {
        if (const auto ntdll = GetModuleHandleW(L"ntdll.dll"))
            return reinterpret_cast<NtQueryInformationProcessFn>(
                GetProcAddress(ntdll, "NtQueryInformationProcess"));
        return nullptr;
    }();
    if (!query_fn)
        return false;
    constexpr ULONG process_command_line_information = 60;
    constexpr LONG status_info_length_mismatch = static_cast<LONG>(0xC0000004L);
    constexpr LONG status_buffer_too_small = static_cast<LONG>(0xC0000023L);
    ULONG bytes = 4096;
    std::vector<BYTE> storage(bytes);
    ULONG needed = 0;
    LONG status = query_fn(process, process_command_line_information, storage.data(), bytes, &needed);
    if ((status == status_info_length_mismatch || status == status_buffer_too_small) &&
        needed > bytes && needed <= 256 * 1024) {
        storage.resize(needed);
        status = query_fn(process, process_command_line_information, storage.data(), needed, &needed);
    }
    if (status < 0)
        return false;
    const auto* text = reinterpret_cast<const NtUnicodeString*>(storage.data());
    if (!text->buffer || !text->length)
        return false;
    const std::wstring cmdline(text->buffer, text->length / sizeof(wchar_t));
    int argc = 0;
    auto** argv = CommandLineToArgvW(cmdline.c_str(), &argc);
    if (!argv)
        return false;
    bool core = false;
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--core-host") == 0 || _wcsicmp(argv[i], L"--service") == 0) {
            core = true;
            break;
        }
    }
    LocalFree(argv);
    return core;
}

struct LegacyProcessInfo {
    DWORD pid = 0;
    UniqueHandle handle;
    std::filesystem::path root_dir;
    bool is_core = false;
};

bool is_legacy_corehost_exe_name(std::wstring_view name) {
    return equals_icase(name, L"NativeDNS.CoreHost.exe") ||
           equals_icase(name, L"NativeDNSCoreHost.exe");
}

bool is_legacy_process_exe_name(std::wstring_view name) {
    return equals_icase(name, L"NativeDNS.exe") || equals_icase(name, L"NativeDNS.Debug.exe") ||
           equals_icase(name, L"NativeDNS.GUI.exe") || is_legacy_corehost_exe_name(name);
}

std::vector<LegacyProcessInfo> find_legacy_processes(const std::filesystem::path& current_install_dir) {
    std::vector<LegacyProcessInfo> result;
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (snap.value == INVALID_HANDLE_VALUE) {
        snap.value = nullptr;
        return result;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snap.value, &entry))
        return result;
    const DWORD self_pid = GetCurrentProcessId();
    do {
        if (!entry.th32ProcessID || entry.th32ProcessID == self_pid)
            continue;
        if (!is_legacy_process_exe_name(entry.szExeFile))
            continue;
        UniqueHandle proc(OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
            FALSE,
            entry.th32ProcessID));
        if (!proc)
            proc.value = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
        if (!proc)
            continue;
        std::wstring image(32768, L'\0');
        DWORD length = static_cast<DWORD>(image.size());
        if (!QueryFullProcessImageNameW(proc.value, 0, image.data(), &length) || !length)
            continue;
        image.resize(length);
        const std::filesystem::path root = candidate_root_from_exe(image);
        if (!current_install_dir.empty() && paths_equal(root, current_install_dir))
            continue;
        const bool is_core =
            is_legacy_corehost_exe_name(entry.szExeFile) || has_core_host_cmdline_flag(proc.value);
        result.push_back({entry.th32ProcessID, std::move(proc), root, is_core});
    } while (Process32NextW(snap.value, &entry));
    return result;
}

bool is_core_host_mutex_free() {
    HANDLE mutex = CreateMutexW(nullptr, FALSE, L"Global\\NativeDNS.CoreHost.Instance.v1");
    if (!mutex)
        return GetLastError() != ERROR_ACCESS_DENIED;
    const bool free_now = GetLastError() != ERROR_ALREADY_EXISTS;
    CloseHandle(mutex);
    return free_now;
}

bool is_protected_folder(const std::filesystem::path& candidate_dir) {
    static const KNOWNFOLDERID kKnownFolders[] = {
        FOLDERID_Desktop,
        FOLDERID_Downloads,
        FOLDERID_Documents,
        FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX86,
        FOLDERID_Windows,
        FOLDERID_ProgramData,
        FOLDERID_Profile,
        FOLDERID_LocalAppData,
        FOLDERID_RoamingAppData,
    };
    for (const auto& id : kKnownFolders) {
        PWSTR known = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &known)) && known) {
            const std::filesystem::path p(known);
            CoTaskMemFree(known);
            if (paths_equal(candidate_dir, p))
                return true;
        }
    }
    std::error_code ec;
    const auto temp = std::filesystem::temp_directory_path(ec);
    if (!ec && paths_equal(candidate_dir, temp))
        return true;
    return false;
}

void clear_readonly_attributes_recursive(const std::filesystem::path& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES)
        return;
    if (attrs & FILE_ATTRIBUTE_READONLY)
        (void)SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        std::error_code ec;
        for (const auto& item : std::filesystem::directory_iterator(
                 path, std::filesystem::directory_options::skip_permission_denied, ec)) {
            clear_readonly_attributes_recursive(item.path());
        }
    }
}

bool remove_path_with_retry(const std::filesystem::path& target) {
    std::error_code ec;
    if (!std::filesystem::exists(target, ec) && !std::filesystem::is_symlink(target, ec))
        return true;
    for (int attempt = 0; attempt < 5; ++attempt) {
        clear_readonly_attributes_recursive(target);
        ec.clear();
        std::filesystem::remove_all(target, ec);
        if (!ec)
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return !std::filesystem::exists(target, ec);
}

bool has_legacy_portable_markers(const std::filesystem::path& dir) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(dir / L"NativeDNS.exe", ec))
        return false;
    if (std::filesystem::exists(dir / L".git", ec) ||
        std::filesystem::is_regular_file(dir / L"unins000.exe", ec))
        return false;

    const auto dist = dir / L"bin" / L"distribution";
    if (std::filesystem::is_regular_file(dist, ec)) {
        std::ifstream input(dist, std::ios::binary);
        std::string content;
        std::getline(input, content);
        while (!content.empty() && (content.back() == '\r' || content.back() == '\n' ||
                                    content.back() == ' ' || content.back() == '\t'))
            content.pop_back();
        for (char& ch : content) {
            if (ch >= 'A' && ch <= 'Z')
                ch = static_cast<char>(ch + 32);
        }
        if (content != "portable")
            return false;
    }

    const bool layout_049 =
        std::filesystem::is_regular_file(dir / L"bin" / L"NativeDNS.GUI.dll", ec) &&
        std::filesystem::is_regular_file(dir / L"bin" / L"NativeDNS.CoreHost.dll", ec);
    const bool layout_04x =
        std::filesystem::is_regular_file(dir / L"app" / L"bin" / L"NativeDNS.CoreHost.exe", ec) &&
        std::filesystem::is_regular_file(dir / L"app" / L"bin" / L"NativeDNS.GUI.exe", ec);
    return layout_049 || layout_04x;
}

bool is_allowlisted_portable_file(const std::wstring& lower) {
    static const std::set<std::wstring> kFiles = {
        L"nativedns.exe",
        L"nativedns.debug.exe",
        L"updater.exe",
        L"qt.conf",
        L"readme.md",
        L"third_party_notices.md",
        L"sha256sums.txt",
        L"._update_backup",
    };
    return kFiles.contains(lower);
}

bool is_allowlisted_portable_dir(const std::wstring& lower) {
    static const std::set<std::wstring> kDirs = {
        L"bin",
        L"app",
        L"docs",
        L"logs",
        L"licenses",
        L"examples",
        L"platforms",
        L"styles",
        L"iconengines",
        L"imageformats",
        L"tls",
        L"generic",
        L"networkinformation",
    };
    return kDirs.contains(lower);
}
} // namespace

void enable_autostart(const std::filesystem::path&,
                      const std::filesystem::path&,
                      const std::filesystem::path& gui_executable) {
    const auto gui = gui_executable.empty() ? platform::gui_entrypoint() : gui_executable;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(gui, ec))
        throw Error("AUTOSTART", "NativeDNS GUI executable does not exist");
    const auto abs_gui = std::filesystem::absolute(gui).lexically_normal();
    const std::wstring command = quote_argument(abs_gui.wstring()) + L" --background";

    HKEY key = nullptr;
    const LONG open_rc = RegCreateKeyExW(
        HKEY_CURRENT_USER, run_subkey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr);
    if (open_rc != ERROR_SUCCESS)
        throw Error("AUTOSTART", "Cannot open HKCU Run key: Win32=" + std::to_string(open_rc));
    const DWORD bytes = static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t));
    const auto value_name = widen(nd::build::run_registry_value);
    const LONG set_rc = RegSetValueExW(
        key, value_name.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(command.c_str()), bytes);
    RegCloseKey(key);
    if (set_rc != ERROR_SUCCESS)
        throw Error("AUTOSTART", "Cannot write HKCU Run value: Win32=" + std::to_string(set_rc));
}

void disable_autostart() {
    HKEY key = nullptr;
    const LONG open_rc = RegOpenKeyExW(HKEY_CURRENT_USER, run_subkey, 0, KEY_SET_VALUE, &key);
    if (open_rc == ERROR_FILE_NOT_FOUND)
        return;
    if (open_rc != ERROR_SUCCESS)
        throw Error("AUTOSTART", "Cannot open HKCU Run key: Win32=" + std::to_string(open_rc));
    const auto value_name = widen(nd::build::run_registry_value);
    const LONG del_rc = RegDeleteValueW(key, value_name.c_str());
    RegCloseKey(key);
    if (del_rc != ERROR_SUCCESS && del_rc != ERROR_FILE_NOT_FOUND)
        throw Error("AUTOSTART", "Cannot remove HKCU Run value: Win32=" + std::to_string(del_rc));
}

AutostartStatus autostart_status() {
    AutostartStatus result;
    const auto value_name = widen(nd::build::run_registry_value);
    DWORD bytes = 0;
    const LONG probe = RegGetValueW(
        HKEY_CURRENT_USER, run_subkey, value_name.c_str(), RRF_RT_REG_SZ, nullptr, nullptr, &bytes);
    if (probe == ERROR_FILE_NOT_FOUND)
        return result;
    if (probe != ERROR_SUCCESS)
        throw Error("AUTOSTART", "Cannot read HKCU Run value: Win32=" + std::to_string(probe));
    if (bytes < sizeof(wchar_t))
        return result;

    std::wstring command(bytes / sizeof(wchar_t), L'\0');
    const LONG read_rc = RegGetValueW(HKEY_CURRENT_USER,
                                      run_subkey,
                                      value_name.c_str(),
                                      RRF_RT_REG_SZ,
                                      nullptr,
                                      command.data(),
                                      &bytes);
    if (read_rc != ERROR_SUCCESS)
        throw Error("AUTOSTART", "Cannot read HKCU Run value: Win32=" + std::to_string(read_rc));
    while (!command.empty() && command.back() == L'\0')
        command.pop_back();
    if (command.empty())
        return result;

    result.enabled = true;
    int argc = 0;
    auto** argv = CommandLineToArgvW(command.c_str(), &argc);
    if (!argv || argc < 1) {
        if (argv)
            LocalFree(argv);
        result.needs_repair = true;
        return result;
    }

    result.executable = std::filesystem::path(argv[0]).lexically_normal();
    bool has_background = false;
    std::wstring args_joined;
    for (int i = 1; i < argc; ++i) {
        if (i > 1)
            args_joined.push_back(L' ');
        args_joined += argv[i];
        if (_wcsicmp(argv[i], L"--background") == 0)
            has_background = true;
    }
    LocalFree(argv);
    result.arguments = narrow(args_joined);

    std::error_code ec;
    if (result.executable.empty() || !std::filesystem::is_regular_file(result.executable, ec) ||
        !has_background) {
        result.needs_repair = true;
        return result;
    }
    const auto current_gui = platform::gui_entrypoint();
    if (!current_gui.empty() && std::filesystem::is_regular_file(current_gui, ec)) {
        const auto expected_gui = std::filesystem::absolute(current_gui).lexically_normal();
        if (_wcsicmp(result.executable.c_str(), expected_gui.c_str()) != 0)
            result.needs_repair = true;
    }
    return result;
}

bool start_autostart_core(const std::filesystem::path&, const std::filesystem::path&) {
    return false;
}

void cleanup_legacy_scheduled_tasks() {
    if (nd::build::is_dev)
        return;
    try {
        ComApartment apartment;
        ComPtr<ITaskService> service;
        if (FAILED(CoCreateInstance(
                CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(service.put()))))
            return;
        VARIANT empty;
        VariantInit(&empty);
        if (FAILED(service->Connect(empty, empty, empty, empty)))
            return;
        ComPtr<ITaskFolder> root;
        Bstr folder(L"\\");
        if (!folder.value || FAILED(service->GetFolder(folder.value, root.put())))
            return;
        for (const wchar_t* task : {legacy_core_task_name, legacy_gui_task_name}) {
            Bstr name(task);
            if (name.value)
                (void)root->DeleteTask(name.value, 0);
        }
    } catch (...) {
    }
}

LegacyPortableRemovalOutcome remove_legacy_portable_directory(
    const std::filesystem::path& candidate_dir,
    const std::filesystem::path& current_install_dir) {
    if (candidate_dir.empty())
        return LegacyPortableRemovalOutcome::skipped;
    std::error_code ec;
    if (!std::filesystem::is_directory(candidate_dir, ec) ||
        std::filesystem::is_symlink(candidate_dir, ec) || is_reparse_point(candidate_dir))
        return LegacyPortableRemovalOutcome::skipped;

    const auto norm = normalize_for_compare(candidate_dir);
    if (norm.empty() || paths_equal(norm, norm.root_path()))
        return LegacyPortableRemovalOutcome::skipped;
    if (!current_install_dir.empty() &&
        (is_same_or_subpath(norm, current_install_dir) ||
         is_same_or_subpath(current_install_dir, norm)))
        return LegacyPortableRemovalOutcome::skipped;

    if (!has_legacy_portable_markers(norm))
        return LegacyPortableRemovalOutcome::skipped;

    bool has_unknown = false;
    std::vector<std::filesystem::path> known_entries;
    for (const auto& item : std::filesystem::directory_iterator(
             norm, std::filesystem::directory_options::skip_permission_denied, ec)) {
        const std::wstring lower = lower_ascii(item.path().filename().wstring());
        const bool is_dir = item.is_directory(ec) && !item.is_symlink(ec);
        const bool known = is_allowlisted_portable_file(lower) ||
                           (is_dir && is_allowlisted_portable_dir(lower));
        if (known)
            known_entries.push_back(item.path());
        else
            has_unknown = true;
    }
    if (ec)
        return LegacyPortableRemovalOutcome::skipped;

    if (!has_unknown && !is_protected_folder(norm)) {
        return remove_path_with_retry(norm) ? LegacyPortableRemovalOutcome::removed_directory
                                            : LegacyPortableRemovalOutcome::skipped;
    }

    bool removed_any = false;
    for (const auto& entry : known_entries) {
        if (remove_path_with_retry(entry))
            removed_any = true;
    }
    return removed_any ? LegacyPortableRemovalOutcome::cleaned_entries
                       : LegacyPortableRemovalOutcome::skipped;
}

LegacyPortableCleanupResult cleanup_legacy_portable_installations(
    const std::filesystem::path& current_install_dir) {
    LegacyPortableCleanupResult result;
    if (nd::build::is_dev)
        return result;

    try {
        std::vector<std::filesystem::path> candidates = collect_legacy_task_roots();
        auto processes = find_legacy_processes(current_install_dir);
        for (const auto& proc : processes) {
            if (!proc.root_dir.empty())
                candidates.push_back(proc.root_dir);
        }

        // Stop legacy GUI instances first so they cannot respawn CoreHost or intercept launches.
        for (const auto& proc : processes) {
            if (proc.is_core || !proc.handle)
                continue;
            if (TerminateProcess(proc.handle.value, 1)) {
                (void)WaitForSingleObject(proc.handle.value, 2000);
                ++result.stopped_processes;
            }
        }

        bool need_core_stop = !is_core_host_mutex_free();
        for (const auto& proc : processes) {
            if (proc.is_core) {
                need_core_stop = true;
                break;
            }
        }

        if (need_core_stop) {
            try {
                (void)pipe_request(core_shutdown_pipe_name, IpcOperation::shutdown, "", 5000);
            } catch (...) {
                try {
                    (void)pipe_request(core_pipe_name, IpcOperation::shutdown, "", 5000);
                } catch (...) {
                }
            }

            const auto deadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(8000);
            while (std::chrono::steady_clock::now() < deadline) {
                bool all_exited = is_core_host_mutex_free();
                for (const auto& proc : processes) {
                    if (!proc.is_core || !proc.handle)
                        continue;
                    if (WaitForSingleObject(proc.handle.value, 0) != WAIT_OBJECT_0) {
                        all_exited = false;
                        break;
                    }
                }
                if (all_exited)
                    break;
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }

            for (const auto& proc : processes) {
                if (!proc.is_core || !proc.handle)
                    continue;
                if (WaitForSingleObject(proc.handle.value, 0) != WAIT_OBJECT_0) {
                    if (TerminateProcess(proc.handle.value, 1))
                        (void)WaitForSingleObject(proc.handle.value, 2000);
                }
                ++result.stopped_processes;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        }

        cleanup_legacy_scheduled_tasks();
        result.removed_tasks = true;

        std::vector<std::filesystem::path> unique_roots;
        for (const auto& dir : candidates) {
            const auto norm = normalize_for_compare(dir);
            if (norm.empty())
                continue;
            const bool seen = std::any_of(unique_roots.begin(),
                                          unique_roots.end(),
                                          [&](const auto& existing) {
                                              return paths_equal(existing, norm);
                                          });
            if (!seen)
                unique_roots.push_back(norm);
        }

        for (const auto& dir : unique_roots) {
            const auto outcome = remove_legacy_portable_directory(dir, current_install_dir);
            if (outcome == LegacyPortableRemovalOutcome::removed_directory)
                ++result.removed_directories;
            else if (outcome == LegacyPortableRemovalOutcome::cleaned_entries)
                ++result.cleaned_mixed_directories;
        }
    } catch (...) {
    }
    return result;
}
} // namespace nd
