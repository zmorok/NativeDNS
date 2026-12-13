#include <nativedns/autostart.hpp>
#include <nativedns/build_identity.hpp>
#include <nativedns/config.hpp>
#include <nativedns/platform.hpp>
#include <windows.h>
#include <shellapi.h>
#include <taskschd.h>
#include <oleauto.h>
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
} // namespace nd
