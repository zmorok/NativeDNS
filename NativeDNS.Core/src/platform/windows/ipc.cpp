#include <nativedns/ipc.hpp>
#include <nativedns/platform.hpp>
#include <nativedns/detail/ipc_wire.hpp>
#include <nativedns/detail/fault_injection.hpp>
#include "../../bounded_executor.hpp"
#include <windows.h>
#include <sddl.h>
#include <algorithm>
#include <memory>
#include <vector>

namespace nd {
namespace {
constexpr uint32_t magic = 0x31444e4e, max_payload = 1024 * 1024;
constexpr size_t header_size = 20;
constexpr size_t max_workers = 16;
constexpr DWORD pipe_buffer_size = 16 * 1024;
struct NativeHandle {
    HANDLE value;
    explicit NativeHandle(HANDLE handle) : value(handle) {
    }
    ~NativeHandle() {
        close();
    }
    void close() {
        if (value && value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
        value = INVALID_HANDLE_VALUE;
    }
    NativeHandle(const NativeHandle&) = delete;
    NativeHandle& operator=(const NativeHandle&) = delete;
};
std::string owner_name(const std::string& name) {
    uint64_t hash = 1469598103934665603ULL;
    for (const unsigned char value : name) {
        hash ^= value;
        hash *= 1099511628211ULL;
    }
    return "NativeDNS.IPC." + std::to_string(hash);
}
void put16(uint8_t* out, uint16_t v) {
    out[0] = static_cast<uint8_t>(v);
    out[1] = static_cast<uint8_t>(v >> 8);
}
void put32(uint8_t* out, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i)
        out[i] = static_cast<uint8_t>(v >> (i * 8));
}
void put64(uint8_t* out, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i)
        out[i] = static_cast<uint8_t>(v >> (i * 8));
}
uint32_t get32(const uint8_t* in) {
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i)
        v |= static_cast<uint32_t>(in[i]) << (i * 8);
    return v;
}
std::vector<uint8_t>
frame(uint16_t operation, uint64_t request, uint32_t status, const std::string& payload) {
    if (payload.size() > max_payload)
        throw Error("IPC_LIMIT", "IPC payload exceeds 1 MiB");
    std::vector<uint8_t> out(header_size + payload.size());
    put32(out.data(), magic);
    put16(out.data() + 4, 1);
    put16(out.data() + 6, operation);
    put64(out.data() + 8, request);
    put32(out.data() + 16, static_cast<uint32_t>(payload.size()));
    // Responses set the operation high bit and prefix their payload with status.
    if (operation & 0x8000) {
        std::vector<uint8_t> response(header_size + 4 + payload.size());
        std::copy(out.begin(), out.begin() + header_size, response.begin());
        put32(response.data() + 16, static_cast<uint32_t>(payload.size() + 4));
        put32(response.data() + header_size, status);
        std::copy(payload.begin(), payload.end(), response.begin() + header_size + 4);
        return response;
    }
    std::copy(payload.begin(), payload.end(), out.begin() + header_size);
    return out;
}
void timed_transfer(
    HANDLE pipe, uint8_t* data, size_t size, bool write, uint64_t deadline, const char* stage) {
    size_t at = 0;
    while (at < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!event)
            throw Error("IPC_IO", "Cannot create client IPC event");
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD amount = 0;
        BOOL ok =
            write ? WriteFile(pipe, data + at, static_cast<DWORD>(size - at), nullptr, &overlapped)
                  : ReadFile(pipe, data + at, static_cast<DWORD>(size - at), nullptr, &overlapped);
        if (!ok && GetLastError() != ERROR_IO_PENDING) {
            const auto error = GetLastError();
            CloseHandle(event);
            throw Error("IPC_IO", "Named pipe transfer failed: " + std::to_string(error));
        }
        const auto now = GetTickCount64();
        const auto remaining =
            now >= deadline ? 0 : static_cast<DWORD>(std::min<uint64_t>(deadline - now, MAXDWORD));
        if (WaitForSingleObject(event, remaining) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &overlapped);
            WaitForSingleObject(event, INFINITE);
            CloseHandle(event);
            throw Error("IPC_TIMEOUT",
                        std::string("Named pipe request timed out; stage=") + stage +
                            " transferred=" + std::to_string(at) + "/" + std::to_string(size));
        }
        if (!GetOverlappedResult(pipe, &overlapped, &amount, FALSE) || !amount) {
            const auto error = GetLastError();
            CloseHandle(event);
            throw Error("IPC_IO",
                        "Named pipe transfer completion failed: " + std::to_string(error));
        }
        CloseHandle(event);
        at += amount;
    }
}
bool async_transfer(
    HANDLE pipe, uint8_t* data, size_t size, bool write, HANDLE stop, uint64_t deadline) {
    size_t at = 0;
    while (at < size) {
        HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!event)
            throw Error("IPC_IO", "Cannot create IPC event");
        OVERLAPPED overlapped{};
        overlapped.hEvent = event;
        DWORD amount = 0;
        BOOL ok =
            write ? WriteFile(pipe, data + at, static_cast<DWORD>(size - at), nullptr, &overlapped)
                  : ReadFile(pipe, data + at, static_cast<DWORD>(size - at), nullptr, &overlapped);
        if (!ok && GetLastError() != ERROR_IO_PENDING) {
            const auto error = GetLastError();
            CloseHandle(event);
            throw Error("IPC_IO", "Named pipe I/O: " + std::to_string(error));
        }
        const HANDLE waits[]{stop, event};
        const auto now = GetTickCount64();
        const DWORD remaining = now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
        const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, remaining);
        if (wait != WAIT_OBJECT_0 + 1) {
            CancelIoEx(pipe, &overlapped);
            WaitForSingleObject(event, INFINITE);
            CloseHandle(event);
            if (wait == WAIT_OBJECT_0)
                return false;
            throw Error(wait == WAIT_TIMEOUT ? "IPC_TIMEOUT" : "IPC_IO",
                        "IPC client did not complete its transfer");
        }
        if (wait != WAIT_OBJECT_0 + 1 || !GetOverlappedResult(pipe, &overlapped, &amount, FALSE) ||
            !amount) {
            const auto error = GetLastError();
            CloseHandle(event);
            throw Error("IPC_IO", "Named pipe completion: " + std::to_string(error));
        }
        CloseHandle(event);
        at += amount;
    }
    return true;
}
PSECURITY_DESCRIPTOR pipe_security_descriptor() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        throw Error("IPC_SECURITY", "Cannot open process token");
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::vector<uint8_t> buffer(size);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), size, &size)) {
        CloseHandle(token);
        throw Error("IPC_SECURITY", "Cannot read user token");
    }
    CloseHandle(token);
    PSID user_sid = reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid;
    std::wstring sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    if (IsWellKnownSid(user_sid, WinLocalSystemSid)) {
        // Service runs in Session 0 as LocalSystem; allow local interactive desktop clients.
        sddl += L"(A;;GRGW;;;IU)";
    } else {
        wchar_t* sid = nullptr;
        if (!ConvertSidToStringSidW(user_sid, &sid))
            throw Error("IPC_SECURITY", "Cannot format user SID");
        sddl += L"(A;;GA;;;" + std::wstring(sid) + L")";
        LocalFree(sid);
    }
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
        throw Error("IPC_SECURITY", "Cannot create pipe ACL");
    return descriptor;
}
} // namespace
PipeServer::PipeServer(std::string name, Handler handler)
    : name_(std::move(name)), handler_(std::move(handler)) {
    if (name_.empty() || !handler_)
        throw Error("IPC_CONFIG", "Pipe server needs name and handler");
}
PipeServer::~PipeServer() {
    stop();
}
void PipeServer::start() {
    if (running_.exchange(true))
        throw Error("IPC_LIFECYCLE", "Pipe server already running");
    owner_ = std::make_unique<platform::ProcessInstanceLock>(
        owner_name(name_), platform::InstanceScope::machine);
    if (!owner_->acquired()) {
        owner_.reset();
        running_ = false;
        throw Error("IPC_LIFECYCLE", "Another IPC server owns this endpoint");
    }
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE startup = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!event || !startup) {
        if (event)
            CloseHandle(event);
        if (startup)
            CloseHandle(startup);
        running_ = false;
        throw Error("IPC_IO", "Cannot create pipe lifecycle events");
    }
    {
        std::lock_guard lock(error_mutex_);
        startup_error_.clear();
    }
    native_stop_ = event;
    startup_event_ = startup;
    thread_ = std::jthread([this] { run(); });
    if (WaitForSingleObject(startup, 3000) != WAIT_OBJECT_0) {
        stop();
        throw Error("IPC_IO", "Timed out creating named pipe");
    }
    if (!running_) {
        std::string error_text;
        {
            std::lock_guard lock(error_mutex_);
            error_text = startup_error_;
        }
        stop();
        throw Error("IPC_IO", "Named pipe startup failed: " + error_text);
    }
}
void PipeServer::stop() {
    running_ = false;
    if (native_stop_)
        SetEvent(static_cast<HANDLE>(native_stop_));
    if (thread_.joinable())
        thread_.join();
    if (native_stop_)
        CloseHandle(static_cast<HANDLE>(native_stop_));
    native_stop_ = nullptr;
    if (startup_event_)
        CloseHandle(static_cast<HANDLE>(startup_event_));
    startup_event_ = nullptr;
    owner_.reset();
}
void PipeServer::run() {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    NativeHandle worker_available(CreateEventW(nullptr, FALSE, FALSE, nullptr));
    // Reuse threads across polls. Signal stop before joining them on failure.
    detail::BoundedExecutor workers;
    std::atomic_size_t outstanding = 0;
    try {
        if (!worker_available.value)
            throw Error("IPC_IO", "Cannot create IPC worker event");
        descriptor = pipe_security_descriptor();
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
        workers.start(max_workers, max_workers);
        bool startup_signaled = false;
        while (running_) {
            detail::fault_point("ipc.accept." + name_);
            auto connection = std::make_shared<NativeHandle>(CreateNamedPipeW(
                widen(name_).c_str(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                // One listening instance in addition to busy workers.
                static_cast<DWORD>(max_workers + 1),
                pipe_buffer_size,
                pipe_buffer_size,
                0,
                &attributes));
            const auto pipe = connection->value;
            if (pipe == INVALID_HANDLE_VALUE)
                throw Error("IPC_IO", "CreateNamedPipe: " + std::to_string(GetLastError()));
            if (!startup_signaled) {
                SetEvent(static_cast<HANDLE>(startup_event_));
                startup_signaled = true;
            }
            HANDLE connected = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!connected) {
                throw Error("IPC_IO", "Cannot create connect event");
            }
            OVERLAPPED overlap{};
            overlap.hEvent = connected;
            BOOL ok = ConnectNamedPipe(pipe, &overlap);
            const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
            if (!ok && error != ERROR_IO_PENDING && error != ERROR_PIPE_CONNECTED) {
                CloseHandle(connected);
                // A short-lived client can close after CreateFile succeeds but
                // before ConnectNamedPipe runs. It must not kill the listener.
                if (error == ERROR_NO_DATA || error == ERROR_PIPE_NOT_CONNECTED)
                    continue;
                throw Error("IPC_IO", "ConnectNamedPipe: " + std::to_string(error));
            }
            if (error == ERROR_PIPE_CONNECTED)
                SetEvent(connected);
            const HANDLE waits[]{static_cast<HANDLE>(native_stop_), connected};
            const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (wait != WAIT_OBJECT_0 + 1) {
                if (error == ERROR_IO_PENDING) {
                    CancelIoEx(pipe, &overlap);
                    WaitForSingleObject(connected, INFINITE);
                }
                CloseHandle(connected);
                if (wait == WAIT_OBJECT_0)
                    break;
                throw Error("IPC_IO", "Cannot wait for named pipe connection");
            }
            if (error == ERROR_IO_PENDING) {
                DWORD unused = 0;
                if (!GetOverlappedResult(pipe, &overlap, &unused, FALSE)) {
                    const auto completion_error = GetLastError();
                    CloseHandle(connected);
                    if (completion_error == ERROR_NO_DATA ||
                        completion_error == ERROR_PIPE_NOT_CONNECTED ||
                        completion_error == ERROR_BROKEN_PIPE)
                        continue;
                    throw Error("IPC_IO",
                                "Named pipe connection completion: " +
                                    std::to_string(completion_error));
                }
            }
            CloseHandle(connected);
            // Apply backpressure instead of repeatedly accepting and dropping
            // clients while all workers are occupied. Stop stays interruptible.
            while (outstanding.load() >= max_workers) {
                const HANDLE capacity_waits[]{static_cast<HANDLE>(native_stop_),
                                              worker_available.value};
                const auto capacity = WaitForMultipleObjects(2, capacity_waits, FALSE, INFINITE);
                if (capacity == WAIT_OBJECT_0)
                    break;
                if (capacity != WAIT_OBJECT_0 + 1)
                    throw Error("IPC_IO", "Cannot wait for IPC worker capacity");
            }
            if (!running_)
                break;
            ++outstanding;
            if (!workers.submit(
                    [this, connection, &outstanding, available = worker_available.value] {
                        const auto pipe = connection->value;
                        try {
                            const auto read_deadline = GetTickCount64() + 3000;
                            uint8_t header[header_size]{};
                            if (!async_transfer(pipe,
                                                header,
                                                sizeof(header),
                                                false,
                                                static_cast<HANDLE>(native_stop_),
                                                read_deadline))
                                throw Error("IPC_STOPPED", "IPC server is stopping");
                            const auto parsed = detail::parse_ipc_header(header, false);
                            const uint16_t operation = parsed.operation;
                            const uint64_t request = parsed.request;
                            const uint32_t length = parsed.length;
                            std::string payload(length, '\0');
                            if (length &&
                                !async_transfer(pipe,
                                                reinterpret_cast<uint8_t*>(payload.data()),
                                                length,
                                                false,
                                                static_cast<HANDLE>(native_stop_),
                                                read_deadline))
                                throw Error("IPC_STOPPED", "IPC server is stopping");
                            IpcResponse response;
                            try {
                                response = handler_(static_cast<IpcOperation>(operation), payload);
                            } catch (const Error& e) {
                                response = {1, e.code + ": " + e.what()};
                            } catch (const std::exception& e) {
                                response = {2, std::string("INTERNAL: ") + e.what()};
                            }
                            auto output = frame(static_cast<uint16_t>(operation | 0x8000),
                                                request,
                                                response.status,
                                                response.payload);
                            (void)async_transfer(pipe,
                                                 output.data(),
                                                 output.size(),
                                                 true,
                                                 static_cast<HANDLE>(native_stop_),
                                                 GetTickCount64() + 3000);
                            // Preserve the response until the client consumes it and
                            // closes, then explicitly disconnect. A bounded lease
                            // also releases resources held by a stalled reader.
                            // FlushFileBuffers would wait without a deadline.
                            uint8_t extra = 0;
                            (void)async_transfer(pipe,
                                                 &extra,
                                                 1,
                                                 false,
                                                 static_cast<HANDLE>(native_stop_),
                                                 GetTickCount64() + 3000);
                        } catch (
                            const std::exception&) { /* malformed/abandoned client is isolated */
                        }
                        DisconnectNamedPipe(pipe);
                        connection->close();
                        --outstanding;
                        SetEvent(available);
                    })) {
                --outstanding;
                DisconnectNamedPipe(pipe);
            }
        }
    } catch (const std::exception& error) {
        {
            std::lock_guard lock(error_mutex_);
            startup_error_ = error.what();
        }
        running_ = false;
        SetEvent(static_cast<HANDLE>(native_stop_));
        if (startup_event_)
            SetEvent(static_cast<HANDLE>(startup_event_));
    }
    workers.stop();
    if (descriptor)
        LocalFree(descriptor);
}
std::string PipeServer::failure() const {
    std::lock_guard lock(error_mutex_);
    return startup_error_;
}
IpcResponse pipe_request(const std::string& name,
                         IpcOperation operation,
                         const std::string& payload,
                         uint32_t timeout_ms) {
    const auto started = GetTickCount64();
    const auto deadline = started + timeout_ms;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (;;) {
        pipe = CreateFileW(widen(name).c_str(),
                           GENERIC_READ | GENERIC_WRITE,
                           0,
                           nullptr,
                           OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED,
                           nullptr);
        if (pipe != INVALID_HANDLE_VALUE)
            break;
        const auto error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY)
            throw Error("IPC_CONNECT", "Cannot connect core host: " + std::to_string(error));
        const auto now = GetTickCount64();
        if (now >= deadline)
            throw Error("IPC_CONNECT",
                        "Core host pipe unavailable: " + std::to_string(error) +
                            " stage=connect elapsed_ms=" + std::to_string(now - started) +
                            " timeout_ms=" + std::to_string(timeout_ms));
        const auto wait = static_cast<DWORD>(std::min<uint64_t>(deadline - now, 50));
        if (error == ERROR_PIPE_BUSY)
            (void)WaitNamedPipeW(widen(name).c_str(), wait);
        else
            Sleep(wait);
    }
    try {
        static std::atomic_uint64_t next_request{
            (static_cast<uint64_t>(platform::secure_random_u32()) << 32) |
            platform::secure_random_u32()};
        uint64_t request = next_request.fetch_add(1, std::memory_order_relaxed);
        if (!request)
            request = next_request.fetch_add(1, std::memory_order_relaxed);
        auto output = frame(static_cast<uint16_t>(operation), request, 0, payload);
        timed_transfer(pipe, output.data(), output.size(), true, deadline, "request-write");
        uint8_t header[header_size]{};
        timed_transfer(pipe, header, sizeof(header), false, deadline, "response-header");
        const auto parsed = detail::parse_ipc_header(header, true);
        if (parsed.operation != (static_cast<uint16_t>(operation) | 0x8000) ||
            parsed.request != request)
            throw Error("IPC_PROTOCOL", "Mismatched IPC response");
        const uint32_t length = parsed.length;
        std::vector<uint8_t> body(length);
        timed_transfer(pipe, body.data(), body.size(), false, deadline, "response-body");
        IpcResponse response;
        response.status = get32(body.data());
        response.payload.assign(reinterpret_cast<char*>(body.data() + 4), body.size() - 4);
        CloseHandle(pipe);
        return response;
    } catch (const Error& error) {
        CloseHandle(pipe);
        throw Error(error.code,
                    std::string(error.what()) +
                        " operation=" + std::to_string(static_cast<uint16_t>(operation)) +
                        " elapsed_ms=" + std::to_string(GetTickCount64() - started) +
                        " timeout_ms=" + std::to_string(timeout_ms));
    } catch (...) {
        CloseHandle(pipe);
        throw;
    }
}
} // namespace nd
