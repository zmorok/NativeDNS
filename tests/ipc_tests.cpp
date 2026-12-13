#include <nativedns/ipc.hpp>
#include <nativedns/host.hpp>
#include <nativedns/dns.hpp>
#include <nativedns/platform.hpp>
#include <nativedns/network_preflight.hpp>
#include <nativedns/service.hpp>
#include <nativedns/detail/fault_injection.hpp>
#include <future>
#include <iostream>
#include <sstream>
#include <vector>
#include <thread>
#include <filesystem>
#include <fstream>
#include <optional>
#include <algorithm>
#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
#endif

namespace {
std::vector<std::filesystem::path> diagnostic_logs(const std::filesystem::path& directory) {
    std::vector<std::filesystem::path> result;
    if (!std::filesystem::is_directory(directory))
        return result;
    for (const auto& entry : std::filesystem::directory_iterator(directory)) {
        const auto name = entry.path().filename().string();
        if (name.starts_with("NativeDNS-") && name.ends_with(".log"))
            result.push_back(entry.path());
    }
    return result;
}
std::filesystem::path find_new_diagnostic_log(const std::filesystem::path& directory,
                                              const std::vector<std::filesystem::path>& existing) {
    for (const auto& path : diagnostic_logs(directory))
        if (std::find(existing.begin(), existing.end(), path) == existing.end())
            return path;
    throw std::runtime_error("timestamped diagnostic log not found");
}
} // namespace

void check(bool value, const char* message) {
    if (!value)
        throw std::runtime_error(message);
}
int main() {
    try {
#ifdef _WIN32
        const auto name =
            std::string(R"(\\.\pipe\NativeDNS.Test.)") + std::to_string(nd::platform::process_id());
#else
        const auto name = std::string("/tmp/nativedns-test-") +
                          std::to_string(nd::platform::process_id()) + ".sock";
#endif
        std::atomic_uint calls = 0;
        nd::PipeServer server(
            name, [&](nd::IpcOperation operation, const std::string& payload) -> nd::IpcResponse {
                ++calls;
                if (operation == nd::IpcOperation::ping)
                    return {0, "pong:" + payload};
                if (operation == nd::IpcOperation::status)
                    return {0, "RUNNING port=5300 transparent=0"};
                if (operation == nd::IpcOperation::start)
                    throw nd::Error("LIFECYCLE", "already running");
                if (operation == nd::IpcOperation::clear_file_log) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(250));
                    return {0, "late"};
                }
                return {7, "unsupported in test"};
            });
        server.start();
        check(server.running(), "server running");
#ifdef _WIN32
        const auto idle = CreateFileW(nd::widen(name).c_str(),
                                      GENERIC_READ | GENERIC_WRITE,
                                      0,
                                      nullptr,
                                      OPEN_EXISTING,
                                      0,
                                      nullptr);
        check(idle != INVALID_HANDLE_VALUE, "idle IPC client connects");
        std::this_thread::sleep_for(std::chrono::milliseconds(3300));
        char idle_byte = 0;
        DWORD idle_read = 0;
        const bool idle_failed = !ReadFile(idle, &idle_byte, 1, &idle_read, nullptr);
        const auto idle_error = GetLastError();
        check(idle_failed && (idle_error == ERROR_BROKEN_PIPE ||
                              idle_error == ERROR_PIPE_NOT_CONNECTED),
              "abandoned IPC client expires without occupying worker forever");
        CloseHandle(idle);
#endif
        auto response = nd::pipe_request(name, nd::IpcOperation::ping, "hello");
        check(response.status == 0 && response.payload == "pong:hello", "ping round trip");
        response = nd::pipe_request(name, nd::IpcOperation::status);
        check(response.payload.find("RUNNING") != std::string::npos, "status round trip");
        response = nd::pipe_request(name, nd::IpcOperation::start);
        check(response.status == 1 && response.payload.find("LIFECYCLE") != std::string::npos,
              "structured handler failure");
        std::vector<std::future<void>> clients;
        for (unsigned i = 0; i < 8; ++i)
            clients.push_back(std::async(std::launch::async, [&, i] {
                auto result =
                    nd::pipe_request(name, nd::IpcOperation::ping, std::to_string(i), 5000);
                check(result.status == 0, "concurrent sequential clients");
            }));
        for (auto& client : clients)
            client.get();
        check(calls == 11, "handler call count");
        auto slow = std::async(std::launch::async, [&] {
            return nd::pipe_request(name, nd::IpcOperation::clear_file_log, {}, 1000);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        const auto fast_start = std::chrono::steady_clock::now();
        check(nd::pipe_request(name, nd::IpcOperation::ping, "parallel", 500).payload ==
                  "pong:parallel",
              "fast request during slow IPC handler");
        check(std::chrono::steady_clock::now() - fast_start < std::chrono::milliseconds(200),
              "slow client must not block another IPC request");
        check(slow.get().payload == "late", "slow concurrent IPC request completes");
        bool failed = false;
        try {
            (void)nd::pipe_request(name, nd::IpcOperation::clear_file_log, {}, 50);
        } catch (const nd::Error& error) {
            failed = error.code == "IPC_TIMEOUT";
        }
        check(failed, "whole-request deadline");
        failed = false;
        try {
            (void)nd::pipe_request(name, nd::IpcOperation::ping, std::string(1024 * 1024 + 1, 'x'));
        } catch (const nd::Error&) {
            failed = true;
        }
        check(failed, "client payload bound");
        const auto start = std::chrono::steady_clock::now();
        server.stop();
        check(!server.running() &&
                  std::chrono::steady_clock::now() - start < std::chrono::seconds(2),
              "idle deterministic stop");
        server.start();
        check(nd::pipe_request(name, nd::IpcOperation::ping).status == 0, "restart");
        server.stop();
        server.stop();
#ifdef _WIN32
        // A complete response must survive the smaller kernel buffers.
        {
            const std::string large_payload(1024 * 1024, 'x');
            nd::PipeServer large(name + ".Large", [&](nd::IpcOperation, const std::string&) {
                return nd::IpcResponse{0, large_payload};
            });
            large.start();
            check(nd::pipe_request(name + ".Large", nd::IpcOperation::logs, {}, 3000).payload ==
                      large_payload,
                  "full-size response is delivered before disconnect");
            large.stop();
        }
        // Clients retaining their handles after a reply or not reading it must
        // release their worker slots within a bounded time.
        for (const bool read_response : {true, false}) {
            const auto retained_name = name + (read_response ? ".Retained" : ".NotReading");
            nd::PipeServer retained(retained_name, [=](nd::IpcOperation, const std::string&) {
                return nd::IpcResponse{0, read_response ? "ok" : std::string(1024 * 1024, 'x')};
            });
            retained.start();
            std::vector<HANDLE> held;
            struct CloseClients {
                std::vector<HANDLE>& handles;
                ~CloseClients() {
                    for (const auto handle : handles)
                        CloseHandle(handle);
                }
            } close_clients{held};
            const auto native_name = nd::widen(retained_name);
            const uint8_t ping[]{'N', 'N', 'D', '1', 1, 0, 1, 0,
                                  1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
            for (unsigned i = 0; i < 16; ++i) {
                HANDLE client = INVALID_HANDLE_VALUE;
                const auto deadline = GetTickCount64() + 1000;
                do {
                    client = CreateFileW(native_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                         nullptr, OPEN_EXISTING, 0, nullptr);
                    if (client == INVALID_HANDLE_VALUE)
                        Sleep(1);
                } while (client == INVALID_HANDLE_VALUE && GetTickCount64() < deadline);
                check(client != INVALID_HANDLE_VALUE, "retained client connects");
                held.push_back(client);
                DWORD written = 0;
                check(WriteFile(client, ping, sizeof(ping), &written, nullptr) &&
                          written == sizeof(ping), "raw ping is written");
                if (read_response) {
                    uint8_t reply[26]{};
                    DWORD total = 0;
                    while (total < sizeof(reply)) {
                        DWORD amount = 0;
                        check(ReadFile(client, reply + total,
                                       static_cast<DWORD>(sizeof(reply)) - total, &amount, nullptr) &&
                                  amount != 0, "retained client reads response");
                        total += amount;
                    }
                    check(reply[24] == 'o' && reply[25] == 'k', "retained reply payload");
                }
            }
            // Force another accept while the previous client handles stay open.
            try {
                (void)nd::pipe_request(retained_name, nd::IpcOperation::ping, {}, 100);
            } catch (const nd::Error&) {
                // Overload may reject the request; it must preserve the endpoint.
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            check(retained.running(), "retained client handles cannot kill IPC listener");
            std::this_thread::sleep_for(std::chrono::milliseconds(3300));
            check(nd::pipe_request(retained_name, nd::IpcOperation::ping, {}, 2000).status == 0,
                  "expired clients release worker slots and pipe instances");
            retained.stop();
        }
        // A client disappearing between CreateFile and ConnectNamedPipe is a
        // per-connection error, including under repeated GUI poll timeouts.
        {
            const auto churn_name = name + ".Churn";
            nd::PipeServer churn(churn_name, [](nd::IpcOperation, const std::string&) {
                return nd::IpcResponse{0, "alive"};
            });
            churn.start();
            const auto native_name = nd::widen(churn_name);
            for (unsigned i = 0; i < 1000; ++i) {
                HANDLE client = INVALID_HANDLE_VALUE;
                const auto connect_deadline = GetTickCount64() + 1000;
                do {
                    client = CreateFileW(native_name.c_str(),
                                         GENERIC_READ | GENERIC_WRITE,
                                         0,
                                         nullptr,
                                         OPEN_EXISTING,
                                         0,
                                         nullptr);
                    if (client != INVALID_HANDLE_VALUE)
                        break;
                    Sleep(1);
                } while (GetTickCount64() < connect_deadline);
                check(client != INVALID_HANDLE_VALUE,
                      "IPC listener survives abandoned connections");
                CloseHandle(client);
            }
            check(nd::pipe_request(churn_name, nd::IpcOperation::ping, {}, 2000).payload == "alive",
                  "IPC listener responds after connection churn");
            churn.stop();
        }
        // Filling the worker limit must not destroy the listening endpoint.
        // Keep all handlers busy until the accept loop has opened its next pipe.
        {
            std::atomic_uint entered = 0;
            std::promise<void> release;
            const auto released = release.get_future().share();
            nd::PipeServer saturated(name + ".Saturated",
                                     [&](nd::IpcOperation, const std::string&) {
                                         ++entered;
                                         released.wait_for(std::chrono::seconds(5));
                                         return nd::IpcResponse{0, "ok"};
                                     });
            saturated.start();
            std::vector<std::future<nd::IpcResponse>> saturated_clients;
            for (unsigned i = 0; i < 16; ++i)
                saturated_clients.push_back(std::async(std::launch::async, [&] {
                    return nd::pipe_request(name + ".Saturated", nd::IpcOperation::ping, {}, 7000);
                }));
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (entered < 16 && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            release.set_value();
            for (auto& client : saturated_clients)
                check(client.get().payload == "ok", "saturated IPC handler completes");
            check(entered == 16, "all IPC worker slots were occupied");
            check(nd::pipe_request(name + ".Saturated", nd::IpcOperation::ping, {}, 1000).payload ==
                      "ok",
                  "IPC listener survives full worker capacity");
            saturated.stop();
        }
#endif
        failed = false;
        try {
            (void)nd::pipe_request(name, nd::IpcOperation::ping, {}, 50);
        } catch (const nd::Error&) {
            failed = true;
        }
        check(failed, "unavailable host failure");
        auto rollback_config = nd::default_config();
        rollback_config.logging.file_enabled = false;
        rollback_config.rules.back().action = nd::Action::block;
        nd::Server rollback_original;
        rollback_original.name = "unused";
        rollback_original.ip = "127.0.0.1";
        rollback_original.port = 1;
        for (const auto* stage : {"core.command_ipc", "core.log_ipc", "core.shutdown_ipc"}) {
            const auto retry_name = name + "." + stage;
            nd::CoreHost retrying(rollback_config, rollback_original, 0, retry_name);
            nd::detail::set_fault_stage_for_testing(stage);
            failed = false;
            try {
                retrying.start();
            } catch (const nd::Error& error) {
                failed = error.code == "FAULT_INJECTED";
            }
            nd::detail::clear_fault_stage_for_testing();
            check(failed && retrying.status().state == nd::State::stopped,
                  "injected CoreHost startup failure rolls back resources");
            retrying.start();
            retrying.stop();
        }
        {
            const auto blocked_name = name + ".BlockedCommand";
            nd::PipeServer blocker(blocked_name, [](nd::IpcOperation, const std::string&) {
                return nd::IpcResponse{};
            });
            blocker.start();
            nd::CoreHost retrying(rollback_config, rollback_original, 0, blocked_name);
            failed = false;
            try {
                retrying.start();
            } catch (const nd::Error&) {
                failed = true;
            }
            check(failed && retrying.status().state == nd::State::stopped,
                  "command IPC failure rolls back interception");
            blocker.stop();
            retrying.start();
            check(retrying.status().state == nd::State::running,
                  "host retries after command IPC failure");
            retrying.stop();
        }
        {
            const auto retry_name = name + ".BlockedLog";
            nd::PipeServer blocker(retry_name + ".logs", [](nd::IpcOperation, const std::string&) {
                return nd::IpcResponse{};
            });
            blocker.start();
            nd::CoreHost retrying(rollback_config, rollback_original, 0, retry_name);
            failed = false;
            try {
                retrying.start();
            } catch (const nd::Error&) {
                failed = true;
            }
            check(failed && retrying.status().state == nd::State::stopped,
                  "log IPC failure rolls back command IPC and interception");
            blocker.stop();
            retrying.start();
            check(retrying.status().state == nd::State::running,
                  "host retries after log IPC failure");
            retrying.stop();
        }
        {
            nd::CoreHost port_owner(rollback_config, rollback_original, 0, name + ".PortOwner");
            port_owner.start();
            const auto occupied_port = port_owner.status().port;
            nd::CoreHost retrying(
                rollback_config, rollback_original, occupied_port, name + ".PortRetry");
            failed = false;
            try {
                retrying.start();
            } catch (const nd::Error&) {
                failed = true;
            }
            check(failed && retrying.status().state == nd::State::stopped,
                  "interception failure rolls back partial local proxy startup");
            port_owner.stop();
            retrying.start();
            check(retrying.status().state == nd::State::running,
                  "host retries after interception failure");
            retrying.stop();
        }
        const auto host_name = name + ".Host";
        const auto host_log_name = host_name + ".logs";
        const auto log_directory = nd::platform::application_root_directory() / "logs";
        const auto existing_logs = diagnostic_logs(log_directory);
        auto config = nd::default_config();
        config.logging.file_enabled = false;
        config.logging.directory = "ignored-custom-log-directory";
        config.rules.back().action = nd::Action::block;
        const auto config_path = std::filesystem::temp_directory_path() /
                                 ("nativedns-reload-" + std::to_string(nd::platform::process_id()) +
                                  '-' + std::to_string(nd::platform::monotonic_millis()) + ".xml");
        nd::save_config(config, config_path);
        nd::Server original;
        original.name = "unused";
        original.ip = "127.0.0.1";
        original.port = 1;
        nd::CoreHost host(
            config, original, 0, host_name, nd::InterceptionMode::local_proxy, config_path);
        host.start();
        std::optional<std::filesystem::path> diagnostic_log;
        check(nd::pipe_request(host_name, nd::IpcOperation::configure_file_log, "1\t2").payload ==
                  "FILE_LOG_ENABLED",
              "enable file log through IPC");
        response = nd::pipe_request(host_name, nd::IpcOperation::status);
        check(response.payload.starts_with("RUNNING") &&
                  response.payload.find("transparent=0") != std::string::npos,
              "host status");
        check(nd::pipe_request(host_name, nd::IpcOperation::status, "unexpected").status == 1,
              "reject payload for payload-free privileged operation");
        const auto marker = response.payload.find("port=");
        const auto finish = response.payload.find(' ', marker);
        const auto port = static_cast<uint16_t>(
            std::stoul(response.payload.substr(marker + 5, finish - marker - 5)));
        auto local = original;
        local.port = port;
        check(nd::test_server(local, "example.com").success,
              "host routes actual local DNS request");
        config.logging.file_enabled = true;
        config.rules.back().block_mode = nd::BlockMode::nxdomain;
        nd::save_config(config, config_path);
        const auto mismatch = nd::pipe_request(host_name, nd::IpcOperation::reload_config, std::string(64, '0'));
        check(mismatch.status != 0 && mismatch.payload.find("CONFIG_MISMATCH") != std::string::npos,
              "GUI/CoreHost config mismatch is explicitly rejected");
        check(nd::test_server(local, "example.com").success,
              "mismatched reload preserves the live routing snapshot");
        check(nd::pipe_request(host_name, nd::IpcOperation::reload_config, "not-a-config-id").status != 0,
              "malformed reload fingerprint is rejected");
        const auto expected_config = nd::configuration_fingerprint(config);
        check(nd::pipe_request(host_name, nd::IpcOperation::reload_config, expected_config).payload ==
                  "RELOADED config_id=" + expected_config,
              "reload configuration without stopping CoreHost");
        check(nd::pipe_request(host_name, nd::IpcOperation::status)
                      .payload.find("port=" + std::to_string(port)) != std::string::npos,
              "reload retains the listening port");
        check(nd::test_server(local, "example.com").error_code == "DNS_RCODE",
              "reloaded rule takes effect on the existing listener");
        {
            std::ofstream invalid(config_path, std::ios::binary | std::ios::trunc);
            invalid << "<invalid/>";
        }
        check(nd::pipe_request(host_name, nd::IpcOperation::reload_config).status != 0,
              "invalid reload is rejected");
        check(nd::test_server(local, "example.com").error_code == "DNS_RCODE",
              "failed reload preserves the active routing state");
        std::filesystem::remove(config_path);
        config.rules.back().block_mode = nd::BlockMode::zero_address;
        nd::save_config(config, config_path);
        check(nd::pipe_request(host_name, nd::IpcOperation::reload_config).status == 0,
              "reload restores original rule");
        check(nd::test_server(local, "example.com").success,
              "listener remains usable after repeated reloads");
        {
            const auto pool_resp = nd::pipe_request(host_name, nd::IpcOperation::pool_status);
            check(pool_resp.status == 0, "pool_status IPC operation succeeds");
        }
        host.logger().flush_file();
        diagnostic_log = find_new_diagnostic_log(log_directory, existing_logs);
        {
            std::ifstream stream(*diagnostic_log, std::ios::binary);
            const std::string contents((std::istreambuf_iterator<char>(stream)), {});
            check(contents.find("[INFO]") != std::string::npos &&
                      contents.find("FILE_LOG_CONFIGURED") != std::string::npos &&
                      contents.find("DNS_ROUTE") != std::string::npos,
                  "runtime file log configuration in application root");
        }
        response = nd::pipe_request(host_log_name, nd::IpcOperation::logs, "0\t0\t3");
        check(response.payload.find("CORE_STARTED") != std::string::npos &&
                  response.payload.find("DNS_ROUTE") != std::string::npos,
              "host log stream snapshot");
        check(nd::pipe_request(host_log_name, nd::IpcOperation::logs, "0\t0\t4").status == 1,
              "reject invalid requested log level");
        {
            // Structured log requests synchronize CoreHost's in-memory screen level when
            // diagnostic profile is off, without requiring a full config reload.
            const auto prev_file = host.logger().file_status();
            host.logger().configure_file(false, nd::Level::normal, {});
            check(nd::pipe_request(host_log_name, nd::IpcOperation::logs, "0\t0\t3\tstructured").status == 0,
                  "structured debug log request succeeds");
            check(host.logger().enabled(nd::Level::debug),
                  "structured logs level=3 enables in-memory debug capture");
            check(nd::pipe_request(host_log_name, nd::IpcOperation::logs, "0\t0\t1\tstructured").status == 0,
                  "structured normal log request succeeds");
            check(!host.logger().enabled(nd::Level::debug),
                  "structured logs level=1 lowers in-memory display capture");
            if (prev_file.enabled)
                host.logger().configure_file(true, prev_file.level, prev_file.path);
        }
        const auto structured =
            nd::pipe_request(host_log_name, nd::IpcOperation::logs, "0\t0\t3\tstructured");
        check(structured.status == 0 &&
                  structured.payload.find("\texample.com\tA\t" + config.rules.back().name +
                                          "\tblock\n") != std::string::npos,
              "structured logs preserve actual routed DNS fields");
        std::istringstream legacy_rows(response.payload), structured_rows(structured.payload);
        std::string legacy_row, structured_row;
        while (std::getline(legacy_rows, legacy_row)) {
            check(std::getline(structured_rows, structured_row).good(),
                  "structured and legacy rows align");
            check(std::count(legacy_row.begin(), legacy_row.end(), '\t') == 4 &&
                      std::count(structured_row.begin(), structured_row.end(), '\t') == 8 &&
                      structured_row.starts_with(legacy_row + '\t'),
                  "structured format retains backwards-compatible prefix");
        }
        host.logger().write(
            nd::Level::errors_only,
            "TEST_CONTEXT",
            "failure",
            {"example.com", "AAAA", "punctuation, time=1 ms, error=x\tline\nbreak", "process"});
        const auto sanitized =
            nd::pipe_request(host_log_name, nd::IpcOperation::logs, "0\t0\t3\tstructured");
        check(sanitized.payload.find(
                  "\texample.com\tAAAA\tpunctuation, time=1 ms, error=x line break\tprocess\n") !=
                  std::string::npos,
              "structured context sanitizes delimiters without parsing message punctuation");
        response = nd::pipe_request(host_log_name, nd::IpcOperation::logs, "0\t0\t3");
        uint64_t last_sequence = 0;
        std::istringstream rows(response.payload);
        std::string row;
        while (std::getline(rows, row)) {
            const auto tab = row.find('\t');
            if (tab != std::string::npos)
                last_sequence = std::stoull(row.substr(0, tab));
        }
        auto live = std::async(std::launch::async, [&] {
            return nd::pipe_request(host_log_name,
                                    nd::IpcOperation::logs,
                                    std::to_string(last_sequence) + "\t1000",
                                    2000);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        const auto command_start = std::chrono::steady_clock::now();
        check(nd::pipe_request(host_name, nd::IpcOperation::status).payload.starts_with("RUNNING"),
              "command during live log wait");
        check(std::chrono::steady_clock::now() - command_start < std::chrono::milliseconds(500),
              "log wait does not block command pipe");
        check(nd::test_server(local, "example.com").success, "second routed DNS request");
        check(live.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
              "live log wait wakes");
        check(live.get().payload.find("DNS_ROUTE") != std::string::npos,
              "live log event delivered");
        check(nd::pipe_request(host_name, nd::IpcOperation::clear_display).status == 0,
              "clear display through IPC");
        check(nd::pipe_request(host_log_name, nd::IpcOperation::logs, "0").payload.empty(),
              "display buffer cleared");
        check(nd::pipe_request(host_name, nd::IpcOperation::status).payload.starts_with("RUNNING"),
              "commands remain responsive after live log wait");
        check(nd::pipe_request(host_name, nd::IpcOperation::configure_file_log, "bad\t2").status ==
                  1,
              "reject invalid file log configuration");
        check(nd::pipe_request(host_name, nd::IpcOperation::stop).payload == "STOPPED",
              "remote stop");
        check(nd::pipe_request(host_name, nd::IpcOperation::start).payload.starts_with("RUNNING"),
              "remote start");
        local.port = host.status().port;
        auto waiter = std::async(std::launch::async, [&] { host.wait_for_shutdown(); });
        struct ShutdownOnFailure {
            nd::CoreHost& host;
            ~ShutdownOnFailure() {
                host.request_shutdown();
            }
        } shutdown_on_failure{host};
        nd::detail::set_fault_stage_for_testing("ipc.accept." + host_name, true);
        try {
            (void)nd::pipe_request(host_name, nd::IpcOperation::ping, {}, 500);
        } catch (const nd::Error&) {
            // The injected accept failure may cancel this individual request.
        }
        const auto recovery_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        bool recovered = false;
        while (!recovered && std::chrono::steady_clock::now() < recovery_deadline) {
            const auto events = host.logger().snapshot(nd::Level::debug);
            recovered = std::any_of(events.begin(), events.end(), [](const nd::LogEvent& event) {
                return event.code == "IPC_ENDPOINT_RECOVERED";
            });
            if (!recovered)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        nd::detail::clear_fault_stage_for_testing();
        check(recovered, "CoreHost restores a failed IPC accept loop");
        check(nd::pipe_request(host_name, nd::IpcOperation::status).payload.starts_with("RUNNING"),
              "IPC recovery keeps the interception backend running");
        check(host.status().port == local.port, "IPC recovery retains the DNS listener port");
        check(nd::test_server(local, "example.com").success,
              "DNS still resolves after IPC recovery");
        check(nd::pipe_request(host_name, nd::IpcOperation::restart).payload == "RESTARTING",
              "remote restart signal");
        check(waiter.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
              "shutdown wake");
        waiter.get();
        host.stop();
        check(host.restart_requested(), "restart intent survives host stop");
        host.start();
        check(nd::pipe_request(host_name + ".shutdown", nd::IpcOperation::ping).status == 0,
              "independent shutdown endpoint responds");
        check(nd::pipe_request(host_name + ".shutdown", nd::IpcOperation::start).status != 0,
              "shutdown endpoint rejects ordinary lifecycle commands");
        check(nd::pipe_request(host_name, nd::IpcOperation::clear_display).status == 0,
              "clear logs before filling command workers");
        std::vector<std::future<void>> busy_commands;
        for (unsigned i = 0; i < 16; ++i)
            busy_commands.push_back(std::async(std::launch::async, [&] {
                try {
                    (void)nd::pipe_request(host_name, nd::IpcOperation::logs, "0\t1000\t0", 2000);
                } catch (const nd::Error&) {
                    // Shutdown may cancel these outstanding connections.
                }
            }));
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        const auto independent_shutdown_start = std::chrono::steady_clock::now();
        check(nd::pipe_request(host_name + ".shutdown", nd::IpcOperation::shutdown).payload ==
                  "SHUTTING_DOWN",
              "independent shutdown endpoint accepts exit");
        check(std::chrono::steady_clock::now() - independent_shutdown_start <
                  std::chrono::milliseconds(500),
              "independent shutdown remains responsive with busy command workers");
        check(host.shutdown_requested(), "shutdown signal is observable without a backend lock");
        host.stop();
        for (auto& command : busy_commands)
            command.get();
        host.stop();
        if (diagnostic_log) {
            host.logger().flush_file();
            std::ifstream stream(*diagnostic_log, std::ios::binary);
            const std::string contents((std::istreambuf_iterator<char>(stream)), {});
            const auto first = contents.find("CORE_STOPPED");
            const auto second = contents.find("CORE_STOPPED", first + 1);
            check(first != std::string::npos && second != std::string::npos &&
                      contents.find("CORE_STOPPED", second + 1) == std::string::npos,
                  "host stop is logged once per start");
        }
        host.logger().configure_file(false, nd::Level::normal, {});
        if (diagnostic_log)
            std::filesystem::remove(*diagnostic_log);
        std::filesystem::remove(config_path);
        auto config_backup = config_path;
        config_backup += ".bak";
        std::filesystem::remove(config_backup);
        std::error_code cleanup_error;
        std::filesystem::remove(log_directory, cleanup_error);

        const auto svc_status = nd::service::query_status();
#ifdef _WIN32
        check(nd::service::supported(), "Windows service backend must report supported");
        (void)svc_status;
        const std::wstring sddl = nd::widen(nd::service::service_security_descriptor_sddl());
        PSECURITY_DESCRIPTOR sd = nullptr;
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                  sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) != FALSE,
              "Service SDDL descriptor must parse");
        LocalFree(sd);
#else
        check(!nd::service::supported() && !svc_status.installed,
              "Linux service stub reports unsupported and not installed");
#endif
        std::cout << "cross-platform IPC protocol tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
