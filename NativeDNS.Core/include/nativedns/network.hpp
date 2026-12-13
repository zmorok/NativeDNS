#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <nativedns/model.hpp>
#include <nativedns/platform.hpp>

namespace nd {
struct InterfaceInfo {
    std::string id, name, description, dns_suffix;
    uint64_t luid = 0;
    uint32_t index4 = 0, index6 = 0, metric4 = 0, metric6 = 0, mtu = 0;
    bool up = false;
    bool loopback = false;
    bool captive_portal = false;
    std::vector<std::string> addresses, dns_servers, gateways;
    bool operator==(const InterfaceInfo&) const = default;
};
struct NetworkSnapshot {
    uint64_t generation = 0;
    std::vector<InterfaceInfo> interfaces;
    std::string error;
    uint64_t resume_sleep_ms = 0;
    bool power_resumed = false;
};
using NetworkSnapshotPtr = std::shared_ptr<const NetworkSnapshot>;
struct NumericEndpoint {
    std::string address;
    uint32_t scope6 = 0;
    bool ipv6 = false;
};
NumericEndpoint parse_numeric_endpoint(const std::string& text);
const InterfaceInfo* find_interface(const NetworkSnapshot& snapshot,
                                    const std::string& id,
                                    const std::string& match = "id");
std::string network_route_key(const NetworkRoute& route);
std::string describe_network_change(const NetworkSnapshot& previous, const NetworkSnapshot& current);
Server with_network_context(Server server);
std::vector<std::string> select_bootstrap_dns_servers(const std::vector<InterfaceInfo>& interfaces);
uint64_t detected_suspend_millis(platform::MonotonicClocks previous,
                                 platform::MonotonicClocks current) noexcept;
class NetworkMonitor final {
public:
    using Source = std::function<std::vector<InterfaceInfo>()>;
    using ClockSource = std::function<platform::MonotonicClocks()>;
    explicit NetworkMonitor(Source source = {},
                            bool watch = true,
                            ClockSource clocks = {});
    ~NetworkMonitor();
    NetworkSnapshotPtr snapshot() const;
    void refresh(bool invalidate = false,
                 uint64_t resume_sleep_ms = 0,
                 bool power_resumed = false);
    void poll_once();
    void notify_power_resume() noexcept;
    static NetworkMonitor& shared();

private:
    Source source_;
    ClockSource clocks_;
    std::mutex refresh_mutex_, wait_mutex_;
    std::condition_variable_any changed_;
    std::atomic<NetworkSnapshotPtr> snapshot_;
    std::atomic_bool resume_pending_{false};
    platform::MonotonicClocks last_clocks_{};
    std::unique_ptr<platform::SuspendResumeSubscription> suspend_subscription_;
    std::jthread watcher_;
};
namespace platform {
struct InterceptionConflict {
    std::string code, message;
    bool suspected = false;
};
std::vector<InterceptionConflict> interception_conflicts();
std::vector<InterfaceInfo> enumerate_interfaces();
std::vector<std::string> captive_portal_adapters();
void set_captive_portal_polling_enabled(bool enabled) noexcept;
void bind_upstream_interface(std::intptr_t socket, const NetworkRoute& route);
} // namespace platform
} // namespace nd
