#pragma once
#include <nativedns/model.hpp>
#include <filesystem>
#include <stdexcept>
#include <nativedns/network.hpp>

namespace nd {
class Error : public std::runtime_error {
public:
    std::string code;
    Error(std::string error_code, std::string message)
        : std::runtime_error(std::move(message)), code(std::move(error_code)) {
    }
};
std::wstring widen(const std::string& text);
std::string narrow(const std::wstring& text);
std::string normalize_host(const std::string& text, bool pattern = false);
// Canonicalize the printable-ASCII DNS names supported by the wire/rules
// layer. Unlike a TLS/URL hostname, DNS labels may contain underscores and
// other service-label characters.
std::string normalize_dns_name(const std::string& text, bool pattern = false);
std::vector<std::string> split_patterns(const std::string& text);
bool host_matches(const std::string& normalized_host, const std::string& normalized_pattern);
void validate(const Config& config);
struct RuntimeOptions {
    int16_t windivert_priority = 123;
    bool clear_dns_cache = false, block_tcp53 = false, intercept_others = false;
    bool captive_portal_detection = false, ignore_interface_down = false;
    bool prepare_system_dns = true;
    uint32_t ttl_min = 0, ttl_max = 2147483647;
};
RuntimeOptions runtime_options(const Config& config);
const Rule& match_rule(const Config& config, const std::string& hostname);
struct RuleDecision {
    const Rule* rule = nullptr;
    bool reinject_udp = false;
    bool captive_bypass = false;
    NetworkRoute route;
    std::vector<std::string> interface_dns;
    std::string error_code, message;
};
struct CompiledRuleEntry {
    size_t rule_index = 0;
    std::vector<std::string> patterns;
    std::string interface_selector;
    std::string interface_match;
};
struct CompiledRules {
    const Config* config = nullptr;
    RuntimeOptions options;
    std::vector<CompiledRuleEntry> entries;
};
CompiledRules compile_rules(const Config& config);
RuleDecision evaluate_compiled_rule(const CompiledRules& compiled,
                                    const std::string& normalized_hostname,
                                    NetworkSnapshotPtr network = {});
// Shared policy decision for the Router and packet fast path. The caller owns
// the configuration snapshot for the lifetime of the returned rule pointer.
RuleDecision
evaluate_rule(const Config& config, const std::string& hostname, NetworkSnapshotPtr network = {});
struct ImportResult {
    Config config;
    std::vector<std::string> warnings;
};
ImportResult import_yoga(const std::filesystem::path& path);
Config load_config(const std::filesystem::path& path);
Config parse_config(std::string text);
void save_config(const Config& config, const std::filesystem::path& path);
// Archives an unreadable existing file alongside path without overwriting path.bak,
// then publishes config atomically. Returns the archived corrupt path if one was moved.
std::filesystem::path save_config_replacing_corrupt(const Config& config,
                                                    const std::filesystem::path& path);
struct ConfigMigrationResult {
    bool migrated = false;
    std::filesystem::path source_path;
};
ConfigMigrationResult migrate_config_if_needed(const std::filesystem::path& target_path,
                                               const std::filesystem::path& config_dir,
                                               const std::string& filename_prefix,
                                               const std::filesystem::path& legacy_user_dir = {});
std::string serialize_config(const Config& config);
std::string protocol_name(Protocol protocol);
std::string pool_type_name(PoolType type);
std::string action_name(Action action);
// Transactional mutations: validate candidate before replacing live snapshot.
class ConfigEditor {
public:
    explicit ConfigEditor(Config config);
    const Config& get() const {
        return config_;
    }
    void add_rule(Rule rule);
    void update_rule(Rule rule);
    void remove_rule(uint32_t id);
    void move_rule(uint32_t id, int direction);
    void clone_rule(uint32_t source_id, uint32_t new_id);
    void add_server(Server server);
    void update_server(Server server);
    void remove_server(uint32_t id);
    void add_pool(ServerPool pool);
    void update_pool(ServerPool pool);
    void remove_pool(uint32_t id);

private:
    void commit(Config next);
    Config config_;
};
} // namespace nd
