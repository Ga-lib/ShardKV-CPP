#pragma once
#include "shardkv/replication/raft_configuration.hpp"
#include <optional>
#include <string>
#include <string_view>
namespace shardkv::replication {
// A versioned, checksummed log-command envelope. The reserved prefix keeps
// configuration records distinct from ordinary KV state-machine commands.
class RaftConfigurationLogEntry {
public:
    [[nodiscard]] static std::string encode(const RaftConfiguration& configuration);
    [[nodiscard]] static bool is_entry(std::string_view command) noexcept;
    [[nodiscard]] static std::optional<RaftConfiguration> decode(std::string_view command);
};
} // namespace shardkv::replication
