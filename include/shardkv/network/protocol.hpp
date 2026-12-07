#pragma once

#include "shardkv/storage/engine.hpp"
#include "shardkv/replication/leader_node.hpp"
#include "shardkv/replication/raft_runtime.hpp"
#include <string>
#include <string_view>

namespace shardkv {

struct Command {
    enum class Type { Ping, Set, Get, Delete, Flush, Info, Invalid } type{Type::Invalid};
    std::string key;
    std::string value;
    std::string error;
};

[[nodiscard]] Command parse_command(std::string_view line);
[[nodiscard]] std::string execute_command(Engine& engine, const Command& command);
[[nodiscard]] std::string execute_command(replication::LeaderNode& leader, const Command& command);
std::string execute_command(replication::RaftClusterRuntime& runtime, Engine& engine, const Command& command);

} // namespace shardkv
