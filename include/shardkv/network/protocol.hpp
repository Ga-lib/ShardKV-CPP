#pragma once

#include "shardkv/storage/engine.hpp"
#include <string>
#include <string_view>

namespace shardkv {

struct Command {
    enum class Type { Ping, Set, Get, Delete, Flush, Invalid } type{Type::Invalid};
    std::string key;
    std::string value;
    std::string error;
};

[[nodiscard]] Command parse_command(std::string_view line);
[[nodiscard]] std::string execute_command(Engine& engine, const Command& command);

} // namespace shardkv
