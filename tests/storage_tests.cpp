#include "shardkv/network/protocol.hpp"
#include "shardkv/storage/engine.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
}

int main() {
    const auto dir = std::filesystem::temp_directory_path() / "shardkv-test-data";
    std::filesystem::remove_all(dir);
    try {
        {
            shardkv::Engine engine(dir);
            engine.put("alpha", "one");
            engine.put("space", "two words");
            require(engine.get("alpha") == "one", "GET should return written value");
            engine.flush();
            engine.put("after-flush", "wal-replay");
        }
        {
            shardkv::Engine recovered(dir);
            require(recovered.get("alpha") == "one", "snapshot value should recover");
            require(recovered.get("space") == "two words", "values with spaces should recover");
            require(recovered.get("after-flush") == "wal-replay", "WAL tail should recover");
            recovered.erase("alpha");
        }
        {
            shardkv::Engine recovered(dir);
            require(!recovered.get("alpha"), "delete should recover");
            const auto parsed = shardkv::parse_command("SET greeting hello world");
            require(parsed.type == shardkv::Command::Type::Set, "SET parser should accept values with spaces");
            require(parsed.value == "hello world", "SET parser should preserve value");
            require(shardkv::execute_command(recovered, shardkv::parse_command("PING")) == "PONG",
                    "PING should return PONG");
        }
        std::filesystem::remove_all(dir);
        std::cout << "All ShardKV tests passed\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Test failure: " << ex.what() << '\n';
        std::filesystem::remove_all(dir);
        return 1;
    }
}
