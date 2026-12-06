#include "shardkv/network/protocol.hpp"
#include "shardkv/replication/replica_log.hpp"
#include "shardkv/storage/engine.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
}

int main() {
    const auto root = std::filesystem::temp_directory_path() / "shardkv-test-data";
    const auto dir = root / "storage";
    const auto replica_dir = root / "replica";
    std::filesystem::remove_all(root);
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

        const auto replica_path = replica_dir / "replica.wal";
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            using shardkv::replication::ApplyResult;
            using shardkv::replication::Operation;
            require(replica.apply(1, Operation::Put, "replicated", "first") == ApplyResult::Applied,
                    "first replication record should apply");
            require(replica.apply(1, Operation::Put, "replicated", "ignored") == ApplyResult::Duplicate,
                    "duplicate sequence should be ignored");
            require(replica.apply(3, Operation::Put, "gap", "rejected") == ApplyResult::Gap,
                    "out-of-order sequence should be rejected");
            require(replica.apply(2, Operation::Put, "replicated", "second") == ApplyResult::Applied,
                    "next contiguous record should apply");
            require(follower.get("replicated") == "second", "latest replicated value should be visible");
            require(replica.last_sequence() == 2, "replica sequence should advance contiguously");
        }
        {
            // An incomplete final frame is discarded during recovery.
            std::ofstream tail(replica_path, std::ios::binary | std::ios::app);
            tail.write("SK", 2);
        }
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            require(replica.last_sequence() == 2, "replica sequence should recover from its log");
            require(follower.get("replicated") == "second", "replica data should recover after restart");
            require(replica.apply(3, shardkv::replication::Operation::Delete, "replicated") ==
                        shardkv::replication::ApplyResult::Applied,
                    "next sequence should apply after restart");
        }
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            require(!follower.get("replicated"), "replicated delete should survive restart");
            require(replica.last_sequence() == 3, "delete sequence should survive restart");
        }

        std::filesystem::remove_all(root);
        std::cout << "All ShardKV tests passed\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Test failure: " << ex.what() << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
