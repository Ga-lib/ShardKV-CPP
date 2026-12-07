#include "shardkv/replication/raft_state_machine.hpp"

#include <stdexcept>
#include <string_view>

namespace shardkv::replication {

void RaftStateMachine::validate_command(std::string_view command) {
    if (command == "NOOP") return;
    constexpr std::string_view set_prefix = "SET ";
    constexpr std::string_view delete_prefix = "DELETE ";
    if (command.starts_with(set_prefix)) {
        const auto separator = command.find(' ', set_prefix.size());
        if (separator == std::string_view::npos || separator == set_prefix.size() ||
            separator + 1 == command.size())
            throw std::invalid_argument("SET command must contain a key and non-empty value");
        return;
    }
    if (command.starts_with(delete_prefix)) {
        const auto key = command.substr(delete_prefix.size());
        if (key.empty() || key.find(' ') != std::string_view::npos)
            throw std::invalid_argument("DELETE command must contain exactly one key");
        return;
    }
    throw std::invalid_argument("unsupported Raft state-machine command");
}
void RaftStateMachine::apply_command(const std::string& command) {
    validate_command(command);
    if (command == "NOOP") return;
    constexpr std::string_view set_prefix = "SET ";
    constexpr std::string_view delete_prefix = "DELETE ";
    if (command.starts_with(set_prefix)) {
        const auto separator = command.find(' ', set_prefix.size());
        engine_.put(command.substr(set_prefix.size(), separator - set_prefix.size()),
                    command.substr(separator + 1));
        return;
    }
    const auto key = command.substr(delete_prefix.size());
    (void)engine_.erase(key);
}

std::uint64_t RaftStateMachine::apply_committed(const RaftLog& log,
                                                 std::uint64_t commit_index) {
    const auto applied = applied_index_.value();
    if (applied > commit_index)
        throw std::invalid_argument("last-applied index exceeds the committed index");
    if (commit_index > log.last_index())
        throw std::out_of_range("commit index exceeds the recovered Raft log");

    std::uint64_t count = 0;
    for (std::uint64_t index = applied + 1; index <= commit_index; ++index) {
        const auto entry = log.entries_from(index).front();
        apply_command(entry.command);
        // Engine mutations are individually durable. If a crash occurs before
        // this marker, replay repeats an idempotent SET/DELETE operation.
        applied_index_.persist(index);
        ++count;
    }
    return count;
}

} // namespace shardkv::replication
