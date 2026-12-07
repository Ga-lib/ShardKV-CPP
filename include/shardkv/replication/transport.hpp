#pragma once

#include "shardkv/replication/replica_log.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace shardkv::replication {

struct Endpoint {
    std::string host;
    std::uint16_t port{};
};

struct TransportReply {
    ApplyResult result{ApplyResult::Gap};
    std::uint64_t last_sequence{};
};

// Sends one bounded replication frame. A fresh TCP connection is used per request,
// so callers can safely reconnect and retry the same sequence after a timeout.
[[nodiscard]] TransportReply send_record(const Endpoint& endpoint, std::uint64_t sequence,
                                         Operation operation, std::string_view key,
                                         std::string_view value = {},
                                         unsigned retries = 2);

// Runs a blocking follower TCP listener. The process exits when the listener is closed
// or a fatal socket error occurs.
void run_replica_server(std::uint16_t port, const std::string& data_directory);

} // namespace shardkv::replication
