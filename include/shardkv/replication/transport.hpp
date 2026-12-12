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

// Sends one bounded replication frame over mandatory mTLS. A fresh TLS connection
// is used per request; SHARDKV_REPLICA_NODE_ID identifies this node and
// SHARDKV_REPLICA_PEER_ID pins the remote node identity. Plaintext is never used.
[[nodiscard]] TransportReply send_record(const Endpoint& endpoint, std::uint64_t sequence,
                                         Operation operation, std::string_view key,
                                         std::string_view value = {},
                                         unsigned retries = 2);

// Runs a blocking mTLS-only follower listener. The configured peer node identity
// is checked before any replication frame is parsed or applied.
void run_replica_server(std::uint16_t port, const std::string& data_directory);

} // namespace shardkv::replication
