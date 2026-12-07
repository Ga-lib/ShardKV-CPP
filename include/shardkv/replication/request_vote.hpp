#pragma once

#include "shardkv/replication/raft_metadata.hpp"

#include <cstdint>
#include <mutex>
#include <string>

namespace shardkv::replication {

struct RequestVoteRequest {
    std::uint64_t term{0};
    std::string candidate_id;
    std::uint64_t last_log_index{0};
    std::uint64_t last_log_term{0};
};

struct RequestVoteResponse {
    std::uint64_t term{0};
    bool vote_granted{false};
};

// Implements the Raft RequestVote rules over durable currentTerm/votedFor.
// The caller supplies its last durable log index and term.
class RequestVoteHandler {
public:
    explicit RequestVoteHandler(RaftMetadataStore& metadata) : metadata_(metadata) {}

    [[nodiscard]] RequestVoteResponse handle(
        const RequestVoteRequest& request,
        std::uint64_t local_last_log_index,
        std::uint64_t local_last_log_term,
    bool local_node_is_voter = true);

private:
    RaftMetadataStore& metadata_;
    std::mutex mutex_;
};

} // namespace shardkv::replication
