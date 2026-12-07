#include "shardkv/replication/request_vote.hpp"

#include <stdexcept>

namespace shardkv::replication {

RequestVoteResponse RequestVoteHandler::handle(
    const RequestVoteRequest& request,
    std::uint64_t local_last_log_index,
    std::uint64_t local_last_log_term,
    bool local_node_is_voter) {
    std::lock_guard lock(mutex_);
    if (request.term == 0)
        throw std::invalid_argument("Raft RequestVote term must be positive");
    if (request.candidate_id.empty() || request.candidate_id.size() > 1024)
        throw std::invalid_argument("Raft candidate ID must contain 1 to 1024 bytes");

    auto state = metadata_.state();
    if (request.term < state.current_term)
        return {state.current_term, false};

    // A higher term invalidates any vote from an earlier term, even when
    // this candidate's log is too old to receive the vote.
    if (request.term > state.current_term) {
        metadata_.persist(request.term, std::nullopt);
        state = metadata_.state();
    }

    if (!local_node_is_voter)
        return {state.current_term, false};

    const bool candidate_log_is_current =
        request.last_log_term > local_last_log_term ||
        (request.last_log_term == local_last_log_term &&
         request.last_log_index >= local_last_log_index);
    const bool has_not_voted_or_same_candidate =
        !state.voted_for || *state.voted_for == request.candidate_id;

    if (!candidate_log_is_current || !has_not_voted_or_same_candidate)
        return {state.current_term, false};

    // Persist the vote before reporting it as granted. A restart must not
    // allow this node to grant a second vote in the same term.
    if (!state.voted_for)
        metadata_.persist(request.term, request.candidate_id);

    return {request.term, true};
}

} // namespace shardkv::replication
