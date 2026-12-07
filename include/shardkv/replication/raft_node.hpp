#pragma once

#include "shardkv/replication/append_entries.hpp"
#include "shardkv/replication/request_vote.hpp"
#include "shardkv/replication/raft_configuration.hpp"

#include <cstdint>
#include <atomic>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_set>
#include <vector>

namespace shardkv::replication {

enum class RaftRole { Follower, Candidate, Leader };

// Deterministic Raft role/election core for a fixed, configured membership.
// The embedding server is responsible for election timers and RPC transport.
class RaftNode {
public:
    RaftNode(std::string node_id, std::vector<std::string> peers,
             RaftMetadataStore& metadata, RaftLog& log,
             AppendEntriesHandler& append_entries);
    RaftNode(std::string node_id, std::vector<std::string> peers,
             RaftMetadataStore& metadata, RaftLog& log,
             AppendEntriesHandler& append_entries, RaftConfigurationStore& configurations);

    // Starts a new election term and durably votes for this node.
    // A single-node cluster becomes leader immediately.
    [[nodiscard]] std::uint64_t begin_election();

    // Handles an inbound RequestVote using this node's durable log state.
    [[nodiscard]] RequestVoteResponse handle_request_vote(
        const RequestVoteRequest& request);

    // Records one configured peer's election response. Higher terms force
    // an immediate durable step-down. Duplicate peer responses count once.
    void record_vote_response(const std::string& peer_id,
                              const RequestVoteResponse& response);

    // Valid-term AppendEntries establishes the sender as leader and makes
    // this node a follower, even when log matching requires a retry.
    [[nodiscard]] AppendEntriesResponse handle_append_entries(
        const AppendEntriesRequest& request);
    [[nodiscard]] InstallSnapshotResponse handle_install_snapshot(
        const InstallSnapshotRequest& request, RaftSnapshotStore& snapshots);

    // Records authenticated-by-membership leader contact without requiring a
    // log match. Used by chunked snapshot RPCs before any staged bytes are accepted.
    [[nodiscard]] bool observe_leader_contact(const std::string& leader_id,
                                               std::uint64_t term);

    [[nodiscard]] RaftRole role() const;
    [[nodiscard]] std::uint64_t current_term() const;
    [[nodiscard]] std::optional<std::string> leader_id() const;
    [[nodiscard]] std::size_t quorum_size() const;
    [[nodiscard]] bool is_voter() const;
    // Install a configuration only after its corresponding log entry commits.
    void set_configuration(const RaftConfiguration& configuration);
    [[nodiscard]] std::size_t peer_count() const noexcept { return peers_.size(); }
    [[nodiscard]] bool is_configured_peer(const std::string& peer_id) const noexcept { return peers_.contains(peer_id); }
    [[nodiscard]] std::uint64_t activity_generation() const noexcept { return activity_generation_.load(); }

private:
    void set_configuration_locked(const RaftConfiguration& configuration);

    std::string node_id_;
    std::unordered_set<std::string> peers_;
    std::optional<RaftConfiguration> configuration_;
    RaftConfigurationStore* configurations_{nullptr};
    RaftMetadataStore& metadata_;
    RaftLog& log_;
    AppendEntriesHandler& append_entries_;
    RequestVoteHandler request_vote_;
    mutable std::mutex mutex_;
    RaftRole role_{RaftRole::Follower};
    std::uint64_t election_term_{0};
    std::set<std::string> votes_;
    std::optional<std::string> leader_id_;
    std::atomic<std::uint64_t> activity_generation_{0};
};

} // namespace shardkv::replication
