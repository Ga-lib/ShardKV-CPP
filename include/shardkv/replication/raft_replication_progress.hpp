#pragma once
#include "shardkv/replication/raft_log.hpp"
#include "shardkv/replication/raft_commit_index.hpp"
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace shardkv::replication {

// Leader-side per-peer replication progress and Raft current-term commit rule.
// Caller supplies successful AppendEntries match indexes and invokes this only
// while holding the node's leadership/term serialization lock.
class RaftReplicationProgress {
public:
    RaftReplicationProgress(std::string self_id, std::vector<std::string> peers,
                            RaftLog& log, RaftCommitIndexStore& commit_index);
    void become_leader(std::uint64_t term);
    void record_success(const std::string& peer, std::uint64_t match_index);
    void record_failure(const std::string& peer, std::uint64_t next_index);
    [[nodiscard]] std::uint64_t next_index(const std::string& peer) const;
    [[nodiscard]] std::uint64_t match_index(const std::string& peer) const;
    [[nodiscard]] std::uint64_t advance_commit();
    [[nodiscard]] std::uint64_t commit_index() const;
    [[nodiscard]] std::size_t quorum_size() const noexcept { return (match_.size()/2)+1; }
private:
    std::string self_id_;
    RaftLog& log_;
    RaftCommitIndexStore& commit_store_;
    mutable std::mutex mutex_;
    std::uint64_t term_{0};
    std::unordered_map<std::string,std::uint64_t> next_;
    std::unordered_map<std::string,std::uint64_t> match_;
};

} // namespace shardkv::replication
