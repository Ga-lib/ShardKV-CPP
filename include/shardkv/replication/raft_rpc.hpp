#pragma once
#include "shardkv/replication/raft_node.hpp"
#include <cstdint>
#include <memory>
#include <string>

namespace shardkv::replication {
struct RaftEndpoint { std::string host; std::uint16_t port{}; };

[[nodiscard]] RequestVoteResponse send_request_vote(const RaftEndpoint&, const RequestVoteRequest&);
[[nodiscard]] AppendEntriesResponse send_append_entries(const RaftEndpoint&, const AppendEntriesRequest&);
[[nodiscard]] InstallSnapshotResponse send_install_snapshot(const RaftEndpoint&, const InstallSnapshotRequest&);

// Bounded, length-delimited, checksummed Raft RPC listener. start()/stop()
// are thread-safe; handlers execute on a fixed-size worker pool.
class RaftRpcServer {
public:
    RaftRpcServer(std::uint16_t port, RaftNode& node, RaftSnapshotStore& snapshots, std::size_t workers = 8,
                  std::size_t pending_limit = 128);
    ~RaftRpcServer();
    RaftRpcServer(const RaftRpcServer&) = delete;
    RaftRpcServer& operator=(const RaftRpcServer&) = delete;
    void start();
    void stop() noexcept;
    [[nodiscard]] std::uint16_t port() const noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace shardkv::replication
