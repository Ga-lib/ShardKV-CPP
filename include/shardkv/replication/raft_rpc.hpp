#pragma once
#include "shardkv/replication/raft_node.hpp"
#include "shardkv/replication/raft_snapshot_transfer.hpp"
#include <span>
#include <chrono>
#include <vector>
#include <cstdint>
#include <memory>
#include <string>

namespace shardkv::replication {
struct RaftEndpoint { std::string host; std::uint16_t port{}; };

[[nodiscard]] RequestVoteResponse send_request_vote(const RaftEndpoint&, const RequestVoteRequest&);
[[nodiscard]] AppendEntriesResponse send_append_entries(const RaftEndpoint&, const AppendEntriesRequest&,
                                                          std::chrono::milliseconds timeout = std::chrono::milliseconds(250));
[[nodiscard]] InstallSnapshotResponse send_install_snapshot(const RaftEndpoint&, const InstallSnapshotRequest&);
struct SnapshotTransferBeginResponse { std::uint64_t term{0}; bool success{false}; std::uint64_t durable_offset{0}; };
struct SnapshotTransferChunkResponse { std::uint64_t term{0}; bool success{false}; std::uint64_t durable_offset{0}; };
struct SnapshotTransferFinishResponse { std::uint64_t term{0}; bool success{false}; std::uint64_t last_included_index{0}; };
[[nodiscard]] SnapshotTransferBeginResponse send_begin_snapshot(const RaftEndpoint&, std::uint64_t, const std::string&, const SnapshotTransferStatus&);
[[nodiscard]] SnapshotTransferChunkResponse send_snapshot_chunk(const RaftEndpoint&, std::uint64_t, const std::string&, const std::string&, std::uint64_t, std::span<const std::uint8_t>);
[[nodiscard]] SnapshotTransferFinishResponse send_finish_snapshot(const RaftEndpoint&, std::uint64_t, const std::string&, const std::string&);

// Bounded, length-delimited, checksummed Raft RPC listener. start()/stop()
// are thread-safe; handlers execute on a fixed-size worker pool.
class RaftRpcServer {
public:
    RaftRpcServer(std::uint16_t port, RaftNode& node, RaftSnapshotStore& snapshots, RaftSnapshotTransferStore* transfers = nullptr, std::size_t workers = 8,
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
