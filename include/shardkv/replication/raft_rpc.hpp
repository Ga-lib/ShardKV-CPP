#pragma once
#include "shardkv/replication/raft_node.hpp"
#include "shardkv/replication/raft_tls.hpp"
#include "shardkv/replication/raft_snapshot_transfer.hpp"
#include <filesystem>
#include <span>
#include <chrono>
#include <vector>
#include <cstdint>
#include <memory>
#include <string>

namespace shardkv::replication {
struct RaftEndpoint { std::string host; std::uint16_t port{}; };
struct RaftRpcTlsClientConfig {
    SSL_CTX* context{nullptr};
    std::filesystem::path ca_file;
    std::string expected_peer_id;
    // Retains the context for the complete lifetime of an outbound RPC.
    std::shared_ptr<SSL_CTX> context_owner;
};
struct RaftRpcTlsServerConfig {
    SSL_CTX* context{nullptr};
    std::filesystem::path ca_file;
    // Retains the context for the complete lifetime of an accepted RPC.
    std::shared_ptr<SSL_CTX> context_owner;
};

[[nodiscard]] RequestVoteResponse send_request_vote(const RaftEndpoint&, const RequestVoteRequest&, const RaftRpcTlsClientConfig* tls = nullptr);
[[nodiscard]] AppendEntriesResponse send_append_entries(const RaftEndpoint&, const AppendEntriesRequest&,
                                                          std::chrono::milliseconds timeout = std::chrono::milliseconds(250),
                                                          const RaftRpcTlsClientConfig* tls = nullptr);
[[nodiscard]] InstallSnapshotResponse send_install_snapshot(const RaftEndpoint&, const InstallSnapshotRequest&, const RaftRpcTlsClientConfig* tls = nullptr);
struct SnapshotTransferBeginResponse { std::uint64_t term{0}; bool success{false}; std::uint64_t durable_offset{0}; };
struct SnapshotTransferChunkResponse { std::uint64_t term{0}; bool success{false}; std::uint64_t durable_offset{0}; };
struct SnapshotTransferFinishResponse { std::uint64_t term{0}; bool success{false}; std::uint64_t last_included_index{0}; };
[[nodiscard]] SnapshotTransferBeginResponse send_begin_snapshot(const RaftEndpoint&, std::uint64_t, const std::string&, const SnapshotTransferStatus&, const RaftRpcTlsClientConfig* tls = nullptr);
[[nodiscard]] SnapshotTransferChunkResponse send_snapshot_chunk(const RaftEndpoint&, std::uint64_t, const std::string&, const std::string&, std::uint64_t, std::span<const std::uint8_t>, const RaftRpcTlsClientConfig* tls = nullptr);
[[nodiscard]] SnapshotTransferFinishResponse send_finish_snapshot(const RaftEndpoint&, std::uint64_t, const std::string&, const std::string&, const RaftRpcTlsClientConfig* tls = nullptr);

// Bounded, length-delimited, checksummed Raft RPC listener. start()/stop()
// are thread-safe; handlers execute on a fixed-size worker pool.
class RaftRpcServer {
public:
    RaftRpcServer(std::uint16_t port, RaftNode& node, RaftSnapshotStore& snapshots, RaftSnapshotTransferStore* transfers = nullptr, std::size_t workers = 8,
                  std::size_t pending_limit = 128,
                  const RaftRpcTlsServerConfig* tls = nullptr);
    ~RaftRpcServer();
    RaftRpcServer(const RaftRpcServer&) = delete;
    RaftRpcServer& operator=(const RaftRpcServer&) = delete;
    void start();
    void stop() noexcept;
    // Atomically changes the context used by subsequently accepted connections.
    // Existing TLS sessions continue using the context with which they started.
    void reload_tls_context(std::shared_ptr<SSL_CTX> context);
    [[nodiscard]] std::uint16_t port() const noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace shardkv::replication
