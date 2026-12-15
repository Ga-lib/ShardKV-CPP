#pragma once
#include "shardkv/replication/raft_election_timer.hpp"
#include "shardkv/replication/raft_replication_progress.hpp"
#include "shardkv/replication/raft_rpc.hpp"
#include "shardkv/replication/raft_snapshot_transfer.hpp"
#include "shardkv/replication/raft_state_machine.hpp"
#include <chrono>
#include <filesystem>
#include <atomic>
#include <optional>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <unordered_map>
#include <set>

namespace shardkv::replication {
struct RaftPeerConfig { std::string id; RaftEndpoint endpoint; };

// Owns the election/heartbeat loop and RPC listener for one Raft node. Voter
// membership and learner endpoints are recovered from committed durable configuration. propose() returns only after
// quorum commit and local application. This runtime is experimental and is not
// a secure internet-facing service; deployments still need authenticated transport.
class RaftClusterRuntime {
public:
    RaftClusterRuntime(std::string node_id, std::vector<RaftPeerConfig> peers,
                       std::uint16_t listen_port, RaftNode& node, RaftLog& log,
                       RaftReplicationProgress& progress, RaftStateMachine& state_machine,
                       RaftSnapshotStore& snapshots,
                       std::chrono::milliseconds election_min = std::chrono::milliseconds(250),
                       std::chrono::milliseconds election_max = std::chrono::milliseconds(500),
                       std::chrono::milliseconds heartbeat = std::chrono::milliseconds(50),
                       std::size_t snapshot_threshold = 4096,
                       RaftSnapshotTransferStore* transfers = nullptr,
                       RaftConfigurationStore* configurations = nullptr,
                       std::optional<RaftTlsConfig> tls_config = std::nullopt);
    ~RaftClusterRuntime();
    RaftClusterRuntime(const RaftClusterRuntime&) = delete;
    RaftClusterRuntime& operator=(const RaftClusterRuntime&) = delete;
    void start();
    void stop() noexcept;
    // Rebuilds both peer TLS contexts before publishing either replacement.
    void reload_peer_tls();
    // Commit a NOOP barrier, snapshot the exact applied index, install it on every voter,
    // and atomically export the encrypted snapshot plus cluster metadata.
    [[nodiscard]] std::uint64_t create_live_snapshot_bundle(
        const std::filesystem::path& destination,
        std::chrono::milliseconds timeout = std::chrono::seconds(60));
    [[nodiscard]] std::optional<std::string> linearizable_get(const std::string& key, std::chrono::milliseconds timeout = std::chrono::seconds(5));
    [[nodiscard]] std::uint64_t propose(std::string command,
                                        std::chrono::milliseconds timeout = std::chrono::seconds(5));
    [[nodiscard]] bool is_leader() const;
    [[nodiscard]] std::optional<std::string> leader_id() const;
    [[nodiscard]] RaftRole role() const;
    [[nodiscard]] std::uint64_t current_term() const;
    [[nodiscard]] std::uint64_t commit_index() const;
    [[nodiscard]] std::uint64_t last_applied() const;
    [[nodiscard]] std::uint16_t listen_port() const noexcept;
    // Replace voter endpoints after the matching configuration is committed.
    void apply_committed_configuration(const RaftConfiguration& configuration,
                                      std::vector<RaftPeerConfig> peers);
    [[nodiscard]] std::size_t peer_count() const;
    // Register addresses for prospective voters before their configuration commits.
    void register_peer_endpoints(std::vector<RaftPeerConfig> peers);
    // Replicate to a non-voting learner without adding it to election or commit quorums.
    void register_learner(RaftPeerConfig learner);
    [[nodiscard]] std::uint64_t learner_match_index(const std::string& learner_id) const;
    void promote_learner(const std::string& learner_id,
                         std::chrono::milliseconds timeout = std::chrono::seconds(10));
    // Commit a joint configuration, then its stable successor. New voter endpoints
    // must be registered on every node before invoking this operation.
    void change_configuration(std::vector<std::string> new_members,
                              std::vector<RaftPeerConfig> endpoints,
                              std::chrono::milliseconds timeout = std::chrono::seconds(10));
private:
    [[nodiscard]] std::optional<RaftRpcTlsClientConfig> client_tls_for(const std::string& peer_id) const;
    void run();
    void campaign();
    [[nodiscard]] std::set<std::string> replicate_round();
    void activate_leadership(std::uint64_t term);
    void apply_committed();
    void synchronize_committed_configuration();
    void maybe_snapshot();
    [[nodiscard]] std::uint64_t propose_impl(std::string command,
                                             std::chrono::milliseconds timeout,
                                             bool allow_configuration,
                                             std::uint64_t* proposed_index = nullptr);
    struct SnapshotTransferTask {
        std::thread worker;
        std::atomic<bool> done{false};
        std::uint64_t term{0};
        std::uint64_t installed_index{0};
        std::uint64_t higher_term{0};
    };
    void start_snapshot_transfer(const RaftPeerConfig&, RaftSnapshot, std::uint64_t);
    void reap_snapshot_transfers();
    void stop_snapshot_transfers() noexcept;

    std::string node_id_;
    std::vector<RaftPeerConfig> peers_;
    std::vector<RaftPeerConfig> learners_;
    std::unordered_map<std::string,RaftEndpoint> known_endpoints_;
    RaftNode& node_;
    RaftLog& log_;
    RaftReplicationProgress& progress_;
    RaftStateMachine& state_machine_;
    RaftSnapshotStore& snapshots_;
    RaftSnapshotTransferStore* transfers_;
    RaftConfigurationStore* configurations_;
    const std::size_t snapshot_threshold_;
    std::mutex snapshot_mutex_;
    RaftElectionTimer election_timer_;
    std::chrono::milliseconds heartbeat_;
    std::unique_ptr<RaftRpcServer> rpc_server_;
    std::optional<RaftTlsConfig> tls_config_;
    mutable std::mutex tls_mutex_;
    std::unique_ptr<RaftTlsContext> tls_client_context_;
    std::unique_ptr<RaftTlsContext> tls_server_context_;
    RaftRpcTlsServerConfig rpc_tls_server_{};
    mutable std::mutex mutex_;
    std::condition_variable wake_;
    std::mutex proposal_mutex_;
    std::mutex replication_mutex_;
    mutable std::mutex peers_mutex_;
    std::mutex snapshot_workers_mutex_;
    std::unordered_map<std::string,std::shared_ptr<SnapshotTransferTask>> snapshot_workers_;
    std::atomic<std::uint64_t> leadership_barrier_index_{0};
    bool stopping_{false};
    bool started_{false};
    std::thread thread_;
};
} // namespace shardkv::replication
