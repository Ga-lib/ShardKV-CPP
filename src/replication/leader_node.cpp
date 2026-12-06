#include "shardkv/replication/leader_node.hpp"

#include <map>
#include <stdexcept>
#include <utility>

namespace shardkv::replication {

LeaderNode::LeaderNode(std::filesystem::path directory, Endpoint follower,
                       std::chrono::milliseconds retry_interval)
    : engine_(directory),
      outbox_(directory / "leader.outbox"),
      follower_(std::move(follower)),
      retry_interval_(retry_interval) {
    if (follower_.host.empty() || follower_.port == 0)
        throw std::invalid_argument("replication follower endpoint is required");
    if (retry_interval_ <= std::chrono::milliseconds::zero())
        throw std::invalid_argument("replication retry interval must be positive");
    recover_local_state();
    worker_ = std::thread(&LeaderNode::replication_loop, this);
}

LeaderNode::~LeaderNode() {
    {
        std::lock_guard lock(worker_mutex_);
        stopping_ = true;
    }
    worker_cv_.notify_all();
    if (worker_.joinable()) worker_.join();
}

void LeaderNode::recover_local_state() {
    // The outbox is the write-ahead source for replicated writes. Reconcile only
    // each key's final state, avoiding repeated historical WAL appends on restart.
    std::map<std::string, OutboxRecord, std::less<>> latest;
    for (const auto& record : outbox_.records())
        latest.insert_or_assign(record.key, record);
    for (const auto& [key, record] : latest) {
        if (record.operation == Operation::Put) {
            const auto current = engine_.get(key);
            if (!current || *current != record.value) engine_.put(key, record.value);
        } else if (engine_.get(key)) {
            engine_.erase(key);
        }
    }
}

void LeaderNode::put(std::string key, std::string value) {
    std::lock_guard lock(write_mutex_);
    (void)outbox_.append(Operation::Put, key, value);
    engine_.put(std::move(key), std::move(value));
    worker_cv_.notify_one();
}

bool LeaderNode::erase(std::string key) {
    std::lock_guard lock(write_mutex_);
    (void)outbox_.append(Operation::Delete, key);
    const bool existed = engine_.erase(std::move(key));
    worker_cv_.notify_one();
    return existed;
}

std::optional<std::string> LeaderNode::get(std::string_view key) const {
    return engine_.get(key);
}

void LeaderNode::flush() {
    std::lock_guard lock(write_mutex_);
    engine_.flush();
}

std::size_t LeaderNode::pending_replication() const {
    return outbox_.pending_count();
}
std::uint64_t LeaderNode::last_sequence() const { return outbox_.last_sequence(); }
std::uint64_t LeaderNode::acknowledged_sequence() const { return outbox_.acknowledged_sequence(); }

void LeaderNode::replication_loop() {
    std::unique_lock lock(worker_mutex_);
    while (!stopping_) {
        worker_cv_.wait_for(lock, retry_interval_);
        if (stopping_) break;
        lock.unlock();
        try {
            (void)outbox_.replicate_pending(follower_, 1);
        } catch (const std::exception&) {
            // Keep the records pending. The next interval retries from the
            // last durable acknowledgement; transient outages are expected.
        }
        lock.lock();
    }
}

} // namespace shardkv::replication
