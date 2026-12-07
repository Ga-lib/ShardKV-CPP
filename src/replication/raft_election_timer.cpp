#include "shardkv/replication/raft_election_timer.hpp"
#include <stdexcept>

namespace shardkv::replication {
RaftElectionTimer::RaftElectionTimer(std::chrono::milliseconds minimum,
                                     std::chrono::milliseconds maximum,
                                     std::uint64_t seed)
    : minimum_(minimum), maximum_(maximum), timeout_(minimum), random_(seed) {
    if (minimum_ <= std::chrono::milliseconds::zero() || maximum_ < minimum_)
        throw std::invalid_argument("invalid Raft election timeout range");
    reset();
}
void RaftElectionTimer::reset(Clock::time_point now) {
    std::uniform_int_distribution<std::int64_t> distribution(minimum_.count(), maximum_.count());
    timeout_ = std::chrono::milliseconds(distribution(random_));
    deadline_ = now + timeout_;
}
bool RaftElectionTimer::expired(Clock::time_point now) const { return now >= deadline_; }
} // namespace shardkv::replication
