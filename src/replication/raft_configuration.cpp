#include "shardkv/replication/raft_configuration.hpp"

#include <stdexcept>
#include <utility>

namespace shardkv::replication {

std::set<std::string> RaftConfiguration::validate(std::vector<std::string> members) {
    if (members.empty() || members.size() > 1024)
        throw std::invalid_argument("Raft configuration must contain 1 to 1024 voters");
    std::set<std::string> result;
    for (auto& id : members) {
        if (id.empty() || id.size() > 1024)
            throw std::invalid_argument("Raft member ID must contain 1 to 1024 bytes");
        if (!result.insert(std::move(id)).second)
            throw std::invalid_argument("duplicate Raft configuration member");
    }
    return result;
}

RaftConfiguration::RaftConfiguration(std::vector<std::string> members)
    : old_(validate(std::move(members))) {}

std::set<std::string> RaftConfiguration::members() const {
    if (phase_ == Phase::Stable) return old_;
    auto result = old_;
    result.insert(next_.begin(), next_.end());
    return result;
}

bool RaftConfiguration::contains(const std::string& id) const {
    return phase_ == Phase::Stable ? old_.contains(id)
                                   : old_.contains(id) || next_.contains(id);
}

std::size_t RaftConfiguration::quorum_size() const noexcept {
    const auto majority_size = [](std::size_t n) { return n / 2 + 1; };
    return phase_ == Phase::Stable
        ? majority_size(old_.size())
        : majority_size(old_.size()) + majority_size(next_.size());
}

bool RaftConfiguration::majority(
    const std::set<std::string>& voters,
    const std::set<std::string>& acknowledgements) noexcept {
    std::size_t count = 0;
    for (const auto& voter : voters)
        if (acknowledgements.contains(voter)) ++count;
    return count >= voters.size() / 2 + 1;
}

bool RaftConfiguration::has_quorum(
    const std::set<std::string>& acknowledgements) const {
    return phase_ == Phase::Stable
        ? majority(old_, acknowledgements)
        : majority(old_, acknowledgements) && majority(next_, acknowledgements);
}

void RaftConfiguration::begin_joint(std::vector<std::string> new_members) {
    if (phase_ != Phase::Stable)
        throw std::logic_error("Raft configuration is already joint");
    auto candidate = validate(std::move(new_members));
    if (candidate == old_)
        throw std::invalid_argument("new Raft configuration is unchanged");
    next_ = std::move(candidate);
    phase_ = Phase::Joint;
}

void RaftConfiguration::finalize() {
    if (phase_ != Phase::Joint)
        throw std::logic_error("Raft configuration is not joint");
    old_ = std::move(next_);
    next_.clear();
    phase_ = Phase::Stable;
}

} // namespace shardkv::replication
