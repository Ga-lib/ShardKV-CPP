#include "shardkv/replication/raft_replication_progress.hpp"
#include <algorithm>
#include <stdexcept>
#include <utility>

namespace shardkv::replication {
RaftReplicationProgress::RaftReplicationProgress(std::string self_id,std::vector<std::string> peers,
                                                 RaftLog& log,RaftCommitIndexStore& commit)
    : self_id_(std::move(self_id)),log_(log),commit_store_(commit) {
    if(self_id_.empty()) throw std::invalid_argument("Raft self ID is required");
    match_.emplace(self_id_,log_.last_index());
    for(const auto& peer:peers) {
        if(peer.empty()||peer==self_id_||match_.contains(peer))
            throw std::invalid_argument("invalid or duplicate Raft peer");
        match_.emplace(peer,0);
        next_.emplace(peer,log_.last_index()+1);
    }
    if(commit_store_.value()>log_.last_index())
        throw std::runtime_error("commit index exceeds Raft log end");
    std::vector<std::string> members;
    members.reserve(match_.size());
    for(const auto& [id,index]:match_){(void)index;members.push_back(id);}
    configuration_.emplace(std::move(members));
}
void RaftReplicationProgress::become_leader(std::uint64_t term) {
    std::lock_guard lock(mutex_);
    if(term==0) throw std::invalid_argument("Raft leader term must be positive");
    term_=term;
    const auto next=log_.last_index()+1;
    for(auto& [peer,index]:next_) { (void)peer; index=next; }
    for(auto& [peer,index]:match_) index=(peer==self_id_?log_.last_index():0);
}
void RaftReplicationProgress::add_replication_target(const std::string& peer) {
    std::lock_guard lock(mutex_);
    if (peer.empty() || peer == self_id_ || match_.contains(peer))
        throw std::invalid_argument("invalid or duplicate Raft replication target");
    match_.emplace(peer, 0);
    next_.emplace(peer, log_.last_index() + 1);
}
void RaftReplicationProgress::remove_replication_target(const std::string& peer) {
    std::lock_guard lock(mutex_);
    if (configuration_->contains(peer))
        throw std::invalid_argument("cannot remove an active voter replication target");
    if (match_.erase(peer) == 0)
        throw std::invalid_argument("unknown Raft replication target");
    next_.erase(peer);
}
void RaftReplicationProgress::record_success(const std::string& peer,std::uint64_t matched) {
    std::lock_guard lock(mutex_);
    auto it=match_.find(peer);
    if(it==match_.end()||peer==self_id_) throw std::invalid_argument("unknown replication peer");
    if(matched>log_.last_index()) throw std::out_of_range("peer match index exceeds local log");
    it->second=std::max(it->second,matched);
    next_[peer]=it->second+1;
}
void RaftReplicationProgress::record_failure(const std::string& peer,std::uint64_t next) {
    std::lock_guard lock(mutex_);
    auto it=next_.find(peer);
    if(it==next_.end()) throw std::invalid_argument("unknown replication peer");
    it->second=std::max<std::uint64_t>(1,std::min(it->second>1?it->second-1:1,next));
}
std::uint64_t RaftReplicationProgress::next_index(const std::string& peer) const {
    std::lock_guard lock(mutex_); auto it=next_.find(peer);
    if(it==next_.end()) throw std::invalid_argument("unknown replication peer");
    return it->second;
}
std::uint64_t RaftReplicationProgress::match_index(const std::string& peer) const {
    std::lock_guard lock(mutex_); auto it=match_.find(peer);
    if(it==match_.end()) throw std::invalid_argument("unknown replication peer");
    return it->second;
}
std::uint64_t RaftReplicationProgress::advance_commit() {
    std::lock_guard lock(mutex_);
    match_[self_id_] = log_.last_index();
    const auto current=commit_store_.value();
    for(auto candidate=log_.last_index();candidate>current;--candidate) {
        if(log_.term_at(candidate)!=term_) continue;
        std::set<std::string> acknowledgements;
        for(const auto& [peer,index]:match_)
            if(index>=candidate) acknowledgements.insert(peer);
        if(configuration_->has_quorum(acknowledgements)) {
            commit_store_.persist(candidate);
            break;
        }
    }
    return commit_store_.value();
}
std::uint64_t RaftReplicationProgress::commit_index() const { return commit_store_.value(); }
std::size_t RaftReplicationProgress::quorum_size() const {
    std::lock_guard lock(mutex_);
    return configuration_->quorum_size();
}
bool RaftReplicationProgress::has_quorum(const std::set<std::string>& acknowledgements) const {
    std::lock_guard lock(mutex_);
    return configuration_->has_quorum(acknowledgements);
}
void RaftReplicationProgress::set_configuration(const RaftConfiguration& configuration) {
    std::lock_guard lock(mutex_);
    const auto members=configuration.members();
    if (!members.contains(self_id_))
        throw std::invalid_argument("a removed voter cannot retain a leader replication progress tracker");
    std::unordered_map<std::string,std::uint64_t> next_match;
    std::unordered_map<std::string,std::uint64_t> next_next;
    // Preserve registered learners while dropping peers removed from the voter set.
    for (const auto& [peer, matched] : match_) {
        if (peer != self_id_ && !configuration_->contains(peer) && !members.contains(peer)) {
            next_match.emplace(peer, matched);
            next_next.emplace(peer, next_.at(peer));
        }
    }
    for(const auto& member:members) {
        const auto old_match=match_.find(member);
        const auto matched=old_match==match_.end()?0:old_match->second;
        next_match.emplace(member,matched);
        if(member!=self_id_) {
            const auto old_next=next_.find(member);
            next_next.emplace(member,old_next==next_.end()?matched+1:old_next->second);
        }
    }
    match_=std::move(next_match);
    next_=std::move(next_next);
    configuration_=configuration;
}
} // namespace shardkv::replication
