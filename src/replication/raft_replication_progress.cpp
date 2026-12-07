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
}
void RaftReplicationProgress::become_leader(std::uint64_t term) {
    std::lock_guard lock(mutex_);
    if(term==0) throw std::invalid_argument("Raft leader term must be positive");
    term_=term;
    const auto next=log_.last_index()+1;
    for(auto& [peer,index]:next_) { (void)peer; index=next; }
    for(auto& [peer,index]:match_) index=(peer==self_id_?log_.last_index():0);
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
    const auto quorum=(match_.size()/2)+1;
    std::vector<std::uint64_t> matched;
    matched.reserve(match_.size());
    for(const auto& [peer,index]:match_) { (void)peer; matched.push_back(index); }
    std::sort(matched.begin(),matched.end(),std::greater<>());
    const auto candidate=matched[quorum-1];
    const auto current=commit_store_.value();
    if(candidate>current && log_.term_at(candidate)==term_) commit_store_.persist(candidate);
    return commit_store_.value();
}
std::uint64_t RaftReplicationProgress::commit_index() const { return commit_store_.value(); }
} // namespace shardkv::replication
