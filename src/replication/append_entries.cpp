#include "shardkv/replication/append_entries.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace shardkv::replication {

AppendEntriesResponse AppendEntriesHandler::handle(const AppendEntriesRequest& request) {
    std::lock_guard lock(mutex_);
    if(request.leader_id.empty()||request.leader_id.size()>1024)
        throw std::invalid_argument("Raft leader ID must contain 1 to 1024 bytes");
    if(request.entries.size()>1024)
        throw std::length_error("AppendEntries batch exceeds 1024 entries");
    for(const auto& entry:request.entries)
        if(entry.term==0||entry.term>request.term||entry.command.size()>1024U*1024U)
            throw std::invalid_argument("invalid AppendEntries entry");

    auto state=metadata_.state();
    if(request.term<state.current_term)return {state.current_term,false,log_.last_index()};
    if(request.term>state.current_term){
        metadata_.persist(request.term,std::nullopt);
        state=metadata_.state();
    }

    const auto local_last=log_.last_index();
    if(request.prev_log_index>local_last)
        return {state.current_term,false,local_last};
    if(log_.term_at(request.prev_log_index)!=request.prev_log_term)
        return {state.current_term,false,request.prev_log_index==0?0:request.prev_log_index-1};

    std::uint64_t index=request.prev_log_index+1;
    std::size_t incoming=0;
    while(incoming<request.entries.size()&&index<=log_.last_index()){
        const auto local=log_.entries_from(index).front();
        if(local.term!=request.entries[incoming].term){
            if(index<=commit_index_)
                return {state.current_term,false,index-1};
            std::vector<RaftLogEntry> replacement(
                request.entries.begin()+static_cast<std::ptrdiff_t>(incoming),request.entries.end());
            log_.replace_suffix(index,replacement);
            incoming=request.entries.size();
            break;
        }
        if(local.command!=request.entries[incoming].command)
            return {state.current_term,false,index-1};
        ++incoming;++index;
    }
    if(incoming<request.entries.size()){
        std::vector<RaftLogEntry> suffix(request.entries.begin()+static_cast<std::ptrdiff_t>(incoming),request.entries.end());
        log_.replace_suffix(log_.last_index()+1,suffix);
    }

    const auto matched=request.prev_log_index+request.entries.size();
    commit_index_=std::max(commit_index_,std::min(request.leader_commit,log_.last_index()));
    return {state.current_term,true,matched};
}

std::uint64_t AppendEntriesHandler::commit_index() const {
    std::lock_guard lock(mutex_);
    return commit_index_;
}

} // namespace shardkv::replication
