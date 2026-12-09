#include "shardkv/replication/append_entries.hpp"
#include "shardkv/replication/raft_configuration_entry.hpp"
#include "shardkv/replication/raft_test_hooks.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace shardkv::replication {

AppendEntriesHandler::AppendEntriesHandler(RaftMetadataStore& metadata, RaftLog& log,
                                           RaftCommitIndexStore& commit_index)
    : metadata_(metadata), log_(log), commit_index_(commit_index.value()),
      durable_commit_index_(&commit_index) {
    if (commit_index_ > log_.last_index())
        throw std::runtime_error("durable Raft commit index exceeds the recovered log");
}

AppendEntriesHandler::AppendEntriesHandler(RaftMetadataStore& metadata, RaftLog& log,
                                           RaftCommitIndexStore& commit_index,
                                           RaftStateMachine& state_machine)
    : AppendEntriesHandler(metadata, log, commit_index) {
    state_machine_ = &state_machine;
    // Snapshot installation persists the state and last-applied marker before
    // it compacts the log and advances commitIndex. A crash in that window must
    // finish the snapshot boundary and commit marker before serving any RPC.
    if (const auto snapshot = state_machine_->recovered_snapshot()) {
        const auto index = snapshot->last_included_index;
        const auto term = snapshot->last_included_term;
        if (index > log_.base_index()) {
            if (index > log_.last_index() || log_.term_at(index) != term)
                log_.install_snapshot_boundary(index, term);
            else
                log_.compact_prefix(index, term);
        } else if (index == log_.base_index() && term != log_.base_term()) {
            throw std::runtime_error("recovered Raft snapshot conflicts with compacted log boundary");
        }
        if (index > commit_index_) {
            durable_commit_index_->persist(index);
            commit_index_ = index;
        }
    }
    const auto applied = state_machine_->last_applied();
    if (applied > commit_index_) {
        if (applied > log_.last_index())
            throw std::runtime_error("recovered Raft applied index exceeds snapshot-repaired log");
        durable_commit_index_->persist(applied);
        commit_index_ = applied;
    }
    // A different crash window persists commitIndex before applying it.
    // Complete that committed prefix before accepting replication traffic.
    (void)state_machine_->apply_committed(log_, commit_index_);
}

AppendEntriesResponse AppendEntriesHandler::handle(const AppendEntriesRequest& request) {
    std::lock_guard lock(mutex_);
    if(request.term==0)
        throw std::invalid_argument("Raft AppendEntries term must be positive");
    if(request.leader_id.empty()||request.leader_id.size()>1024)
        throw std::invalid_argument("Raft leader ID must contain 1 to 1024 bytes");
    if(request.entries.size()>1024)
        throw std::length_error("AppendEntries batch exceeds 1024 entries");
    for(const auto& entry:request.entries) {
        if(entry.term==0||entry.term>request.term||entry.command.size()>1024U*1024U)
            throw std::invalid_argument("invalid AppendEntries entry");
        if (RaftConfigurationLogEntry::is_entry(entry.command)) {
            if (!RaftConfigurationLogEntry::decode(entry.command))
                throw std::invalid_argument("invalid Raft configuration entry in AppendEntries");
        } else if (state_machine_) {
            RaftStateMachine::validate_command(entry.command);
        }
    }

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
    const auto next_commit = std::max(commit_index_, std::min(request.leader_commit, log_.last_index()));
    if (durable_commit_index_ && next_commit > durable_commit_index_->value())
        durable_commit_index_->persist(next_commit);
    commit_index_ = next_commit;

    // Commit is durable before application. If application fails, this RPC is
    // not acknowledged; restart or a later retry resumes from lastApplied.
    if (state_machine_ && commit_index_ > state_machine_->last_applied())
        (void)state_machine_->apply_committed(log_, commit_index_);
    return {state.current_term,true,matched};
}

InstallSnapshotResponse AppendEntriesHandler::install_snapshot(const InstallSnapshotRequest& request,
                                                                 RaftSnapshotStore& snapshots) {
    std::lock_guard lock(mutex_);
    if(request.term==0||request.leader_id.empty()||request.leader_id.size()>1024)
        throw std::invalid_argument("invalid InstallSnapshot leader or term");
    if(!state_machine_||!durable_commit_index_)
        throw std::logic_error("InstallSnapshot requires durable commit and state-machine stores");
    const auto state=metadata_.state();
    if(request.term<state.current_term)return {state.current_term,false,request.snapshot.last_included_index};
    const auto index=request.snapshot.last_included_index;
    const auto term=request.snapshot.last_included_term;
    if(term>request.term)
        throw std::invalid_argument("snapshot boundary term exceeds the leader term");
    if(index<commit_index_||index<state_machine_->last_applied()||index<log_.base_index())
        return {state.current_term,false,index};
    if(index==log_.base_index()&&term!=log_.base_term())
        throw std::invalid_argument("snapshot conflicts with compacted log boundary");
    if(index<=commit_index_&&index>log_.base_index()&&log_.term_at(index)!=term)
        throw std::invalid_argument("snapshot conflicts with an already committed log entry");
    state_machine_->restore_snapshot(request.snapshot,snapshots);
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(test_hooks::FailurePoint::AfterSnapshotRestore,
                           "injected crash after Raft snapshot restore");
#endif
    if(index>log_.base_index()) {
        if(index<=log_.last_index()&&log_.term_at(index)==term)log_.compact_prefix(index,term);
        else log_.install_snapshot_boundary(index,term);
    }
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(test_hooks::FailurePoint::AfterSnapshotLogUpdate,
                           "injected crash after Raft snapshot log update");
#endif
    if(index>durable_commit_index_->value())durable_commit_index_->persist(index);
    commit_index_=std::max(commit_index_,index);
    return {state.current_term,true,index};
}

std::uint64_t AppendEntriesHandler::commit_index() const {
    std::lock_guard lock(mutex_);
    return commit_index_;
}

} // namespace shardkv::replication
