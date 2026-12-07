#include "shardkv/replication/raft_runtime.hpp"
#include <algorithm>
#include <stdexcept>
#include <thread>
#include <unordered_set>
#include <utility>

namespace shardkv::replication {
RaftClusterRuntime::RaftClusterRuntime(std::string id,std::vector<RaftPeerConfig> peers,
                                       std::uint16_t port,RaftNode& node,RaftLog& log,
                                       RaftReplicationProgress& progress,RaftStateMachine& machine,
                                       std::chrono::milliseconds election_min,
                                       std::chrono::milliseconds election_max,
                                       std::chrono::milliseconds heartbeat)
    : node_id_(std::move(id)),peers_(std::move(peers)),node_(node),log_(log),
      progress_(progress),state_machine_(machine),election_timer_(election_min,election_max),
      heartbeat_(heartbeat),rpc_server_(std::make_unique<RaftRpcServer>(port,node_)) {
    if(node_id_.empty()||heartbeat_<=std::chrono::milliseconds::zero())
        throw std::invalid_argument("invalid Raft runtime identity or heartbeat interval");
    std::unordered_set<std::string> ids;
    for(const auto&p:peers_){
        if(p.id.empty()||p.id==node_id_||!ids.insert(p.id).second||
           p.endpoint.host.empty()||p.endpoint.port==0)
            throw std::invalid_argument("invalid or duplicate Raft peer configuration");
    }
    if(ids.size()!=node_.peer_count())
        throw std::invalid_argument("runtime peers do not match RaftNode membership");
    for(const auto& peer:ids)
        if(!node_.is_configured_peer(peer))
            throw std::invalid_argument("runtime peer is absent from RaftNode membership");
}
RaftClusterRuntime::~RaftClusterRuntime(){stop();}
void RaftClusterRuntime::start(){
    std::lock_guard lock(mutex_);
    if(started_)throw std::logic_error("Raft runtime already started");
    rpc_server_->start();stopping_=false;started_=true;
    thread_=std::thread(&RaftClusterRuntime::run,this);
}
void RaftClusterRuntime::stop()noexcept{
    {
        std::lock_guard lock(mutex_);
        if(!started_)return;
        stopping_=true;
    }
    wake_.notify_all();
    if(thread_.joinable())thread_.join();
    rpc_server_->stop();
    std::lock_guard lock(mutex_);started_=false;
}
std::uint64_t RaftClusterRuntime::propose(std::string command,std::chrono::milliseconds timeout){
    if(command.empty()||command.size()>1024U*1024U||timeout<=std::chrono::milliseconds::zero())
        throw std::invalid_argument("invalid Raft proposal or timeout");
    RaftStateMachine::validate_command(command);
    std::lock_guard proposal_lock(proposal_mutex_);
    { std::lock_guard lock(mutex_); if(!started_||stopping_) throw std::runtime_error("Raft runtime is not running"); }
    if(!is_leader())throw std::runtime_error("this Raft node is not the leader");
    const auto term=node_.current_term();
    const auto index=log_.last_index()+1;
    log_.replace_suffix(index,{{term,std::move(command)}});
    wake_.notify_one();
    std::unique_lock lock(mutex_);
    const bool committed=wake_.wait_for(lock,timeout,[&]{
        return stopping_||progress_.commit_index()>=index||
               node_.role()!=RaftRole::Leader||node_.current_term()!=term;
    });
    if(progress_.commit_index()>=index)return index;
    if(!committed)throw std::runtime_error("Raft proposal timed out before quorum commit");
    throw std::runtime_error("Raft leadership lost before proposal committed");
}
bool RaftClusterRuntime::is_leader()const{return node_.role()==RaftRole::Leader;}
RaftRole RaftClusterRuntime::role()const{return node_.role();}
std::uint64_t RaftClusterRuntime::current_term()const{return node_.current_term();}
std::uint64_t RaftClusterRuntime::commit_index()const{return progress_.commit_index();}
std::uint64_t RaftClusterRuntime::last_applied()const{return state_machine_.last_applied();}
std::uint16_t RaftClusterRuntime::listen_port()const noexcept{return rpc_server_->port();}
void RaftClusterRuntime::apply_committed(){
    const auto committed=progress_.commit_index();
    if(committed>state_machine_.last_applied())(void)state_machine_.apply_committed(log_,committed);
    wake_.notify_all();
}
void RaftClusterRuntime::campaign(){
    const auto term=node_.begin_election();
    election_timer_.reset();
    if(node_.role()==RaftRole::Leader){progress_.become_leader(term);return;}
    const RequestVoteRequest request{term,node_id_,log_.last_index(),log_.last_term()};
    for(const auto&peer:peers_){
        try{
            const auto response=send_request_vote(peer.endpoint,request);
            node_.record_vote_response(peer.id,response);
        }catch(const std::exception&){/* unreachable peer: election continues */}
        if(node_.role()!=RaftRole::Candidate)break;
    }
    if(node_.role()==RaftRole::Leader){progress_.become_leader(term);apply_committed();}
}
void RaftClusterRuntime::replicate_round(){
    const auto term=node_.current_term();
    for(const auto&peer:peers_){
        if(node_.role()!=RaftRole::Leader||node_.current_term()!=term)return;
        auto next=progress_.next_index(peer.id);
        const auto last=log_.last_index();
        if(next>last+1){progress_.record_failure(peer.id,last+1);next=last+1;}
        const auto prev=next-1;
        AppendEntriesRequest request;
        request.term=term;request.leader_id=node_id_;request.prev_log_index=prev;
        request.prev_log_term=log_.term_at(prev);request.leader_commit=progress_.commit_index();
        if(next<=last){
            auto entries=log_.entries_from(next);
            if(entries.size()>64)entries.resize(64);
            request.entries=std::move(entries);
        }
        try{
            const auto response=send_append_entries(peer.endpoint,request);
            if(response.term>term){node_.record_vote_response(peer.id,{response.term,false});return;}
            if(response.success) {
                progress_.record_success(peer.id,response.match_index);
                (void)progress_.advance_commit();
                apply_committed();
            } else {
                progress_.record_failure(peer.id,response.match_index+1);
            }
        }catch(const std::exception&){/* retain progress and retry on next heartbeat */}
    }
    if(node_.role()==RaftRole::Leader){(void)progress_.advance_commit();apply_committed();}
}
void RaftClusterRuntime::run(){
    election_timer_.reset();
    auto observed=node_.activity_generation();
    auto last_heartbeat=RaftElectionTimer::Clock::now();
    std::unique_lock lock(mutex_);
    while(!stopping_){
        wake_.wait_for(lock,heartbeat_);
        if(stopping_)break;
        lock.unlock();
        try{
            const auto now=RaftElectionTimer::Clock::now();
            const auto generation=node_.activity_generation();
            if(generation!=observed){observed=generation;election_timer_.reset(now);}
            if(node_.role()==RaftRole::Leader){
                if(now-last_heartbeat>=heartbeat_){replicate_round();last_heartbeat=now;}
                else { (void)progress_.advance_commit(); apply_committed(); }
            }else if(election_timer_.expired(now)){
                campaign();observed=node_.activity_generation();
            }
        }catch(const std::exception&){/* keep the event loop alive; next tick retries */}
        lock.lock();
    }
}
} // namespace shardkv::replication
