#include "shardkv/replication/raft_node.hpp"

#include <limits>
#include <stdexcept>
#include <iostream>
#include <utility>

namespace shardkv::replication {

RaftNode::RaftNode(std::string node_id, std::vector<std::string> peers,
                   RaftMetadataStore& metadata, RaftLog& log,
                   AppendEntriesHandler& append_entries)
    : node_id_(std::move(node_id)), metadata_(metadata), log_(log),
      append_entries_(append_entries), request_vote_(metadata_) {
    if (node_id_.empty() || node_id_.size() > 1024)
        throw std::invalid_argument("Raft node ID must contain 1 to 1024 bytes");
    std::vector<std::string> members{node_id_};
    for (auto& peer : peers) {
        if (peer.empty() || peer.size() > 1024 || peer == node_id_)
            throw std::invalid_argument("invalid Raft peer ID");
        members.push_back(peer);
        if (!peers_.insert(std::move(peer)).second)
            throw std::invalid_argument("duplicate Raft peer ID");
    }
    configuration_.emplace(std::move(members));
}

RaftNode::RaftNode(std::string node_id, std::vector<std::string> peers,
                   RaftMetadataStore& metadata, RaftLog& log,
                   AppendEntriesHandler& append_entries,
                   RaftConfigurationStore& configurations)
    : RaftNode(std::move(node_id), std::move(peers), metadata, log, append_entries) {
    configurations_ = &configurations;
    try {
        set_configuration(configurations.configuration());
    } catch (const std::runtime_error& error) {
        if (std::string(error.what()) != "Raft configuration has not been initialized")
            throw;
        configurations.persist(*configuration_);
    }
}

std::uint64_t RaftNode::begin_election() {
    std::lock_guard lock(mutex_);
    if (!configuration_->contains(node_id_))
        throw std::logic_error("a non-voter cannot start a Raft election");
    const auto current = metadata_.state().current_term;
    if (current == std::numeric_limits<std::uint64_t>::max())
        throw std::overflow_error("Raft term counter exhausted");
    election_term_ = current + 1;
    // The self-vote is fsynced before this node can count it.
    metadata_.persist(election_term_, node_id_);
    role_ = RaftRole::Candidate;
    leader_id_.reset();
    votes_.clear();
    votes_.insert(node_id_);
    // Cluster size is peers plus this node; quorum is floor(N/2) + 1.
    if (configuration_->has_quorum(votes_)) {
        role_ = RaftRole::Leader;
        leader_id_ = node_id_;
    }
    return election_term_;
}

RequestVoteResponse RaftNode::handle_request_vote(const RequestVoteRequest& request) {
    std::lock_guard lock(mutex_);
    if (!configuration_->contains(request.candidate_id) || request.candidate_id == node_id_)
        throw std::invalid_argument("RequestVote candidate is outside configured membership");
    const auto before = metadata_.state().current_term;
    const auto response = request_vote_.handle(request, log_.last_index(), log_.last_term(),
                                               configuration_->contains(node_id_));
    if (response.vote_granted) activity_generation_.fetch_add(1);
    if (response.term > before) {
        role_ = RaftRole::Follower;
        election_term_ = response.term;
        votes_.clear();
        leader_id_.reset();
    }
    return response;
}

void RaftNode::record_vote_response(const std::string& peer_id,
                                    const RequestVoteResponse& response) {
    std::lock_guard lock(mutex_);
    if (!configuration_->contains(peer_id) || peer_id == node_id_)
        throw std::invalid_argument("vote response came from an unconfigured peer");
    const auto current = metadata_.state().current_term;
    if (response.term > current) {
        metadata_.persist(response.term, std::nullopt);
        role_ = RaftRole::Follower;
        election_term_ = response.term;
        votes_.clear();
        leader_id_.reset();
        activity_generation_.fetch_add(1);
        return;
    }
    if (role_ != RaftRole::Candidate || response.term != election_term_ ||
        response.term != current || !response.vote_granted)
        return;

    votes_.insert(peer_id);
    if (configuration_->has_quorum(votes_)) {
        role_ = RaftRole::Leader;
        leader_id_ = node_id_;
    }
}

AppendEntriesResponse RaftNode::handle_append_entries(const AppendEntriesRequest& request) {
    std::lock_guard lock(mutex_);
    if (!peers_.contains(request.leader_id))
        throw std::invalid_argument("AppendEntries leader is outside configured membership");
    const auto current = metadata_.state().current_term;
    const auto response = append_entries_.handle(request);
    if (node_id_=="n3" && request.term<=4)
        std::clog << "[raft-debug] n3 received AppendEntries from " << request.leader_id
                  << " term=" << request.term << " response=" << response.term
                  << " success=" << response.success << '\\n';
    if (configurations_) set_configuration_locked(configurations_->configuration());
    if (request.term >= current && response.term == request.term) {
        role_ = RaftRole::Follower;
        election_term_ = response.term;
        votes_.clear();
        leader_id_ = request.leader_id;
        activity_generation_.fetch_add(1);
    } else if (response.term > current) {
        role_ = RaftRole::Follower;
        election_term_ = response.term;
        votes_.clear();
        leader_id_.reset();
    }
    return response;
}

bool RaftNode::observe_leader_contact(const std::string& leader_id, std::uint64_t term) {
    std::lock_guard lock(mutex_);
    if (!peers_.contains(leader_id))
        throw std::invalid_argument("leader contact is outside configured membership");
    if (term == 0) return false;
    const auto current = metadata_.state().current_term;
    if (term < current) return false;
    if (term > current) metadata_.persist(term, std::nullopt);
    role_ = RaftRole::Follower;
    election_term_ = term;
    votes_.clear();
    leader_id_ = leader_id;
    activity_generation_.fetch_add(1);
    return true;
}

InstallSnapshotResponse RaftNode::handle_install_snapshot(const InstallSnapshotRequest& request,
                                                          RaftSnapshotStore& snapshots) {
    std::lock_guard lock(mutex_);
    if(!peers_.contains(request.leader_id))
        throw std::invalid_argument("InstallSnapshot leader is outside configured membership");
    const auto current=metadata_.state().current_term;
    if(request.term<current)return {current,false,request.snapshot.last_included_index};
    if(request.term>current)metadata_.persist(request.term,std::nullopt);
    // A valid-term leader contact forces step-down even if its snapshot is rejected.
    role_=RaftRole::Follower;election_term_=request.term;votes_.clear();leader_id_=request.leader_id;
    activity_generation_.fetch_add(1);
    const auto response = append_entries_.install_snapshot(request,snapshots);
    if (configurations_) set_configuration_locked(configurations_->configuration());
    return response;
}

RaftRole RaftNode::role() const { std::lock_guard lock(mutex_); return role_; }
std::uint64_t RaftNode::current_term() const {
    std::lock_guard lock(mutex_);
    return metadata_.state().current_term;
}
std::optional<std::string> RaftNode::leader_id() const {
    std::lock_guard lock(mutex_);
    return leader_id_;
}
std::size_t RaftNode::quorum_size() const {
    std::lock_guard lock(mutex_);
    return configuration_->quorum_size();
}
bool RaftNode::is_voter() const {
    std::lock_guard lock(mutex_);
    return configuration_->contains(node_id_);
}

void RaftNode::set_configuration(const RaftConfiguration& configuration) {
    std::lock_guard lock(mutex_);
    set_configuration_locked(configuration);
}

void RaftNode::set_configuration_locked(const RaftConfiguration& configuration) {
    const auto members = configuration.members();
    const bool remains_voter = members.contains(node_id_);
    peers_.clear();
    for (const auto& member : members)
        if (member != node_id_) peers_.insert(member);
    configuration_ = configuration;
    if (!remains_voter) {
        role_ = RaftRole::Follower;
        leader_id_.reset();
        votes_.clear();
        activity_generation_.fetch_add(1);
    }
}

} // namespace shardkv::replication
