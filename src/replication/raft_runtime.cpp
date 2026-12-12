#include "shardkv/replication/raft_runtime.hpp"
#include "shardkv/replication/raft_configuration_entry.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <unordered_set>
#include <utility>
#include <sys/stat.h>
#include <unistd.h>

namespace shardkv::replication {
namespace {
std::uint32_t snapshot_crc32(const std::vector<std::uint8_t>& bytes) {
    std::uint32_t crc=0xffffffffU;
    for(const auto byte:bytes){crc^=byte;for(int i=0;i<8;++i)crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));}
    return ~crc;
}
std::string snapshot_transfer_id(std::uint64_t term,const RaftSnapshot& snapshot,std::uint32_t checksum) {
    std::ostringstream out;out<<"raft-"<<term<<"-"<<snapshot.last_included_index<<"-"<<std::hex<<checksum;return out.str();
}
}
RaftClusterRuntime::RaftClusterRuntime(std::string id,std::vector<RaftPeerConfig> peers,
                                       std::uint16_t port,RaftNode& node,RaftLog& log,
                                       RaftReplicationProgress& progress,RaftStateMachine& machine,
                                       RaftSnapshotStore& snapshots,
                                       std::chrono::milliseconds election_min,
                                       std::chrono::milliseconds election_max,
                                       std::chrono::milliseconds heartbeat,
                                       std::size_t snapshot_threshold, RaftSnapshotTransferStore* transfers,
                                       RaftConfigurationStore* configurations,std::optional<RaftTlsConfig> tls_config)
    : node_id_(std::move(id)),peers_(std::move(peers)),node_(node),log_(log),
      progress_(progress),state_machine_(machine),snapshots_(snapshots),transfers_(transfers),configurations_(configurations),snapshot_threshold_(snapshot_threshold),election_timer_(election_min,election_max),
      heartbeat_(heartbeat),tls_config_(std::move(tls_config)) {
    if(node_id_.empty()||heartbeat_<=std::chrono::milliseconds::zero()||snapshot_threshold_==0)
        throw std::invalid_argument("invalid Raft runtime identity or heartbeat interval");
    std::unordered_set<std::string> ids;
    for(const auto&p:peers_){
        if(p.id.empty()||p.id==node_id_||!ids.insert(p.id).second||
           p.endpoint.host.empty()||p.endpoint.port==0)
            throw std::invalid_argument("invalid or duplicate Raft peer configuration");
        known_endpoints_.emplace(p.id,p.endpoint);
    }
    std::vector<RaftPeerConfig> active_peers;
    for (const auto& peer : peers_)
        if (node_.is_configured_peer(peer.id)) active_peers.push_back(peer);
    if (active_peers.size() != node_.peer_count())
        throw std::invalid_argument("runtime endpoint registry is missing a configured Raft voter");
    peers_ = std::move(active_peers);
    if(tls_config_) {
        if(tls_config_->node_id!=node_id_) throw std::invalid_argument("Raft TLS certificate node ID must match runtime node ID");
        tls_client_context_=std::make_unique<RaftTlsContext>(*tls_config_,RaftTlsRole::Client);
        tls_server_context_=std::make_unique<RaftTlsContext>(*tls_config_,RaftTlsRole::Server);
        auto server_context=tls_server_context_->snapshot();
        rpc_tls_server_={server_context.get(),tls_config_->ca_file,server_context};
        rpc_server_=std::make_unique<RaftRpcServer>(port,node_,snapshots_,transfers_,8,128,&rpc_tls_server_);
    } else {
        rpc_server_=std::make_unique<RaftRpcServer>(port,node_,snapshots_,transfers_);
    }
    synchronize_committed_configuration();
}
RaftClusterRuntime::~RaftClusterRuntime(){stop();}
std::optional<RaftRpcTlsClientConfig> RaftClusterRuntime::client_tls_for(const std::string& peer_id) const {
    if(!tls_config_) return std::nullopt;
    std::lock_guard lock(tls_mutex_);
    auto context=tls_client_context_->snapshot();
    return RaftRpcTlsClientConfig{context.get(),tls_config_->ca_file,peer_id,std::move(context)};
}

void RaftClusterRuntime::reload_peer_tls() {
    if(!tls_config_)
        throw std::logic_error("Raft peer TLS is not configured; there are no peer credentials to reload");

    // Validate and construct both replacements before publishing either one.
    // A bad certificate, key, trust bundle, or CRL leaves the active contexts intact.
    auto replacement_client=std::make_unique<RaftTlsContext>(*tls_config_,RaftTlsRole::Client);
    auto replacement_server=std::make_unique<RaftTlsContext>(*tls_config_,RaftTlsRole::Server);
    auto replacement_server_context=replacement_server->snapshot();

    std::lock_guard lock(tls_mutex_);
    tls_client_context_.swap(replacement_client);
    tls_server_context_.swap(replacement_server);
    rpc_tls_server_.context_owner=replacement_server_context;
    rpc_tls_server_.context=replacement_server_context.get();
    rpc_server_->reload_tls_context(std::move(replacement_server_context));
}
std::uint64_t RaftClusterRuntime::create_live_snapshot_bundle(
    const std::filesystem::path& destination,std::chrono::milliseconds timeout) {
    if(destination.empty()||timeout<=std::chrono::milliseconds::zero())
        throw std::invalid_argument("live snapshot destination and timeout are required");
    if(!tls_config_)
        throw std::runtime_error("live cluster snapshots require authenticated Raft peer mTLS");
    const char* key_file=std::getenv("SHARDKV_WAL_KEY_FILE");
    const char* keyring_file=std::getenv("SHARDKV_WAL_KEYRING_FILE");
    if((!key_file||!*key_file)&&(!keyring_file||!*keyring_file))
        throw std::runtime_error("live snapshot export requires encrypted Raft snapshot storage via SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE");

    std::unique_lock proposal_lock(proposal_mutex_);
    {
        std::lock_guard lock(mutex_);
        if(!started_||stopping_)throw std::runtime_error("Raft runtime is not running");
    }
    if(!is_leader())throw std::runtime_error("live snapshot must be initiated on the current Raft leader");
    const auto term=node_.current_term();
    const auto barrier=log_.last_index()+1;
    log_.replace_suffix(barrier,{{term,"NOOP"}});
    wake_.notify_all();

    const auto deadline=std::chrono::steady_clock::now()+timeout;
    while(progress_.commit_index()<barrier) {
        if(!is_leader()||node_.current_term()!=term)
            throw std::runtime_error("leadership changed before the live snapshot barrier committed");
        if(std::chrono::steady_clock::now()>=deadline)
            throw std::runtime_error("timed out committing the live snapshot barrier");
        (void)replicate_round();
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    while(state_machine_.last_applied()<barrier) {
        if(!is_leader()||node_.current_term()!=term)
            throw std::runtime_error("leadership changed while applying the live snapshot barrier");
        if(std::chrono::steady_clock::now()>=deadline)
            throw std::runtime_error("timed out applying the live snapshot barrier");
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    if(state_machine_.last_applied()!=barrier)
        throw std::runtime_error("state machine advanced beyond the requested live snapshot barrier");

    // Serialize with normal replication and automatic compaction. No new writes
    // can be appended while proposal_lock is held, so every voter receives this
    // exact state-machine image rather than a different local point-in-time copy.
    std::lock_guard replication_lock(replication_mutex_);
    std::lock_guard snapshot_lock(snapshot_mutex_);
    const auto snapshot=state_machine_.create_snapshot(log_,snapshots_);
    if(snapshot.last_included_index!=barrier)
        throw std::runtime_error("created Raft snapshot does not match the committed barrier");
    if(snapshot.last_included_index>log_.base_index())
        log_.compact_prefix(snapshot.last_included_index,snapshot.last_included_term);

    std::vector<RaftPeerConfig> targets;
    {
        std::lock_guard peers_lock(peers_mutex_);
        targets=peers_;
        targets.insert(targets.end(),learners_.begin(),learners_.end());
    }
    for(const auto& peer:targets) {
        if(!is_leader()||node_.current_term()!=term)
            throw std::runtime_error("leadership changed while distributing the live snapshot");
        const auto tls=client_tls_for(peer.id);
        if(!tls)throw std::runtime_error("missing authenticated TLS context for snapshot peer "+peer.id);
        const auto response=send_install_snapshot(peer.endpoint,{term,node_id_,snapshot},&*tls);
        if(response.term>term) {
            node_.record_vote_response(peer.id,{response.term,false});
            throw std::runtime_error("higher Raft term observed while distributing the live snapshot");
        }
        if(!response.success||response.last_included_index!=barrier)
            throw std::runtime_error("peer "+peer.id+" rejected the live snapshot barrier");
        progress_.record_success(peer.id,barrier);
    }

    const auto parent=destination.parent_path().empty()?std::filesystem::path("."):destination.parent_path();
    std::filesystem::create_directories(parent);
    if(std::filesystem::exists(destination))
        throw std::filesystem::filesystem_error("live snapshot destination already exists",destination,
                                                std::make_error_code(std::errc::file_exists));
    auto staging=destination;
    staging += ".tmp."+std::to_string(::getpid());
    if(std::filesystem::exists(staging))
        throw std::filesystem::filesystem_error("live snapshot staging path already exists",staging,
                                                std::make_error_code(std::errc::file_exists));
    if(!std::filesystem::create_directory(staging))
        throw std::runtime_error("cannot create live snapshot staging directory");
    if(::chmod(staging.c_str(),0700)<0) {
        std::error_code ignored;std::filesystem::remove(staging,ignored);
        throw std::system_error(errno,std::generic_category(),"restrict live snapshot staging directory permissions");
    }
    auto sync_file=[](const std::filesystem::path& path) {
        const int fd=::open(path.c_str(),O_RDWR);
        if(fd<0)throw std::system_error(errno,std::generic_category(),"open live snapshot export for fsync");
        const int result=::fsync(fd),saved=errno;
        const int closed=::close(fd),close_error=errno;
        if(result<0)throw std::system_error(saved,std::generic_category(),"fsync live snapshot export");
        if(closed<0)throw std::system_error(close_error,std::generic_category(),"close live snapshot export");
    };
    try {
        // The signed backup utility treats this as a node data-directory image
        // and takes its normal Engine lock. The live snapshot itself is the
        // recovery source; this empty Engine directory is only the container.
        const auto engine_directory=staging/"engine";
        if(!std::filesystem::create_directory(engine_directory))
            throw std::runtime_error("cannot create live snapshot Engine container directory");
        if(::chmod(engine_directory.c_str(),0700)<0)
            throw std::system_error(errno,std::generic_category(),"restrict live snapshot Engine container permissions");
        const auto exported_snapshot=staging/"raft-snapshot.bin";
        std::filesystem::copy_file(snapshots_.path(),exported_snapshot);
        if(::chmod(exported_snapshot.c_str(),0600)<0)
            throw std::system_error(errno,std::generic_category(),"restrict exported snapshot permissions");
        std::ofstream meta(staging/"snapshot.meta",std::ios::binary|std::ios::trunc);
        if(!meta)throw std::runtime_error("cannot create live snapshot metadata");
        meta<<"format=SHARDKV_RAFT_LIVE_SNAPSHOT_V1\n"
            <<"source_node="<<node_id_<<"\n"
            <<"last_included_index="<<snapshot.last_included_index<<"\n"
            <<"last_included_term="<<snapshot.last_included_term<<"\n";
        if(configurations_) {
            const auto configuration=configurations_->configuration();
            const auto members=configuration.members();
            std::set<std::string> all_nodes=members;
            std::set<std::string> learner_ids;
            for(const auto& [learner,endpoint]:configuration.learners()) {
                (void)endpoint;
                learner_ids.insert(learner);
                all_nodes.insert(learner);
            }
            auto write_ids=[&meta](const char* label,const auto& ids) {
                meta<<label;
                bool first=true;
                for(const auto& id:ids){if(!first)meta<<",";meta<<id;first=false;}
                meta<<"\n";
            };
            write_ids("members=",members);
            write_ids("learners=",learner_ids);
            write_ids("nodes=",all_nodes);
        }
        meta.flush();
        if(!meta)throw std::runtime_error("cannot write live snapshot metadata");
        meta.close();
        sync_file(exported_snapshot);
        sync_file(staging/"snapshot.meta");
        const int stage_fd=::open(staging.c_str(),O_RDONLY|O_DIRECTORY);
        if(stage_fd<0)throw std::system_error(errno,std::generic_category(),"open live snapshot staging directory");
        const int stage_sync=::fsync(stage_fd),stage_error=errno;::close(stage_fd);
        if(stage_sync<0)throw std::system_error(stage_error,std::generic_category(),"fsync live snapshot staging directory");
        std::filesystem::rename(staging,destination);
        const int parent_fd=::open(parent.c_str(),O_RDONLY|O_DIRECTORY);
        if(parent_fd<0)throw std::system_error(errno,std::generic_category(),"open live snapshot parent directory");
        const int parent_sync=::fsync(parent_fd),parent_error=errno;::close(parent_fd);
        if(parent_sync<0)throw std::system_error(parent_error,std::generic_category(),"fsync live snapshot parent directory");
    } catch(...) {
        std::error_code ignored;
        std::filesystem::remove_all(staging,ignored);
        throw;
    }
    return barrier;
}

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
    stop_snapshot_transfers();
    rpc_server_->stop();
    std::lock_guard lock(mutex_);started_=false;
}
std::optional<std::string> RaftClusterRuntime::linearizable_get(const std::string& key,
                                                                         std::chrono::milliseconds timeout) {
    if(key.empty() || timeout<=std::chrono::milliseconds::zero())
        throw std::invalid_argument("invalid linearizable read key or timeout");
    { std::lock_guard lock(mutex_); if(!started_||stopping_) throw std::runtime_error("Raft runtime is not running"); }
    if(!is_leader()) throw std::runtime_error("this Raft node is not the leader");
    const auto term=node_.current_term();
    const auto barrier=leadership_barrier_index_.load();
    if(barrier==0) throw std::runtime_error("leader has not established its current-term commit barrier");
    const auto deadline=std::chrono::steady_clock::now()+timeout;
    while(progress_.commit_index()<barrier) {
        if(std::chrono::steady_clock::now()>=deadline)
            throw std::runtime_error("linearizable read timed out waiting for leader commit barrier");
        (void)replicate_round();
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        if(!is_leader()||node_.current_term()!=term)
            throw std::runtime_error("leadership lost while establishing read barrier");
    }
    const auto acknowledgements=replicate_round();
    if(!is_leader()||node_.current_term()!=term)
        throw std::runtime_error("leadership lost during linearizable read");
    if(!progress_.has_quorum(acknowledgements))
        throw std::runtime_error("linearizable read could not confirm a quorum");
    return state_machine_.get(key);
}
std::uint64_t RaftClusterRuntime::propose(std::string command,std::chrono::milliseconds timeout){
    if (RaftConfigurationLogEntry::is_entry(command))
        throw std::invalid_argument("configuration entries must use change_configuration");
    return propose_impl(std::move(command),timeout,false);
}
std::uint64_t RaftClusterRuntime::propose_impl(
    std::string command,std::chrono::milliseconds timeout,bool allow_configuration,
    std::uint64_t* proposed_index){
    if(command.empty()||command.size()>1024U*1024U||timeout<=std::chrono::milliseconds::zero())
        throw std::invalid_argument("invalid Raft proposal or timeout");
    if (RaftConfigurationLogEntry::is_entry(command)) {
        if (!allow_configuration || !RaftConfigurationLogEntry::decode(command))
            throw std::invalid_argument("invalid or unauthorized Raft configuration proposal");
    } else {
        RaftStateMachine::validate_command(command);
    }
    std::lock_guard proposal_lock(proposal_mutex_);
    { std::lock_guard lock(mutex_); if(!started_||stopping_) throw std::runtime_error("Raft runtime is not running"); }
    if(!is_leader())throw std::runtime_error("this Raft node is not the leader");
    const auto term=node_.current_term();
    const auto index=log_.last_index()+1;
    log_.replace_suffix(index,{{term,std::move(command)}});
    if (proposed_index) *proposed_index = index;
    wake_.notify_one();
    std::unique_lock lock(mutex_);
    const bool committed=wake_.wait_for(lock,timeout,[&]{
        return stopping_||progress_.commit_index()>=index||
               node_.role()!=RaftRole::Leader||node_.current_term()!=term;
    });
    if(progress_.commit_index()>=index)return index;
    if(!committed)throw std::runtime_error("Raft proposal timed out before quorum commit");
    throw std::runtime_error(
        "Raft leadership lost before proposal committed (proposal_term=" +
        std::to_string(term) + ", current_term=" + std::to_string(node_.current_term()) +
        ", role=" + (node_.role()==RaftRole::Leader ? std::string("leader") :
                     node_.role()==RaftRole::Candidate ? std::string("candidate") : std::string("follower")) +
        ", commit_index=" + std::to_string(progress_.commit_index()) +
        ", proposal_index=" + std::to_string(index) + ")");
}
bool RaftClusterRuntime::is_leader()const{return node_.role()==RaftRole::Leader && leadership_barrier_index_.load()!=0;}
std::optional<std::string> RaftClusterRuntime::leader_id()const{return node_.leader_id();}
RaftRole RaftClusterRuntime::role()const{return node_.role();}
std::uint64_t RaftClusterRuntime::current_term()const{return node_.current_term();}
std::uint64_t RaftClusterRuntime::commit_index()const{return progress_.commit_index();}
std::uint64_t RaftClusterRuntime::last_applied()const{return state_machine_.last_applied();}
std::uint16_t RaftClusterRuntime::listen_port()const noexcept{return rpc_server_->port();}
std::size_t RaftClusterRuntime::peer_count()const{
    std::lock_guard lock(peers_mutex_);
    return peers_.size();
}
void RaftClusterRuntime::apply_committed_configuration(
    const RaftConfiguration& configuration,std::vector<RaftPeerConfig> peers){
    std::unordered_map<std::string,RaftEndpoint> endpoints;
    for(const auto& peer:peers){
        if(peer.id.empty()||peer.id==node_id_||peer.endpoint.host.empty()||peer.endpoint.port==0||
           !endpoints.emplace(peer.id,peer.endpoint).second)
            throw std::invalid_argument("invalid or duplicate reconfigured Raft peer endpoint");
    }
    auto expected=configuration.members();
    expected.erase(node_id_);
    if(endpoints.size()!=expected.size())
        throw std::invalid_argument("reconfigured endpoints must cover every remote voter exactly once");
    for(const auto& id:expected)
        if(!endpoints.contains(id))
            throw std::invalid_argument("reconfigured endpoints omit a configured voter");
    std::lock_guard replication_lock(replication_mutex_);
    {
        std::lock_guard state_lock(mutex_);
        if(stopping_)throw std::runtime_error("cannot reconfigure a stopping Raft runtime");
    }
    if (configurations_) {
        const auto durable = configurations_->configuration();
        if (durable.phase() != configuration.phase() ||
            durable.old_members() != configuration.old_members() ||
            durable.new_members() != configuration.new_members())
            throw std::logic_error("runtime membership can only activate a durably applied configuration");
    }
    for (const auto& peer : peers) known_endpoints_[peer.id] = peer.endpoint;
    node_.set_configuration(configuration);
    if (configuration.contains(node_id_)) progress_.set_configuration(configuration);
    {
        std::lock_guard peers_lock(peers_mutex_);
        peers_=std::move(peers);
    }
    wake_.notify_all();
}

void RaftClusterRuntime::register_peer_endpoints(std::vector<RaftPeerConfig> peers) {
    std::lock_guard replication_lock(replication_mutex_);
    std::unordered_set<std::string> ids;
    for (const auto& peer : peers) {
        if (peer.id.empty() || peer.id == node_id_ || peer.endpoint.host.empty() ||
            peer.endpoint.port == 0 || !ids.insert(peer.id).second)
            throw std::invalid_argument("invalid or duplicate prospective Raft peer endpoint");
    }
    for (const auto& peer : peers)
        known_endpoints_[peer.id] = peer.endpoint;
    synchronize_committed_configuration();
    wake_.notify_all();
}
void RaftClusterRuntime::register_learner(RaftPeerConfig learner) {
    if (learner.id.empty() || learner.id == node_id_ || learner.endpoint.host.empty() ||
        learner.endpoint.port == 0)
        throw std::invalid_argument("invalid Raft learner endpoint");
    if (!is_leader())
        throw std::runtime_error("only the current Raft leader can register a learner");
    if (!configurations_)
        throw std::logic_error("learner registration requires a durable configuration store");
    auto configuration=configurations_->configuration();
    configuration.add_learner(learner.id,learner.endpoint.host,learner.endpoint.port);
    (void)propose_impl(RaftConfigurationLogEntry::encode(configuration),
                       std::chrono::seconds(10),true);
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
    while(std::chrono::steady_clock::now()<deadline) {
        const auto durable=configurations_->configuration();
        const auto found=durable.learners().find(learner.id);
        if(found!=durable.learners().end()&&found->second.first==learner.endpoint.host&&
           found->second.second==learner.endpoint.port) {
            {
                std::lock_guard replication_lock(replication_mutex_);
                synchronize_committed_configuration();
            }
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    throw std::runtime_error("learner registration committed but was not applied locally");
}

std::uint64_t RaftClusterRuntime::learner_match_index(const std::string& learner_id) const {
    {
        std::lock_guard peers_lock(peers_mutex_);
        if (std::none_of(learners_.begin(), learners_.end(), [&](const auto& item) {
                return item.id == learner_id;
            }))
            throw std::invalid_argument("unknown or already promoted Raft learner");
    }
    return progress_.match_index(learner_id);
}

void RaftClusterRuntime::promote_learner(const std::string& learner_id,
                                          std::chrono::milliseconds timeout) {
    if (!is_leader())
        throw std::runtime_error("only the current Raft leader can promote a learner");
    if (timeout <= std::chrono::milliseconds::zero())
        throw std::invalid_argument("learner promotion timeout must be positive");
    if (learner_match_index(learner_id) < progress_.commit_index())
        throw std::logic_error("learner is not caught up to the leader commit index");
    if (!configurations_)
        throw std::logic_error("learner promotion requires durable membership");
    auto configuration = configurations_->configuration();
    if (!configuration.learners().contains(learner_id))
        throw std::logic_error("node is not a durably registered learner");
    if (configuration.phase() != RaftConfiguration::Phase::Stable)
        throw std::logic_error("cannot promote a learner during another joint configuration");
    auto members = configuration.members();
    if (!members.insert(learner_id).second)
        throw std::logic_error("learner is already a voter");
    std::vector<RaftPeerConfig> endpoints;
    {
        std::lock_guard replication_lock(replication_mutex_);
        endpoints.reserve(known_endpoints_.size());
        for (const auto& [id, endpoint] : known_endpoints_)
            if (id != node_id_) endpoints.push_back({id, endpoint});
    }
    change_configuration(std::vector<std::string>(members.begin(), members.end()),
                         std::move(endpoints), timeout);
}

void RaftClusterRuntime::synchronize_committed_configuration() {
    if (!configurations_) return;
    const auto configuration = configurations_->configuration();
    const auto members = configuration.members();
    std::vector<RaftPeerConfig> active;
    std::vector<RaftPeerConfig> durable_learners;
    for (const auto& id : members) {
        if (id == node_id_) continue;
        const auto found = known_endpoints_.find(id);
        if (found != known_endpoints_.end()) active.push_back({id, found->second});
    }
    for(const auto& [id,endpoint]:configuration.learners()) {
        if(id==node_id_||members.contains(id)) continue;
        known_endpoints_[id]={endpoint.first,endpoint.second};
        durable_learners.push_back({id,{endpoint.first,endpoint.second}});
        try { (void)progress_.match_index(id); }
        catch(const std::invalid_argument&) { progress_.add_replication_target(id); }
    }
    node_.set_configuration(configuration);
    if (configuration.contains(node_id_))
        progress_.set_configuration(configuration);
    {
        std::lock_guard peers_lock(peers_mutex_);
        peers_ = std::move(active);
        learners_ = std::move(durable_learners);
    }
}

void RaftClusterRuntime::change_configuration(
    std::vector<std::string> new_members, std::vector<RaftPeerConfig> endpoints,
    std::chrono::milliseconds timeout) {
    if (!configurations_)
        throw std::logic_error("dynamic membership requires a durable configuration store");
    if (timeout <= std::chrono::milliseconds::zero())
        throw std::invalid_argument("configuration transition timeout must be positive");
    register_peer_endpoints(std::move(endpoints));
    auto current = configurations_->configuration();
    const RaftConfiguration requested(new_members);
    if (current.phase()==RaftConfiguration::Phase::Stable &&
        requested.old_members()==current.members()) return;
    RaftConfiguration joint = current;
    for(const auto& voter:requested.old_members())
        if(joint.learners().contains(voter)) joint.remove_learner(voter);
    const auto wait_for_configuration = [&](const RaftConfiguration& expected,
                                            std::uint64_t proposal_index,
                                            bool joint_phase) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (true) {
            const auto durable = configurations_->configuration();
            const bool exact = durable.phase()==expected.phase() &&
                durable.old_members()==expected.old_members() &&
                durable.new_members()==expected.new_members();
            if (exact) return;
            if (joint_phase) {
                if (durable.phase()==RaftConfiguration::Phase::Stable &&
                    durable.members()==expected.new_members()) return;
                if (durable.phase()!=RaftConfiguration::Phase::Stable ||
                    durable.members()!=expected.old_members())
                    throw std::logic_error("cluster committed a conflicting voter configuration");
            } else {
                if (durable.phase()!=RaftConfiguration::Phase::Joint ||
                    durable.new_members()!=expected.old_members())
                    throw std::logic_error("cluster left the expected joint configuration");
            }
            if (is_leader()) {
                try { (void)replicate_round(); }
                catch (const std::exception&) { /* retry while the proposal remains recoverable */ }
            }
            if (std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error("timed out waiting for committed configuration at log index " +
                                         std::to_string(proposal_index));
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    };
    if (current.phase() == RaftConfiguration::Phase::Stable) {
        joint.begin_joint(std::move(new_members));
        std::set<std::string> required = joint.members();
        required.erase(node_id_);
        {
            std::lock_guard replication_lock(replication_mutex_);
            for (const auto& id : required)
                if (!known_endpoints_.contains(id))
                    throw std::invalid_argument("missing endpoint for voter in joint configuration: " + id);
        }
        std::uint64_t joint_index=0;
        try {
            (void)propose_impl(RaftConfigurationLogEntry::encode(joint), timeout, true, &joint_index);
        } catch (const std::exception&) {
            if (joint_index==0) throw;
        }
        wait_for_configuration(joint,joint_index,true);
    } else {
        if (requested.old_members() != current.new_members())
            throw std::logic_error("a different joint configuration is already committed");
        joint = current;
    }
    auto committed_joint = configurations_->configuration();
    if (committed_joint.phase()==RaftConfiguration::Phase::Stable &&
        committed_joint.members()==joint.new_members()) return;
    if (committed_joint.phase() != RaftConfiguration::Phase::Joint ||
        committed_joint.new_members() != joint.new_members())
        throw std::runtime_error("joint configuration was not durably applied");
    const auto leadership_deadline=std::chrono::steady_clock::now()+timeout;
    while (!is_leader()) {
        committed_joint=configurations_->configuration();
        if (committed_joint.phase()==RaftConfiguration::Phase::Stable &&
            committed_joint.members()==joint.new_members()) return;
        if (std::chrono::steady_clock::now()>=leadership_deadline)
            throw std::runtime_error("joint configuration committed; retry finalization on the current Raft leader");
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    auto finalized = committed_joint;
    finalized.finalize();
    std::uint64_t final_index=0;
    try {
        (void)propose_impl(RaftConfigurationLogEntry::encode(finalized), timeout, true, &final_index);
    } catch (const std::exception&) {
        if (final_index==0) throw;
    }
    wait_for_configuration(finalized,final_index,false);
    const auto committed_final = configurations_->configuration();
    if (committed_final.phase() != RaftConfiguration::Phase::Stable ||
        committed_final.members() != finalized.members())
        throw std::runtime_error("stable configuration was not durably applied");
}
void RaftClusterRuntime::apply_committed(){
    const auto committed=progress_.commit_index();
    if(committed>state_machine_.last_applied())(void)state_machine_.apply_committed(log_,committed);
    synchronize_committed_configuration();
    maybe_snapshot();
    wake_.notify_all();
}
void RaftClusterRuntime::start_snapshot_transfer(const RaftPeerConfig& peer,RaftSnapshot snapshot,std::uint64_t term){
    std::lock_guard lock(snapshot_workers_mutex_);
    if(snapshot_workers_.contains(peer.id))return;
    auto task=std::make_shared<SnapshotTransferTask>();task->term=term;
    snapshot_workers_.emplace(peer.id,task);
    try {
        task->worker=std::thread([this,peer,snapshot=std::move(snapshot),term,task]() mutable {
            try {
                if(node_.role()!=RaftRole::Leader||node_.current_term()!=term){task->done.store(true,std::memory_order_release);return;}
                const auto rpc_tls=client_tls_for(peer.id);
                const auto* tls=rpc_tls?&*rpc_tls:nullptr;
                if(transfers_) {
                    const auto checksum=snapshot_crc32(snapshot.state);
                    const auto transfer_id=snapshot_transfer_id(term,snapshot,checksum);
                    SnapshotTransferStatus descriptor{transfer_id,snapshot.last_included_index,snapshot.last_included_term,static_cast<std::uint64_t>(snapshot.state.size()),0,checksum};
                    const auto begun=send_begin_snapshot(peer.endpoint,term,node_id_,descriptor,tls);
                    if(begun.term>term)task->higher_term=begun.term;
                    else if(begun.success&&begun.durable_offset<=descriptor.total_bytes) {
                        std::uint64_t offset=begun.durable_offset;bool valid=true;
                        while(offset<descriptor.total_bytes) {
                            if(node_.role()!=RaftRole::Leader||node_.current_term()!=term){valid=false;break;}
                            const auto count=std::min<std::uint64_t>(RaftSnapshotTransferStore::max_chunk_bytes,descriptor.total_bytes-offset);
                            const auto chunk=std::span<const std::uint8_t>(snapshot.state.data()+static_cast<std::ptrdiff_t>(offset),static_cast<std::size_t>(count));
                            const auto ack=send_snapshot_chunk(peer.endpoint,term,node_id_,transfer_id,offset,chunk,tls);
                            if(ack.term>term){task->higher_term=ack.term;valid=false;break;}
                            if(!ack.success||ack.durable_offset!=offset+count){valid=false;break;}
                            offset=ack.durable_offset;
                        }
                        if(valid&&node_.role()==RaftRole::Leader&&node_.current_term()==term) {
                            const auto finished=send_finish_snapshot(peer.endpoint,term,node_id_,transfer_id,tls);
                            if(finished.term>term)task->higher_term=finished.term;
                            else if(finished.success&&finished.last_included_index==snapshot.last_included_index)task->installed_index=snapshot.last_included_index;
                        }
                    }
                } else {
                    const auto installed=send_install_snapshot(peer.endpoint,{term,node_id_,snapshot},tls);
                    if(installed.term>term)task->higher_term=installed.term;
                    else if(installed.success&&installed.last_included_index==snapshot.last_included_index)task->installed_index=snapshot.last_included_index;
                }
            } catch(const std::exception&) { /* next replication round resumes from durable offset */ }
            task->done.store(true,std::memory_order_release);
        });
    } catch(...) { snapshot_workers_.erase(peer.id);throw; }
}
void RaftClusterRuntime::reap_snapshot_transfers(){
    std::vector<std::pair<std::string,std::shared_ptr<SnapshotTransferTask>>> completed;
    {
        std::lock_guard lock(snapshot_workers_mutex_);
        for(auto it=snapshot_workers_.begin();it!=snapshot_workers_.end();) {
            if(it->second->done.load(std::memory_order_acquire)){completed.emplace_back(it->first,it->second);it=snapshot_workers_.erase(it);}
            else ++it;
        }
    }
    for(auto&entry:completed){
        const auto&peer=entry.first;const auto&task=entry.second;
        if(task->worker.joinable())task->worker.join();
        if(task->higher_term>node_.current_term()){node_.record_vote_response(peer,{task->higher_term,false});continue;}
        if(task->installed_index&&node_.role()==RaftRole::Leader&&node_.current_term()==task->term)
            progress_.record_success(peer,task->installed_index);
    }
}
void RaftClusterRuntime::stop_snapshot_transfers() noexcept {
    std::vector<std::shared_ptr<SnapshotTransferTask>> tasks;
    {std::lock_guard lock(snapshot_workers_mutex_);for(auto&entry:snapshot_workers_)tasks.push_back(entry.second);snapshot_workers_.clear();}
    for(auto&task:tasks)if(task->worker.joinable())task->worker.join();
}
void RaftClusterRuntime::maybe_snapshot(){
    if(node_.role()!=RaftRole::Leader)return;
    std::lock_guard snapshot_lock(snapshot_mutex_);
    const auto base=log_.base_index();
    const auto last=log_.last_index();
    if(last<=base||last-base<snapshot_threshold_)return;
    const auto snapshot=state_machine_.create_snapshot(log_,snapshots_);
    if(snapshot.last_included_index>base)
        log_.compact_prefix(snapshot.last_included_index,snapshot.last_included_term);
}
void RaftClusterRuntime::activate_leadership(std::uint64_t term){
    progress_.become_leader(term);
    const auto index=log_.last_index()+1;
    log_.replace_suffix(index,{{term,"NOOP"}});
    leadership_barrier_index_.store(index);
    wake_.notify_all();
}
void RaftClusterRuntime::campaign(){
    {
        std::lock_guard replication_lock(replication_mutex_);
        synchronize_committed_configuration();
    }
    if (!node_.is_voter()) { election_timer_.reset(); return; }
    const auto term=node_.begin_election();
    std::clog << "[raft] node=" << node_id_ << " election term=" << term << '\n';
    election_timer_.reset();
    if(node_.role()==RaftRole::Leader){activate_leadership(term);return;}
    const RequestVoteRequest request{term,node_id_,log_.last_index(),log_.last_term()};
    std::vector<RaftPeerConfig> peers;
    {std::lock_guard peers_lock(peers_mutex_);peers=peers_;}
    for(const auto&peer:peers){
        try{
            const auto rpc_tls=client_tls_for(peer.id);
            const auto response=send_request_vote(peer.endpoint,request,rpc_tls?&*rpc_tls:nullptr);
            node_.record_vote_response(peer.id,response);
        }catch(const std::exception&){/* unreachable peer: election continues */}
        if(node_.role()!=RaftRole::Candidate)break;
    }
    if(node_.role()==RaftRole::Leader){
        activate_leadership(term);
        std::lock_guard replication_lock(replication_mutex_);
        apply_committed();
    } else if (node_.role()==RaftRole::Follower) {
        // A valid leader contact may arrive while this node is sending votes.
        // Restart the deadline after the campaign returns.
        election_timer_.reset();
    }
}
std::set<std::string> RaftClusterRuntime::replicate_round(){
    std::lock_guard replication_lock(replication_mutex_);
    reap_snapshot_transfers();
    std::set<std::string> acknowledgements{node_id_};
    const auto term=node_.current_term();
    std::vector<RaftPeerConfig> peers;
    {
        std::lock_guard peers_lock(peers_mutex_);
        peers = peers_;
        peers.insert(peers.end(), learners_.begin(), learners_.end());
    }
    // Contact the best-caught-up peers first. A slow or unavailable endpoint
    // must not delay heartbeats to the voters currently keeping quorum alive.
    std::stable_sort(peers.begin(),peers.end(),[&](const auto& left,const auto& right) {
        return progress_.match_index(left.id)>progress_.match_index(right.id);
    });
    for(const auto&peer:peers){
        if(node_.role()!=RaftRole::Leader||node_.current_term()!=term)return acknowledgements;
        auto next=progress_.next_index(peer.id);
        const auto last=log_.last_index();
        if(next>last+1){progress_.record_failure(peer.id,last+1);next=last+1;}
        if(next<=log_.base_index()) {
            const auto snapshot=snapshots_.load();
            if(!snapshot||snapshot->last_included_index<log_.base_index())continue;
            start_snapshot_transfer(peer,*snapshot,term);
            continue;
        }
        const auto append_prev=next-1;
        AppendEntriesRequest request;
        request.term=term;request.leader_id=node_id_;request.prev_log_index=append_prev;
        request.prev_log_term=log_.term_at(append_prev);request.leader_commit=progress_.commit_index();
        if(next<=last){
            auto entries=log_.entries_from(next,8);
            request.entries=std::move(entries);
        }
        try{
            const auto rpc_tls=client_tls_for(peer.id);
            const auto response=send_append_entries(peer.endpoint,request,std::chrono::milliseconds(250),rpc_tls?&*rpc_tls:nullptr);
            if(response.term>term){
                std::clog << "[raft] node=" << node_id_ << " observed higher term=" << response.term
                          << " from peer=" << peer.id << " while leader term=" << term << '\n';
                node_.record_vote_response(peer.id,{response.term,false});return acknowledgements;
            }
            if(response.success) {
                acknowledgements.insert(peer.id);
                progress_.record_success(peer.id,response.match_index);
                (void)progress_.advance_commit();
                apply_committed();
            } else {
                progress_.record_failure(peer.id,response.match_index+1);
            }
        }catch(const std::exception&){/* retain progress and retry on next heartbeat */}
    }
    if(node_.role()==RaftRole::Leader){(void)progress_.advance_commit();apply_committed();}
    return acknowledgements;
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
            // Followers apply committed entries inside the AppendEntries RPC handler.
            // Reconcile durable membership on every event-loop tick, not only when
            // starting an election, so the next election uses the committed quorum.
            {
                std::lock_guard replication_lock(replication_mutex_);
                synchronize_committed_configuration();
            }
            const auto generation=node_.activity_generation();
            if(generation!=observed){
                observed=generation;election_timer_.reset(now);
            }
            if(node_.role()==RaftRole::Leader){
                if(now-last_heartbeat>=heartbeat_){(void)replicate_round();last_heartbeat=now;}
                else {
                    std::lock_guard replication_lock(replication_mutex_);
                    (void)progress_.advance_commit();
                    apply_committed();
                }
            }else if(election_timer_.expired(now)){
                campaign();observed=node_.activity_generation();
            }
        }catch(const std::exception&){/* keep the event loop alive; next tick retries */}
        lock.lock();
    }
}
} // namespace shardkv::replication
