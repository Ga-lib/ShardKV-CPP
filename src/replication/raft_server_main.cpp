#include "shardkv/network/protocol.hpp"
#include "shardkv/network/server_runtime.hpp"
#include "shardkv/network/client_tls.hpp"
#include "shardkv/network/production_guard.hpp"
#include <openssl/ssl.h>
#include <memory>
#include "shardkv/replication/raft_runtime.hpp"
#include "shardkv/replication/raft_metadata.hpp"
#include "shardkv/replication/raft_log.hpp"
#include "shardkv/replication/raft_commit_index.hpp"
#include "shardkv/replication/raft_state_machine.hpp"
#include "shardkv/replication/raft_snapshot.hpp"
#include "shardkv/replication/raft_configuration.hpp"
#include "shardkv/replication/raft_snapshot_transfer.hpp"
#include "shardkv/replication/append_entries.hpp"
#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sstream>
#include <sys/time.h>
#include <utility>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
volatile std::sig_atomic_t reload_requested=0;
void handle_reload(int) { reload_requested=1; }

constexpr std::array<double,7> client_latency_bounds{0.001,0.005,0.01,0.05,0.1,0.5,1.0};
std::array<std::atomic<std::uint64_t>,client_latency_bounds.size()> client_latency_buckets{};
std::atomic<std::uint64_t> client_requests_total{0};
std::atomic<std::uint64_t> client_errors_total{0};
std::atomic<double> client_request_duration_seconds_sum{0.0};
const auto process_started=std::chrono::steady_clock::now();

void record_client_request(std::chrono::steady_clock::time_point started,bool failed) {
    const double seconds=std::chrono::duration<double>(std::chrono::steady_clock::now()-started).count();
    client_requests_total.fetch_add(1,std::memory_order_relaxed);
    if(failed)client_errors_total.fetch_add(1,std::memory_order_relaxed);
    client_request_duration_seconds_sum.fetch_add(seconds,std::memory_order_relaxed);
    for(std::size_t i=0;i<client_latency_bounds.size();++i)
        if(seconds<=client_latency_bounds[i])client_latency_buckets[i].fetch_add(1,std::memory_order_relaxed);
}
std::uint16_t parse_port(const char* text) {
    char* end=nullptr;const auto value=std::strtol(text,&end,10);
    if(!end||*end!='\0'||value<1||value>65535)throw std::invalid_argument("port must be between 1 and 65535");
    return static_cast<std::uint16_t>(value);
}
shardkv::replication::RaftPeerConfig parse_peer(const std::string& value) {
    const auto at=value.find('@');const auto colon=value.rfind(':');
    if(at==std::string::npos||colon==std::string::npos||at==0||colon<=at+1||colon+1>=value.size())
        throw std::invalid_argument("peer must use peer-id@host:port");
    auto host=value.substr(at+1,colon-at-1);
    if(host.size()>2&&host.front()=='['&&host.back()==']')host=host.substr(1,host.size()-2);
    char* end=nullptr;const auto port=std::strtol(value.c_str()+colon+1,&end,10);
    if(!end||*end!='\0'||port<1||port>65535)throw std::invalid_argument("invalid peer port");
    return {value.substr(0,at),{host,static_cast<std::uint16_t>(port)}};
}
std::string handle_admin_command(const std::string& line, const std::string& node_id,
    shardkv::replication::RaftClusterRuntime& runtime,
    shardkv::replication::RaftConfigurationStore& configurations,
    const std::vector<shardkv::replication::RaftPeerConfig>& registry) {
    using namespace shardkv::replication;
    std::istringstream input(line);
    std::string verb, id, extra;
    input >> verb;
    if (verb == "STATUS") {
        if (input >> extra) return "ERROR too many arguments";
        const auto config = configurations.configuration();
        const auto commit_index = runtime.commit_index();
        const auto last_applied = runtime.last_applied();
        const auto leader = runtime.leader_id();
        const auto apply_lag = commit_index > last_applied ? commit_index - last_applied : 0;
        return std::string("OK node=") + node_id +
            " role=" + (runtime.is_leader() ? "leader" : "follower") +
            " leader_id=" + leader.value_or("unknown") +
            " term=" + std::to_string(runtime.current_term()) +
            " commit_index=" + std::to_string(commit_index) +
            " last_applied=" + std::to_string(last_applied) +
            " apply_lag=" + std::to_string(apply_lag) +
            " peer_count=" + std::to_string(runtime.peer_count()) +
            " members=" + std::to_string(config.members().size());
    }
    if (verb == "LIVE_SNAPSHOT") {
        if (!runtime.is_leader()) return "ERROR live snapshot must run on the current leader";
        std::string destination;
        if (!(input >> destination) || (input >> extra))
            return "ERROR expected one snapshot destination path";
        const auto index=runtime.create_live_snapshot_bundle(destination);
        return "OK snapshot_index=" + std::to_string(index) + " destination=" + destination;
    }
    if (verb != "LEARNER_STATUS" && !runtime.is_leader())
        return "ERROR membership mutations must run on the current leader";
    if (!(input >> id) || (input >> extra)) return "ERROR expected exactly one node ID";
    if (verb == "LEARNER_STATUS") {
        return "OK learner_match_index=" + std::to_string(runtime.learner_match_index(id)) +
               " commit_index=" + std::to_string(runtime.commit_index());
    }
    if (verb == "PROMOTE") {
        runtime.promote_learner(id);
        return "OK learner promoted through joint consensus";
    }
    const auto found = std::find_if(registry.begin(), registry.end(),
        [&](const auto& peer) { return peer.id == id; });
    if (verb == "ADD_LEARNER") {
        if (found == registry.end()) return "ERROR node ID is not in the startup endpoint registry";
        runtime.register_learner(*found);
        return "OK learner registration committed to the replicated configuration";
    }
    if (verb == "REMOVE") {
        if (id == node_id) return "ERROR a node cannot remove itself through this command";
        auto members = configurations.configuration().members();
        if (members.erase(id) == 0) return "ERROR node is not a current voter";
        std::vector<RaftPeerConfig> endpoints;
        for (const auto& member : members) {
            if (member == node_id) continue;
            const auto endpoint = std::find_if(registry.begin(), registry.end(),
                [&](const auto& peer) { return peer.id == member; });
            if (endpoint == registry.end())
                return "ERROR startup endpoint registry is missing voter " + member;
            endpoints.push_back(*endpoint);
        }
        runtime.change_configuration({members.begin(), members.end()}, std::move(endpoints));
        return "OK voter removed through joint consensus";
    }
    return "ERROR supported commands: STATUS, LIVE_SNAPSHOT, ADD_LEARNER, LEARNER_STATUS, PROMOTE, REMOVE";
}

class LocalAdminSocket {
public:
    explicit LocalAdminSocket(const std::filesystem::path& path) : path_(path.string()) {
        if (path_.size() >= sizeof(sockaddr_un::sun_path))
            throw std::invalid_argument("admin socket path is too long");
        struct stat existing{};
        if (::lstat(path_.c_str(), &existing) == 0) {
            if (!S_ISSOCK(existing.st_mode))
                throw std::runtime_error("refusing to replace a non-socket admin path");
            if (::unlink(path_.c_str()) != 0)
                throw std::runtime_error("cannot remove stale admin socket");
        } else if (errno != ENOENT) {
            throw std::runtime_error("cannot inspect admin socket path");
        }
        fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd_ < 0) throw std::runtime_error("cannot create local admin socket");
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path_.c_str(), path_.size() + 1);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            ::chmod(path_.c_str(), 0600) != 0 || ::listen(fd_, 8) != 0) {
            const auto error = errno;
            ::close(fd_); fd_ = -1; (void)::unlink(path_.c_str());
            throw std::runtime_error(std::string("cannot bind local admin socket: ") + std::strerror(error));
        }
    }
    ~LocalAdminSocket() {
        if (fd_ >= 0) ::close(fd_);
        if (!path_.empty()) (void)::unlink(path_.c_str());
    }
    LocalAdminSocket(const LocalAdminSocket&) = delete;
    LocalAdminSocket& operator=(const LocalAdminSocket&) = delete;
    [[nodiscard]] int fd() const noexcept { return fd_; }
    void serve_one(const std::string& node_id,
        shardkv::replication::RaftClusterRuntime& runtime,
        shardkv::replication::RaftConfigurationStore& configurations,
        const std::vector<shardkv::replication::RaftPeerConfig>& registry) const {
        const int client = ::accept(fd_, nullptr, nullptr);
        if (client < 0) return;
        timeval timeout{3, 0};
        (void)::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        std::string response;
#if defined(SO_PEERCRED)
        ucred credentials{};
        socklen_t credentials_size = sizeof(credentials);
        if (::getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credentials, &credentials_size) != 0 ||
            credentials.uid != ::geteuid()) {
            response = "ERROR local admin peer credentials rejected";
        } else
#endif
        {
            char buffer[4097]{};
            const auto count = ::recv(client, buffer, sizeof(buffer) - 1, 0);
            if (count <= 0 || static_cast<std::size_t>(count) > 4096) {
                response = "ERROR invalid admin request";
            } else {
                std::string line(buffer, static_cast<std::size_t>(count));
                const auto newline = line.find('\n');
                if (newline != std::string::npos) line.resize(newline);
                try { response = handle_admin_command(line, node_id, runtime, configurations, registry); }
                catch (const std::exception& error) { response = std::string("ERROR ") + error.what(); }
            }
        }
        response.push_back('\n');
        (void)::send(client, response.data(), response.size(), MSG_NOSIGNAL);
        ::close(client);
    }
private:
    std::string path_;
    int fd_{-1};
};

void serve_client(int fd,shardkv::Engine& engine,
                  shardkv::replication::RaftClusterRuntime& runtime,
                  const shardkv::network::ClientTlsContext* client_tls) {
    auto tls_context=client_tls?client_tls->snapshot():std::shared_ptr<SSL_CTX>{};
    std::unique_ptr<SSL,decltype(&SSL_free)> tls(nullptr,SSL_free);
    shardkv::network::ClientRole role=shardkv::network::ClientRole::Admin;
    if(tls_context) {
        timeval handshake_timeout{10,0};
        (void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&handshake_timeout,sizeof(handshake_timeout));
        (void)::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&handshake_timeout,sizeof(handshake_timeout));
        tls.reset(SSL_new(tls_context.get()));
        if(!tls||SSL_set_fd(tls.get(),fd)!=1||SSL_accept(tls.get())!=1) return;
        try { role=shardkv::network::verify_client_identity(tls.get()).role; }
        catch(...) { return; }
    }
    timeval timeout{60,0};
    (void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    (void)::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    std::string pending;char buffer[4096];
    while(true) {
        const int count=tls?SSL_read(tls.get(),buffer,static_cast<int>(sizeof(buffer)))
                           :static_cast<int>(::recv(fd,buffer,sizeof(buffer),0));
        if(count<=0) break;
        pending.append(buffer,static_cast<std::size_t>(count));
        if(pending.size()>1024*1024) {
            const std::string error="ERROR request too large\n";
            if(tls) (void)SSL_write(tls.get(),error.data(),static_cast<int>(error.size()));
            else (void)::send(fd,error.data(),error.size(),MSG_NOSIGNAL);
            break;
        }
        std::size_t newline;
        while((newline=pending.find('\n'))!=std::string::npos) {
            auto line=pending.substr(0,newline);
            if(!line.empty()&&line.back()=='\r') line.pop_back();
            pending.erase(0,newline+1);
            const auto request_started=std::chrono::steady_clock::now();
            std::string response;
            try {
                const auto command=shardkv::parse_command(line);
                const auto verb_end=line.find_first_of(" \t");
                const auto verb=line.substr(0,verb_end);
                if(tls&&!shardkv::network::authorize_client_command(role,verb))
                    response="ERROR permission denied";
                else response=shardkv::execute_command(runtime,engine,command);
            } catch(const std::exception& error) {
                response=std::string("ERROR ")+error.what();
            }
            response.push_back('\n');
            std::size_t sent=0;
            while(sent<response.size()) {
                const int n=tls?SSL_write(tls.get(),response.data()+sent,static_cast<int>(response.size()-sent))
                    :static_cast<int>(::send(fd,response.data()+sent,response.size()-sent,MSG_NOSIGNAL));
                if(n<=0) return;
                sent+=static_cast<std::size_t>(n);
            }
            record_client_request(request_started,response.rfind("ERROR ",0)==0);
        }
    }
}

int create_metrics_listener() {
    const char* configured=std::getenv("SHARDKV_METRICS_PORT");
    if(!configured||!*configured)return -1;
    const auto port=parse_port(configured);
    const int fd=::socket(AF_INET,SOCK_STREAM,0);
    if(fd<0)throw std::runtime_error("metrics socket creation failed");
    int reuse=1;(void)::setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
    sockaddr_in address{};address.sin_family=AF_INET;
    // Metrics are loopback-only; use an authenticated local collector or proxy.
    address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);address.sin_port=htons(port);
    if(::bind(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0||::listen(fd,32)<0) {
        const auto error=errno;::close(fd);
        throw std::runtime_error(std::string("metrics bind/listen failed: ")+std::strerror(error));
    }
    return fd;
}

bool raft_ready(const shardkv::replication::RaftClusterRuntime& runtime) {
    const auto leader=runtime.leader_id();
    return runtime.last_applied()>=runtime.commit_index() &&
           (runtime.is_leader() || leader.has_value());
}

void serve_metrics(int fd,const shardkv::replication::RaftClusterRuntime& runtime) {
    timeval timeout{1,0};
    (void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    char request[1024]{};
    const auto count=::recv(fd,request,sizeof(request)-1,0);
    if(count<=0){::close(fd);return;}
    const std::string line(request,static_cast<std::size_t>(count));
    const auto end=line.find("\r\n");
    const auto first=line.substr(0,end);
    std::string status="200 OK",body;
    if(first=="GET /healthz HTTP/1.1"||first=="GET /healthz HTTP/1.0") {
        body="ok\n";
    } else if(first=="GET /readyz HTTP/1.1"||first=="GET /readyz HTTP/1.0") {
        const bool ready=raft_ready(runtime);
        if(!ready)status="503 Service Unavailable";
        body=ready?"ready\n":"not ready\n";
    } else if(first=="GET /metrics HTTP/1.1"||first=="GET /metrics HTTP/1.0") {
        const auto commit=runtime.commit_index(),applied=runtime.last_applied();
        const auto lag=commit>applied?commit-applied:0;
        body="# HELP shardkv_process_uptime_seconds Process uptime in seconds.\n"
             "# TYPE shardkv_process_uptime_seconds gauge\nshardkv_process_uptime_seconds "+std::to_string(std::chrono::duration<double>(std::chrono::steady_clock::now()-process_started).count())+"\n"
             "# HELP shardkv_client_requests_total Client commands completed with a response.\n"
             "# TYPE shardkv_client_requests_total counter\nshardkv_client_requests_total "+std::to_string(client_requests_total.load(std::memory_order_relaxed))+"\n"
             "# HELP shardkv_client_errors_total Client commands completed with an ERROR response.\n"
             "# TYPE shardkv_client_errors_total counter\nshardkv_client_errors_total "+std::to_string(client_errors_total.load(std::memory_order_relaxed))+"\n"
             "# HELP shardkv_client_request_duration_seconds Client command handling duration in seconds.\n"
             "# TYPE shardkv_client_request_duration_seconds histogram\n"
             "# HELP shardkv_raft_up Process is serving its metrics endpoint.\n"
             "# TYPE shardkv_raft_up gauge\nshardkv_raft_up 1\n"
             "# HELP shardkv_raft_ready Node is caught up and has a known leader.\n"
             "# TYPE shardkv_raft_ready gauge\nshardkv_raft_ready "+std::string(raft_ready(runtime)?"1\n":"0\n")+
             "# HELP shardkv_raft_is_leader Whether this node is the current leader.\n"
             "# TYPE shardkv_raft_is_leader gauge\nshardkv_raft_is_leader "+std::string(runtime.is_leader()?"1\n":"0\n")+
             "# HELP shardkv_raft_term Current Raft term.\n"
             "# TYPE shardkv_raft_term gauge\nshardkv_raft_term "+std::to_string(runtime.current_term())+"\n"
             "# HELP shardkv_raft_commit_index Highest committed log index.\n"
             "# TYPE shardkv_raft_commit_index gauge\nshardkv_raft_commit_index "+std::to_string(commit)+"\n"
             "# HELP shardkv_raft_last_applied Highest state-machine applied index.\n"
             "# TYPE shardkv_raft_last_applied gauge\nshardkv_raft_last_applied "+std::to_string(applied)+"\n"
             "# HELP shardkv_raft_apply_lag Committed entries not yet applied.\n"
             "# TYPE shardkv_raft_apply_lag gauge\nshardkv_raft_apply_lag "+std::to_string(lag)+"\n"
             "# HELP shardkv_raft_peer_count Configured remote voter peers.\n"
             "# TYPE shardkv_raft_peer_count gauge\nshardkv_raft_peer_count "+std::to_string(runtime.peer_count())+"\n";
        for(std::size_t i=0;i<client_latency_bounds.size();++i)
            body+="shardkv_client_request_duration_seconds_bucket{le=\\\""+std::to_string(client_latency_bounds[i])+"\\\"} "+std::to_string(client_latency_buckets[i].load(std::memory_order_relaxed))+"\\n";
        body+="shardkv_client_request_duration_seconds_bucket{le=\\\"+Inf\\\"} "+std::to_string(client_requests_total.load(std::memory_order_relaxed))+"\\n"+
              "shardkv_client_request_duration_seconds_sum "+std::to_string(client_request_duration_seconds_sum.load(std::memory_order_relaxed))+"\\n"+
              "shardkv_client_request_duration_seconds_count "+std::to_string(client_requests_total.load(std::memory_order_relaxed))+"\\n";
    } else {
        status="404 Not Found";body="not found\n";
    }
    const auto response="HTTP/1.1 "+status+"\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8"+
        "\r\nContent-Length: "+std::to_string(body.size())+
        "\r\nConnection: close\r\n\r\n"+body;
    std::size_t sent=0;
    while(sent<response.size()) {
        const auto n=::send(fd,response.data()+sent,response.size()-sent,MSG_NOSIGNAL);
        if(n<=0)break;
        sent+=static_cast<std::size_t>(n);
    }
    ::close(fd);
}
}
int main(int argc,char**argv){
    if(argc<5){std::cerr<<"usage: shardkv-raft-node <node-id> <data-dir> <client-port> <raft-port> [peer-id@host:raft-port ...]\n";return 2;}
    try{
        const std::string node_id=argv[1];if(node_id.empty())throw std::invalid_argument("node ID is required");
        const std::filesystem::path directory=argv[2];const auto client_port=parse_port(argv[3]);const auto raft_port=parse_port(argv[4]);
        std::vector<shardkv::replication::RaftPeerConfig> peers;std::vector<std::string> peer_ids;
        for(int i=5;i<argc;++i){auto peer=parse_peer(argv[i]);peer_ids.push_back(peer.id);peers.push_back(std::move(peer));}
        std::filesystem::create_directories(directory);
        std::unique_ptr<shardkv::network::ClientTlsContext> client_tls;
        if(const auto config=shardkv::network::ClientTlsConfig::from_environment())
            client_tls=std::make_unique<shardkv::network::ClientTlsContext>(*config);
        shardkv::Engine engine(directory/"engine");
        shardkv::replication::RaftMetadataStore metadata(directory/"raft-metadata.bin");
        shardkv::replication::RaftLog log(directory/"raft.log");
        shardkv::replication::RaftCommitIndexStore commit(directory/"commit-index.bin");
        shardkv::replication::RaftCommitIndexStore applied(directory/"last-applied.bin");
        shardkv::replication::RaftSnapshotStore snapshots(directory/"raft-snapshot.bin");
        const auto startup_snapshot = snapshots.load();
        shardkv::replication::RaftConfigurationStore configurations(directory/"raft-configuration.bin");
        if (configurations.initialized()) {
            const auto active_members = configurations.configuration().members();
            peer_ids.clear();
            for (const auto& member : active_members) {
                if (member == node_id) continue;
                const auto found = std::find_if(peers.begin(), peers.end(),
                    [&](const auto& peer) { return peer.id == member; });
                if (found == peers.end())
                    throw std::invalid_argument("startup endpoint registry is missing configured voter: " + member);
                peer_ids.push_back(member);
            }
        } else {
            if (applied.value() > 0 &&
                (!startup_snapshot || applied.value() > startup_snapshot->last_included_index))
                throw std::runtime_error("Raft configuration store is missing beyond the recoverable snapshot boundary; refusing unsafe membership recovery");
            std::vector<std::string> initial_members{node_id};
            initial_members.insert(initial_members.end(),peer_ids.begin(),peer_ids.end());
            configurations.persist(shardkv::replication::RaftConfiguration(std::move(initial_members)));
        }
        shardkv::replication::RaftSnapshotTransferStore transfers(directory/"raft-snapshot.bin");
        if (startup_snapshot) {
            const auto& snapshot = *startup_snapshot;
            const auto index=snapshot.last_included_index;
            if(index==log.base_index()&&snapshot.last_included_term!=log.base_term())
                throw std::runtime_error("Raft snapshot conflicts with recovered log boundary");
            if(index>log.base_index()){
                if(index<=log.last_index()&&log.term_at(index)==snapshot.last_included_term)log.compact_prefix(index,snapshot.last_included_term);
                else log.install_snapshot_boundary(index,snapshot.last_included_term);
            }
            if(index>commit.value())commit.persist(index);
        }
        shardkv::replication::RaftStateMachine machine(engine,applied,snapshots,configurations);
        if (commit.value() > machine.last_applied())
            (void)machine.apply_committed(log,commit.value());
        shardkv::replication::AppendEntriesHandler append(metadata,log,commit,machine);
        shardkv::replication::RaftNode node(node_id,peer_ids,metadata,log,append,configurations);
        shardkv::replication::RaftReplicationProgress progress(node_id,peer_ids,log,commit);
        auto raft_tls=shardkv::replication::RaftTlsConfig::from_environment(node_id);
        if (shardkv::network::production_mode_enabled()) {
            if (!client_tls || !shardkv::network::environment_is_one("SHARDKV_CLIENT_REQUIRE_MTLS"))
                throw std::runtime_error("production mode requires client mTLS and SHARDKV_CLIENT_REQUIRE_MTLS=1");
            if (!raft_tls || !shardkv::network::environment_is_one("SHARDKV_RAFT_REQUIRE_TLS"))
                throw std::runtime_error("production mode requires Raft peer mTLS and SHARDKV_RAFT_REQUIRE_TLS=1");
            if (raft_tls->crl_file.empty())
                throw std::runtime_error("production mode requires SHARDKV_RAFT_TLS_CRL for peer certificate revocation");
            if (!shardkv::network::storage_encryption_key_configured())
                throw std::runtime_error("production mode requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE for encrypted storage");
            const char* crl=std::getenv("SHARDKV_CLIENT_TLS_CRL");
            if(!crl||!*crl)
                throw std::runtime_error("production mode requires SHARDKV_CLIENT_TLS_CRL for client certificate revocation");
        }
        shardkv::replication::RaftClusterRuntime runtime(node_id,peers,raft_port,node,log,progress,machine,snapshots,
            std::chrono::milliseconds(1000),std::chrono::milliseconds(2000),std::chrono::milliseconds(100),4096,&transfers,&configurations,std::move(raft_tls));
        shardkv::network::install_shutdown_handlers();
        struct sigaction reload_action{};
        reload_action.sa_handler=handle_reload;
        sigemptyset(&reload_action.sa_mask);
        if(::sigaction(SIGHUP,&reload_action,nullptr)<0)
            throw std::runtime_error("cannot install Raft client TLS reload handler");
        runtime.start();
        LocalAdminSocket admin_socket(directory/"raft-admin.sock");
        const int listener=::socket(AF_INET,SOCK_STREAM,0);if(listener<0)throw std::runtime_error("client socket creation failed");
        const int metrics_listener=create_metrics_listener();
        int reuse=1;(void)::setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
        sockaddr_in address{};address.sin_family=AF_INET;// Plaintext development mode is loopback-only; configured mTLS may bind externally.
        address.sin_addr.s_addr=htonl(client_tls?INADDR_ANY:INADDR_LOOPBACK);address.sin_port=htons(client_port);
        if(const char* bind_address=std::getenv("SHARDKV_CLIENT_BIND_ADDRESS");bind_address&&*bind_address) {
            if(::inet_pton(AF_INET,bind_address,&address.sin_addr)!=1)
                throw std::invalid_argument("SHARDKV_CLIENT_BIND_ADDRESS must be an IPv4 address");
        }
        if(::bind(listener,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0||::listen(listener,128)<0){auto error=errno;::close(listener);throw std::runtime_error(std::string("client bind/listen failed: ")+std::strerror(error));}
        std::cout<<"ShardKV Raft node "<<node_id<<" client="<<client_port<<" raft="<<runtime.listen_port()<<" admin="<<(directory/"raft-admin.sock");
        if(metrics_listener>=0)std::cout<<" metrics=127.0.0.1:"<<std::getenv("SHARDKV_METRICS_PORT");
        std::cout<<std::endl;
        shardkv::network::TcpWorkerPool workers(16,256,[&](int fd){
            serve_client(fd,engine,runtime,client_tls.get());
        });
        while(!shardkv::network::shutdown_requested){
            pollfd ready[3]{{listener,POLLIN,0},{admin_socket.fd(),POLLIN,0},{metrics_listener,POLLIN,0}};
            const int rc=::poll(ready,metrics_listener>=0?3:2,200);
            if(rc<0){if(errno==EINTR)continue;auto error=errno;::close(listener);throw std::runtime_error(std::string("client poll failed: ")+std::strerror(error));}
            if(reload_requested) {
                reload_requested=0;
                if(client_tls) {
                    try {
                        client_tls->reload();
                        std::cout<<"Raft client TLS credentials, trust roots, and CRL reloaded"<<std::endl;
                    } catch(const std::exception& error) {
                        std::cerr<<"Raft client TLS reload rejected; retaining previous context: "<<error.what()<<std::endl;
                    }
                }
                if(raft_tls) {
                    try {
                        runtime.reload_peer_tls();
                        std::cout<<"Raft peer TLS credentials, trust roots, and CRL reloaded"<<std::endl;
                    } catch(const std::exception& error) {
                        std::cerr<<"Raft peer TLS reload rejected; retaining previous contexts: "<<error.what()<<std::endl;
                    }
                }
            }
            if(rc==0)continue;
            if(metrics_listener>=0&&(ready[2].revents&POLLIN)) {
                const int metrics_client=::accept(metrics_listener,nullptr,nullptr);
                if(metrics_client>=0)serve_metrics(metrics_client,runtime);
            }
            if(ready[1].revents&POLLIN)
                admin_socket.serve_one(node_id,runtime,configurations,peers);
            if(!(ready[0].revents&POLLIN)){
                if(ready[0].revents&(POLLERR|POLLHUP|POLLNVAL))break;
                continue;
            }
            const int client=::accept(listener,nullptr,nullptr);
            if(client<0){if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)continue;auto error=errno;::close(listener);throw std::runtime_error(std::string("client accept failed: ")+std::strerror(error));}
            if(!workers.submit(client)){
                if(!client_tls){const std::string busy="ERROR server busy\n";(void)::send(client,busy.data(),busy.size(),MSG_NOSIGNAL);}
                ::close(client);
            }
        }
        ::close(listener);if(metrics_listener>=0)::close(metrics_listener);workers.stop();runtime.stop();
    }catch(const std::exception&e){std::cerr<<"fatal: "<<e.what()<<'\n';return 1;}
    return 0;
}
