#include "shardkv/network/protocol.hpp"
#include "shardkv/network/server_runtime.hpp"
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
#include <cerrno>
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
#include <sys/time.h>
#include <utility>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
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
void serve_client(int fd,shardkv::Engine& engine,shardkv::replication::RaftClusterRuntime& runtime) {
    timeval timeout{60,0};(void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    std::string pending;char buffer[4096];
    while(true){
        const auto count=::recv(fd,buffer,sizeof(buffer),0);if(count<=0)break;
        pending.append(buffer,static_cast<std::size_t>(count));
        if(pending.size()>1024*1024){const std::string error="ERROR request too large\n";(void)::send(fd,error.data(),error.size(),MSG_NOSIGNAL);break;}
        std::size_t newline;
        while((newline=pending.find('\n'))!=std::string::npos){
            auto line=pending.substr(0,newline);if(!line.empty()&&line.back()=='\r')line.pop_back();
            pending.erase(0,newline+1);std::string response;
            try{response=shardkv::execute_command(runtime,engine,shardkv::parse_command(line));}
            catch(const std::exception&e){response=std::string("ERROR ")+e.what();}
            response.push_back('\n');std::size_t sent=0;
            while(sent<response.size()){const auto n=::send(fd,response.data()+sent,response.size()-sent,MSG_NOSIGNAL);if(n<=0)return;sent+=static_cast<std::size_t>(n);}
        }
    }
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
        shardkv::replication::RaftClusterRuntime runtime(node_id,peers,raft_port,node,log,progress,machine,snapshots,
            std::chrono::milliseconds(1000),std::chrono::milliseconds(2000),std::chrono::milliseconds(100),4096,&transfers,&configurations);
        shardkv::network::install_shutdown_handlers();runtime.start();
        const int listener=::socket(AF_INET,SOCK_STREAM,0);if(listener<0)throw std::runtime_error("client socket creation failed");
        int reuse=1;(void)::setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
        sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_ANY);address.sin_port=htons(client_port);
        if(::bind(listener,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0||::listen(listener,128)<0){auto error=errno;::close(listener);throw std::runtime_error(std::string("client bind/listen failed: ")+std::strerror(error));}
        std::cout<<"ShardKV Raft node "<<node_id<<" client="<<client_port<<" raft="<<runtime.listen_port()<<std::endl;
        shardkv::network::TcpWorkerPool workers(16,256,[&](int fd){serve_client(fd,engine,runtime);});
        while(!shardkv::network::shutdown_requested){
            pollfd ready{listener,POLLIN,0};const int rc=::poll(&ready,1,200);
            if(rc<0){if(errno==EINTR)continue;auto error=errno;::close(listener);throw std::runtime_error(std::string("client poll failed: ")+std::strerror(error));}
            if(rc==0)continue;
            if(!(ready.revents&POLLIN)){if(ready.revents&(POLLERR|POLLHUP|POLLNVAL))break;continue;}
            const int client=::accept(listener,nullptr,nullptr);
            if(client<0){if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)continue;auto error=errno;::close(listener);throw std::runtime_error(std::string("client accept failed: ")+std::strerror(error));}
            if(!workers.submit(client)){const std::string busy="ERROR server busy\n";(void)::send(client,busy.data(),busy.size(),MSG_NOSIGNAL);::close(client);}
        }
        ::close(listener);workers.stop();runtime.stop();
    }catch(const std::exception&e){std::cerr<<"fatal: "<<e.what()<<'\n';return 1;}
    return 0;
}
