#include "shardkv/network/protocol.hpp"
#include "shardkv/replication/outbox.hpp"
#include "shardkv/replication/raft_metadata.hpp"
#include "shardkv/replication/raft_configuration.hpp"
#include "shardkv/replication/raft_configuration_entry.hpp"
#include "shardkv/replication/request_vote.hpp"
#include "shardkv/replication/raft_node.hpp"
#include "shardkv/replication/raft_runtime.hpp"
#include "shardkv/replication/raft_election_timer.hpp"
#include "shardkv/replication/raft_replication_progress.hpp"
#include "shardkv/replication/raft_log.hpp"
#include "shardkv/replication/raft_commit_index.hpp"
#include "shardkv/replication/raft_snapshot.hpp"
#include "shardkv/replication/raft_test_hooks.hpp"
#include "shardkv/replication/raft_snapshot_transfer.hpp"
#include "shardkv/replication/raft_state_machine.hpp"
#include "shardkv/replication/append_entries.hpp"
#include "shardkv/replication/leader_node.hpp"
#include "shardkv/replication/replica_log.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"
#include "shardkv/replication/transport.hpp"
#include "shardkv/routing/partitioner.hpp"
#include "shardkv/routing/rebalancer.hpp"
#include "shardkv/storage/engine.hpp"
#include "shardkv/backup/backup.hpp"

#include <array>
#include <cstdlib>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <atomic>
#include <condition_variable>
#include <poll.h>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <functional>
#include <set>
#include <cstring>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <vector>
#include <memory>
#include <map>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

void generate_backup_keypair(const std::filesystem::path& private_path,
                             const std::filesystem::path& public_path) {
    std::filesystem::create_directories(private_path.parent_path());
    EVP_PKEY_CTX* context=EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519,nullptr);
    if(!context) throw std::runtime_error("Ed25519 test key context failed");
    EVP_PKEY* key=nullptr;
    const bool ok=EVP_PKEY_keygen_init(context)>0 && EVP_PKEY_keygen(context,&key)>0;
    EVP_PKEY_CTX_free(context);
    if(!ok||!key) throw std::runtime_error("Ed25519 test key generation failed");
    BIO* private_bio=BIO_new_file(private_path.c_str(),"wb");
    BIO* public_bio=BIO_new_file(public_path.c_str(),"wb");
    const bool written=private_bio&&public_bio&&
        PEM_write_bio_PrivateKey(private_bio,key,nullptr,nullptr,0,nullptr,nullptr)==1&&
        PEM_write_bio_PUBKEY(public_bio,key)==1;
    if(private_bio)BIO_free(private_bio);if(public_bio)BIO_free(public_bio);
    EVP_PKEY_free(key);
    if(!written)throw std::runtime_error("Ed25519 test key write failed");
    if(::chmod(private_path.c_str(),S_IRUSR|S_IWUSR)<0)
        throw std::runtime_error("cannot restrict test private key permissions");
}

std::string backup_test_key_id(const std::filesystem::path&p){std::ifstream in(p,std::ios::binary);std::array<unsigned char,32>k{};in.read(reinterpret_cast<char*>(k.data()),k.size());if(in.gcount()!=32)throw std::runtime_error("cannot read test key");std::array<unsigned char,32>d{};unsigned n=0;if(EVP_Digest(k.data(),k.size(),d.data(),&n,EVP_sha256(),nullptr)!=1||n!=32)throw std::runtime_error("test key digest failed");std::ostringstream o;o<<std::hex<<std::setfill('0');for(auto b:d)o<<std::setw(2)<<static_cast<unsigned>(b);return o.str();}
void resign_test_manifest(const std::filesystem::path&,const std::filesystem::path&);
void generate_backup_encryption_key(const std::filesystem::path& path,unsigned char seed) {
 std::filesystem::create_directories(path.parent_path());std::array<unsigned char,32> key{};
 for(std::size_t i=0;i<key.size();++i)key[i]=static_cast<unsigned char>(seed+i);
 {std::ofstream out(path,std::ios::binary|std::ios::trunc);out.write(reinterpret_cast<const char*>(key.data()),key.size());if(!out)throw std::runtime_error("cannot write test encryption key");}
 if(::chmod(path.c_str(),S_IRUSR|S_IWUSR)<0)throw std::runtime_error("cannot restrict test encryption key permissions");
}
void rewrite_test_manifest_entry(const std::filesystem::path&dir,const std::filesystem::path&payload,const std::filesystem::path&priv){
 std::ifstream in(dir/"MANIFEST.sha256");std::string header,line;std::getline(in,header);std::ostringstream rebuilt;rebuilt<<header<<"\n";bool found=false;
 while(std::getline(in,line)){std::istringstream row(line);std::string hash,name;std::uintmax_t size{};if(!(row>>hash>>size>>std::quoted(name)))throw std::runtime_error("cannot parse test manifest");
  if(name==payload.generic_string()){std::ifstream f(dir/payload,std::ios::binary);std::vector<unsigned char>bytes((std::istreambuf_iterator<char>(f)),{});std::array<unsigned char,32>digest{};unsigned int n=0;
   if(EVP_Digest(bytes.data(),bytes.size(),digest.data(),&n,EVP_sha256(),nullptr)!=1||n!=digest.size())throw std::runtime_error("test digest failed");
   std::ostringstream hex;hex<<std::hex<<std::setfill('0');for(auto x:digest)hex<<std::setw(2)<<static_cast<unsigned>(x);hash=hex.str();size=bytes.size();found=true;}
  rebuilt<<hash<<" "<<size<<" "<<std::quoted(name)<<"\n";}
 if(!found)throw std::runtime_error("test manifest entry missing");{std::ofstream out(dir/"MANIFEST.sha256",std::ios::binary|std::ios::trunc);out<<rebuilt.str();}resign_test_manifest(dir,priv);
}

void resign_test_manifest(const std::filesystem::path& directory,
                          const std::filesystem::path& private_path) {
    BIO* bio=BIO_new_file(private_path.c_str(),"rb");
    if(!bio)throw std::runtime_error("cannot open test signing key");
    EVP_PKEY* key=PEM_read_bio_PrivateKey(bio,nullptr,nullptr,nullptr);BIO_free(bio);
    if(!key)throw std::runtime_error("cannot parse test signing key");
    std::ifstream input(directory/"MANIFEST.sha256",std::ios::binary);
    std::vector<unsigned char> message((std::istreambuf_iterator<char>(input)),{});
    EVP_MD_CTX* context=EVP_MD_CTX_new();
    if(!context){EVP_PKEY_free(key);throw std::runtime_error("test signing context allocation failed");}
    std::size_t size=0;
    const bool initialized=EVP_DigestSignInit(context,nullptr,nullptr,nullptr,key)==1;
    const bool sized=initialized&&EVP_DigestSign(context,nullptr,&size,message.data(),message.size())==1;
    std::vector<unsigned char> signature(size);
    const bool signed_ok=sized&&EVP_DigestSign(context,signature.data(),&size,message.data(),message.size())==1;
    EVP_MD_CTX_free(context);EVP_PKEY_free(key);
    if(!signed_ok)throw std::runtime_error("test manifest signing failed");
    std::ofstream output(directory/"MANIFEST.sig",std::ios::binary|std::ios::trunc);
    output.write(reinterpret_cast<const char*>(signature.data()),static_cast<std::streamsize>(size));
    if(!output)throw std::runtime_error("cannot write test manifest signature");
}
std::string request(std::uint16_t port,const std::string& command) {
    const int fd=::socket(AF_INET,SOCK_STREAM,0);
    if(fd<0) throw std::runtime_error("client test socket failed");
    sockaddr_in address{};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    address.sin_port=htons(port);
    if(::connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0) {
        ::close(fd);throw std::runtime_error("client test connection failed");
    }
    const auto wire=command+"\n";
    if(::send(fd,wire.data(),wire.size(),MSG_NOSIGNAL)!=static_cast<ssize_t>(wire.size())) {
        ::close(fd);throw std::runtime_error("client test send failed");
    }
    std::string response;char byte{};
    while(response.size()<1024*1024) {
        const auto n=::recv(fd,&byte,1,0);
        if(n<=0) break;
        if(byte=='\n') break;
        response.push_back(byte);
    }
    ::close(fd);
    return response;
}
int connect_idle(std::uint16_t port) {
    const int fd=::socket(AF_INET,SOCK_STREAM,0);
    if(fd<0) throw std::runtime_error("idle test socket failed");
    sockaddr_in address{}; address.sin_family=AF_INET;
    address.sin_addr.s_addr=htonl(INADDR_LOOPBACK); address.sin_port=htons(port);
    if(::connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0) {
        ::close(fd); throw std::runtime_error("idle test connection failed");
    }
    return fd;
}
std::uint16_t unused_port() {
    const int fd=::socket(AF_INET,SOCK_STREAM,0);
    if(fd<0) throw std::runtime_error("test socket failed");
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK); addr.sin_port=0;
    if(::bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))<0) {::close(fd);throw std::runtime_error("test bind failed");}
    socklen_t size=sizeof(addr);
    if(::getsockname(fd,reinterpret_cast<sockaddr*>(&addr),&size)<0){::close(fd);throw std::runtime_error("getsockname failed");}
    const auto port=ntohs(addr.sin_port); ::close(fd); return port;
}
struct TestRaftRuntimeNode {
    shardkv::Engine engine;
    shardkv::replication::RaftMetadataStore metadata;
    shardkv::replication::RaftLog log;
    shardkv::replication::RaftCommitIndexStore commit;
    shardkv::replication::RaftCommitIndexStore applied;
    shardkv::replication::RaftSnapshotStore snapshots;
    shardkv::replication::RaftSnapshotTransferStore transfers;
    shardkv::replication::RaftConfigurationStore configurations;
    shardkv::replication::RaftStateMachine machine;
    shardkv::replication::AppendEntriesHandler append;
    shardkv::replication::RaftNode node;
    shardkv::replication::RaftReplicationProgress progress;
    shardkv::replication::RaftClusterRuntime runtime;
    TestRaftRuntimeNode(const std::filesystem::path& dir, std::string id,
                        std::vector<std::string> peer_ids,
                        std::vector<shardkv::replication::RaftPeerConfig> peers,
                        std::uint16_t port, std::size_t snapshot_threshold = 4096)
        : engine(dir / "engine"), metadata(dir / "metadata.bin"), log(dir / "raft.log"),
          commit(dir / "commit.bin"), applied(dir / "applied.bin"),
          snapshots(dir / "snapshot.bin"), transfers(dir / "snapshot.bin"),
          configurations(dir / "configuration.bin"), machine(engine, applied, snapshots, configurations),
          append(metadata, log, commit, machine),
          node(id, peer_ids, metadata, log, append, configurations),
          progress(id, peer_ids, log, commit),
          runtime(std::move(id), std::move(peers), port, node, log, progress, machine, snapshots,
                  std::chrono::milliseconds(1000), std::chrono::milliseconds(2000),
                  std::chrono::milliseconds(25), snapshot_threshold, &transfers, &configurations) {}
};

class DelayedRaftProxy {
public:
    DelayedRaftProxy(std::uint16_t target_port, std::chrono::milliseconds delay)
        : target_port_(target_port), delay_(delay) {
        listener_=::socket(AF_INET,SOCK_STREAM,0);
        if(listener_<0) throw std::runtime_error("delay proxy socket creation failed");
        int reuse=1;(void)::setsockopt(listener_,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
        sockaddr_in address{};address.sin_family=AF_INET;
        address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);address.sin_port=0;
        if(::bind(listener_,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0 ||
           ::listen(listener_,16)<0) {
            ::close(listener_);listener_=-1;
            throw std::runtime_error("delay proxy bind/listen failed");
        }
        socklen_t length=sizeof(address);
        if(::getsockname(listener_,reinterpret_cast<sockaddr*>(&address),&length)<0) {
            ::close(listener_);listener_=-1;
            throw std::runtime_error("delay proxy getsockname failed");
        }
        port_=ntohs(address.sin_port);
        accept_thread_=std::thread([this]{accept_loop();});
    }
    ~DelayedRaftProxy(){stop();}
    DelayedRaftProxy(const DelayedRaftProxy&)=delete;
    DelayedRaftProxy& operator=(const DelayedRaftProxy&)=delete;
    std::uint16_t port() const noexcept{return port_;}
    void stop() noexcept {
        if(stopping_.exchange(true))return;
        if(listener_>=0){(void)::shutdown(listener_,SHUT_RDWR);::close(listener_);listener_=-1;}
        if(accept_thread_.joinable())accept_thread_.join();
        {
            std::lock_guard lock(mutex_);
            for(const int fd:active_) (void)::shutdown(fd,SHUT_RDWR);
        }
        for(auto& worker:workers_)if(worker.joinable())worker.join();
        workers_.clear();
    }
private:
    void accept_loop() {
        while(!stopping_) {
            pollfd ready{listener_,POLLIN,0};
            const int rc=::poll(&ready,1,100);
            if(rc<0){if(errno==EINTR)continue;break;}
            if(rc==0)continue;
            if(!(ready.revents&POLLIN))break;
            const int client=::accept(listener_,nullptr,nullptr);
            if(client<0){if(errno==EINTR||errno==EAGAIN)continue;break;}
            std::lock_guard lock(mutex_);
            active_.push_back(client);
            workers_.emplace_back([this,client]{forward(client);});
        }
    }
    void forward(int client) noexcept {
        int upstream=-1;
        try {
            std::this_thread::sleep_for(delay_);
            if(stopping_)throw std::runtime_error("proxy stopping");
            upstream=::socket(AF_INET,SOCK_STREAM,0);
            if(upstream<0)throw std::runtime_error("proxy upstream socket failed");
            timeval timeout{3,0};
            (void)::setsockopt(upstream,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
            (void)::setsockopt(upstream,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
            sockaddr_in target{};target.sin_family=AF_INET;
            target.sin_addr.s_addr=htonl(INADDR_LOOPBACK);target.sin_port=htons(target_port_);
            if(::connect(upstream,reinterpret_cast<sockaddr*>(&target),sizeof(target))<0)
                throw std::runtime_error("proxy upstream connect failed");
            pollfd descriptors[2]{{client,POLLIN,0},{upstream,POLLIN,0}};
            while(!stopping_) {
                const int rc=::poll(descriptors,2,100);
                if(rc<0){if(errno==EINTR)continue;break;}
                if(rc==0)continue;
                bool closed=false;
                for(int i=0;i<2;++i) {
                    if(descriptors[i].revents&(POLLERR|POLLHUP|POLLNVAL)){closed=true;break;}
                    if(descriptors[i].revents&POLLIN) {
                        char buffer[65536];
                        const int from=i==0?client:upstream;
                        const int to=i==0?upstream:client;
                        const auto n=::recv(from,buffer,sizeof(buffer),0);
                        if(n<=0){closed=true;break;}
                        std::size_t sent=0;
                        while(sent<static_cast<std::size_t>(n)) {
                            const auto written=::send(to,buffer+sent,static_cast<std::size_t>(n)-sent,MSG_NOSIGNAL);
                            if(written<=0){closed=true;break;}
                            sent+=static_cast<std::size_t>(written);
                        }
                        if(closed)break;
                    }
                }
                if(closed)break;
            }
        } catch(...) {}
        if(upstream>=0)::close(upstream);
        ::close(client);
        std::lock_guard lock(mutex_);
        std::erase(active_,client);
    }
    std::uint16_t target_port_{0},port_{0};
    std::chrono::milliseconds delay_;
    int listener_{-1};
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;
    std::mutex mutex_;
    std::vector<int> active_;
    std::vector<std::thread> workers_;
};

class ReorderingRaftProxy {
    struct Pending { int client{-1}; std::vector<std::uint8_t> frame; };
public:
    explicit ReorderingRaftProxy(std::uint16_t target_port):target_port_(target_port) {
        listener_=::socket(AF_INET,SOCK_STREAM,0);
        if(listener_<0)throw std::runtime_error("reordering proxy socket creation failed");
        int reuse=1;(void)::setsockopt(listener_,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
        sockaddr_in address{};address.sin_family=AF_INET;
        address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);address.sin_port=0;
        if(::bind(listener_,reinterpret_cast<sockaddr*>(&address),sizeof(address))<0||
           ::listen(listener_,4)<0) {
            ::close(listener_);listener_=-1;
            throw std::runtime_error("reordering proxy bind/listen failed");
        }
        socklen_t length=sizeof(address);
        if(::getsockname(listener_,reinterpret_cast<sockaddr*>(&address),&length)<0) {
            ::close(listener_);listener_=-1;
            throw std::runtime_error("reordering proxy getsockname failed");
        }
        port_=ntohs(address.sin_port);
        accept_thread_=std::thread([this]{accept_loop();});
    }
    ~ReorderingRaftProxy(){stop();}
    ReorderingRaftProxy(const ReorderingRaftProxy&)=delete;
    ReorderingRaftProxy& operator=(const ReorderingRaftProxy&)=delete;
    std::uint16_t port()const noexcept{return port_;}
    bool reordered()const noexcept{return reordered_.load();}
    bool wait_for_first_request(std::chrono::milliseconds timeout) {
        std::unique_lock lock(mutex_);
        return cv_.wait_for(lock,timeout,[&]{return !pending_.empty()||stopping_.load();})&&!pending_.empty();
    }
    void stop()noexcept {
        if(stopping_.exchange(true))return;
        if(listener_>=0){(void)::shutdown(listener_,SHUT_RDWR);::close(listener_);listener_=-1;}
        cv_.notify_all();
        if(accept_thread_.joinable())accept_thread_.join();
        {
            std::lock_guard lock(mutex_);
            for(int fd:active_)(void)::shutdown(fd,SHUT_RDWR);
        }
        for(auto& worker:workers_)if(worker.joinable())worker.join();
        workers_.clear();
    }
private:
    static bool read_exact(int fd,void* data,std::size_t size) {
        auto* bytes=static_cast<char*>(data);std::size_t offset=0;
        while(offset<size) {
            const auto n=::recv(fd,bytes+offset,size-offset,0);
            if(n<=0)return false;
            offset+=static_cast<std::size_t>(n);
        }
        return true;
    }
    static bool write_exact(int fd,const void* data,std::size_t size) {
        const auto* bytes=static_cast<const char*>(data);std::size_t offset=0;
        while(offset<size) {
            const auto n=::send(fd,bytes+offset,size-offset,MSG_NOSIGNAL);
            if(n<=0)return false;
            offset+=static_cast<std::size_t>(n);
        }
        return true;
    }
    static bool read_frame(int fd,std::vector<std::uint8_t>& frame,const char magic[4]) {
        std::array<std::uint8_t,8> header{};
        if(!read_exact(fd,header.data(),header.size())||
           std::memcmp(header.data(),magic,4)!=0)return false;
        const std::uint32_t size=(std::uint32_t(header[4])<<24U)|
            (std::uint32_t(header[5])<<16U)|(std::uint32_t(header[6])<<8U)|header[7];
        if(size==0||size>272U*1024U*1024U)return false;
        frame.assign(header.begin(),header.end());
        const auto old=frame.size();frame.resize(old+static_cast<std::size_t>(size)+4);
        return read_exact(fd,frame.data()+old,static_cast<std::size_t>(size)+4);
    }
    void accept_loop() {
        while(!stopping_) {
            pollfd ready{listener_,POLLIN,0};
            const int rc=::poll(&ready,1,100);
            if(rc<0){if(errno==EINTR)continue;break;}
            if(rc==0)continue;
            if(!(ready.revents&POLLIN))break;
            const int client=::accept(listener_,nullptr,nullptr);
            if(client<0){if(errno==EINTR||errno==EAGAIN)continue;break;}
            std::lock_guard lock(mutex_);
            active_.push_back(client);
            workers_.emplace_back([this,client]{receive_and_queue(client);});
        }
    }
    void receive_and_queue(int client)noexcept {
        std::vector<std::uint8_t> frame;
        if(!read_frame(client,frame,"SKR1")) {
            ::close(client);remove_active(client);return;
        }
        std::vector<Pending> pair;
        {
            std::unique_lock lock(mutex_);
            pending_.push_back({client,std::move(frame)});
            if(pending_.size()==2&&!dispatching_) {
                dispatching_=true;reordered_.store(true);pair=pending_;
            } else {
                cv_.wait_for(lock,std::chrono::seconds(8),[&]{return completed_||stopping_;});
                return;
            }
        }
        // Forward the second complete Raft RPC before the first. TCP byte order
        // remains intact within each RPC; only the RPC delivery order changes.
        for(auto it=pair.rbegin();it!=pair.rend();++it) {
            int upstream=-1;
            try {
                upstream=::socket(AF_INET,SOCK_STREAM,0);
                if(upstream<0)throw std::runtime_error("reordering proxy upstream socket failed");
                timeval timeout{20,0};
                (void)::setsockopt(upstream,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
                (void)::setsockopt(upstream,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
                sockaddr_in target{};target.sin_family=AF_INET;
                target.sin_addr.s_addr=htonl(INADDR_LOOPBACK);target.sin_port=htons(target_port_);
                if(::connect(upstream,reinterpret_cast<sockaddr*>(&target),sizeof(target))<0||
                   !write_exact(upstream,it->frame.data(),it->frame.size()))
                    throw std::runtime_error("reordering proxy could not forward request");
                std::vector<std::uint8_t> response;
                if(!read_frame(upstream,response,"SKS1")||
                   !write_exact(it->client,response.data(),response.size()))
                    throw std::runtime_error("reordering proxy could not relay response");
            } catch(const std::exception& e) { std::cerr << "reordering proxy relay failed: " << e.what() << '\n'; } catch(...) { std::cerr << "reordering proxy relay failed: unknown error\n"; }
            if(upstream>=0)::close(upstream);
            ::shutdown(it->client,SHUT_RDWR);::close(it->client);remove_active(it->client);
        }
        {
            std::lock_guard lock(mutex_);completed_=true;
        }
        cv_.notify_all();
    }
    void remove_active(int fd)noexcept {
        std::lock_guard lock(mutex_);std::erase(active_,fd);
    }
    std::uint16_t target_port_{0},port_{0};
    int listener_{-1};
    std::atomic<bool> stopping_{false},reordered_{false};
    std::thread accept_thread_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<int> active_;
    std::vector<std::thread> workers_;
    std::vector<Pending> pending_;
    bool dispatching_{false},completed_{false};
};


}


void test_raft_unavailable_follower_catchup(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port(),unreachable=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    TestRaftRuntimeNode n1(root/"fault-n1","n1",{"n2","n3"},
        {{"n2",endpoint(p2)},{"n3",endpoint(p3)}},p1);
    TestRaftRuntimeNode n2(root/"fault-n2","n2",{"n1","n3"},
        {{"n1",endpoint(p1)},{"n3",endpoint(p3)}},p2);
    TestRaftRuntimeNode n3(root/"fault-n3","n3",{"n1","n2"},
        {{"n1",endpoint(p1)},{"n2",endpoint(p2)}},p3);
    n1.runtime.start(); n2.runtime.start(); n3.runtime.start();
    const auto election_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(std::chrono::steady_clock::now()<election_deadline &&
          static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
          static_cast<int>(n3.runtime.is_leader())!=1)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
            static_cast<int>(n3.runtime.is_leader())==1,
            "fault-injection cluster must elect exactly one leader");
    TestRaftRuntimeNode* leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
    TestRaftRuntimeNode* isolated=leader==&n1?&n2:&n1;
    const auto isolated_id=isolated==&n1?std::string("n1"):"n2";
    const auto isolated_port=isolated==&n1?p1:p2;
    require(shardkv::execute_command(leader->runtime,leader->engine,
            shardkv::parse_command("SET before-partition baseline"))=="OK",
            "cluster must commit baseline before isolating one follower");
    leader->runtime.register_peer_endpoints({{isolated_id,endpoint(unreachable)}});
    require(shardkv::execute_command(leader->runtime,leader->engine,
            shardkv::parse_command("SET during-partition first"))=="OK",
            "remaining majority must commit while one follower is unreachable");
    require(shardkv::execute_command(leader->runtime,leader->engine,
            shardkv::parse_command("SET during-partition second"))=="OK",
            "remaining majority must continue committing while one follower is unreachable");
    require(leader->runtime.is_leader(),
            "leader must retain leadership with the other voter maintaining quorum");
    leader->runtime.register_peer_endpoints({{isolated_id,endpoint(isolated_port)}});
    const auto catchup_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(std::chrono::steady_clock::now()<catchup_deadline &&
          isolated->engine.get("during-partition")!="second")
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(isolated->engine.get("during-partition")=="second",
            "reconnected follower must catch up the committed suffix");
    require(isolated->engine.get("before-partition")=="baseline",
            "reconnected follower must retain the pre-partition committed state");
    n1.runtime.stop(); n2.runtime.stop(); n3.runtime.stop();
}


void test_raft_symmetric_partition_and_healing(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port(),blackhole=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    TestRaftRuntimeNode n1(root/"partition-n1","n1",{"n2","n3"},
        {{"n2",endpoint(p2)},{"n3",endpoint(p3)}},p1);
    TestRaftRuntimeNode n2(root/"partition-n2","n2",{"n1","n3"},
        {{"n1",endpoint(p1)},{"n3",endpoint(p3)}},p2);
    TestRaftRuntimeNode n3(root/"partition-n3","n3",{"n1","n2"},
        {{"n1",endpoint(p1)},{"n2",endpoint(p2)}},p3);
    n1.runtime.start();n2.runtime.start();n3.runtime.start();
    const auto election_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(std::chrono::steady_clock::now()<election_deadline &&
          static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
          static_cast<int>(n3.runtime.is_leader())!=1)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
            static_cast<int>(n3.runtime.is_leader())==1,
            "partition test cluster must elect exactly one leader");
    TestRaftRuntimeNode* leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
    TestRaftRuntimeNode* isolated=leader==&n1?&n3:&n1;
    TestRaftRuntimeNode* survivor=leader!=&n2&&isolated!=&n2?&n2:
        (leader!=&n1&&isolated!=&n1?&n1:&n3);
    const auto id=[&](TestRaftRuntimeNode* node){return node==nullptr?std::string{}:
        (node->runtime.listen_port()==p1?std::string("n1"):
         node->runtime.listen_port()==p2?std::string("n2"):std::string("n3"));};
    const auto port_for=[&](const std::string& peer){return peer=="n1"?p1:(peer=="n2"?p2:p3);};
    const std::string isolated_id=id(isolated);
    const std::string leader_id=id(leader);
    const std::string survivor_id=id(survivor);
    require(leader!=isolated&&survivor!=isolated&&leader!=survivor,
            "partition test must identify three distinct nodes");
    // Cut both directions between the isolated voter and the connected majority.
    for(auto* node:{leader,survivor})
        node->runtime.register_peer_endpoints({{isolated_id,endpoint(blackhole)}});
    isolated->runtime.register_peer_endpoints({
        {leader_id,endpoint(blackhole)},{survivor_id,endpoint(blackhole)}});
    require(shardkv::execute_command(leader->runtime,leader->engine,
            shardkv::parse_command("SET partition-majority committed"))=="OK",
            "connected majority must commit writes during a symmetric partition");
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    require(!isolated->engine.get("partition-majority").has_value(),
            "isolated minority must not apply entries without a quorum");
    require(leader->runtime.is_leader(),
            "majority leader must retain leadership while isolated minority cannot form quorum");
    // Restore all links and verify the stale follower receives the committed suffix.
    for(auto* node:{&n1,&n2,&n3}) {
        std::vector<RaftPeerConfig> peers;
        for(const std::string peer:{"n1","n2","n3"})
            if(peer!=id(node))peers.push_back({peer,endpoint(port_for(peer))});
        node->runtime.register_peer_endpoints(std::move(peers));
    }
    const auto recovery_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
    while(std::chrono::steady_clock::now()<recovery_deadline &&
          isolated->engine.get("partition-majority")!="committed")
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(isolated->engine.get("partition-majority")=="committed",
            "healed partition must replay the majority-committed suffix to the isolated node");
    require(n1.engine.get("partition-majority")=="committed"&&
            n2.engine.get("partition-majority")=="committed"&&
            n3.engine.get("partition-majority")=="committed",
            "all replicas must converge to the same committed value after healing");
    n1.runtime.stop();n2.runtime.stop();n3.runtime.stop();
}

void test_raft_delayed_rpc_delivery_and_recovery(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    TestRaftRuntimeNode n1(root/"delay-n1","n1",{"n2","n3"},
        {{"n2",endpoint(p2)},{"n3",endpoint(p3)}},p1);
    TestRaftRuntimeNode n2(root/"delay-n2","n2",{"n1","n3"},
        {{"n1",endpoint(p1)},{"n3",endpoint(p3)}},p2);
    TestRaftRuntimeNode n3(root/"delay-n3","n3",{"n1","n2"},
        {{"n1",endpoint(p1)},{"n2",endpoint(p2)}},p3);
    n1.runtime.start();n2.runtime.start();n3.runtime.start();
    const auto election_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(std::chrono::steady_clock::now()<election_deadline &&
          static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
          static_cast<int>(n3.runtime.is_leader())!=1)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
            static_cast<int>(n3.runtime.is_leader())==1,
            "delayed RPC test cluster must elect exactly one leader");
    TestRaftRuntimeNode* leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
    TestRaftRuntimeNode* delayed=leader==&n1?&n2:&n1;
    const auto delayed_id=delayed==&n1?std::string("n1"):(delayed==&n2?std::string("n2"):std::string("n3"));
    DelayedRaftProxy proxy(delayed->runtime.listen_port(),std::chrono::milliseconds(150));
    leader->runtime.register_peer_endpoints({{delayed_id,endpoint(proxy.port())}});
    require(shardkv::execute_command(leader->runtime,leader->engine,
            shardkv::parse_command("SET delayed-rpc delivered"))=="OK",
            "Raft proposal must commit despite bounded delay on one follower RPC path");
    const auto catchup_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(std::chrono::steady_clock::now()<catchup_deadline &&
          delayed->engine.get("delayed-rpc")!="delivered")
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(delayed->engine.get("delayed-rpc")=="delivered",
            "delayed follower must apply the committed entry after the delayed RPC completes");
    // Remove the delay and verify subsequent heartbeats continue normally.
    const auto direct_port=delayed->runtime.listen_port();
    proxy.stop();
    leader->runtime.register_peer_endpoints({{delayed_id,endpoint(direct_port)}});
    require(shardkv::execute_command(leader->runtime,leader->engine,
            shardkv::parse_command("SET after-delay recovered"))=="OK",
            "cluster must continue committing after delayed transport is removed");
    const auto recovery_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(std::chrono::steady_clock::now()<recovery_deadline &&
          delayed->engine.get("after-delay")!="recovered")
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(delayed->engine.get("after-delay")=="recovered",
            "follower replication must recover after delay injection is removed");
    n1.runtime.stop();n2.runtime.stop();n3.runtime.stop();
}

void test_raft_reordered_vote_responses_and_stale_term_messages(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto election_dir=root/"raft-reordered-vote-responses";
    std::filesystem::create_directories(election_dir);
    {
        RaftMetadataStore metadata(election_dir/"metadata.bin");
        RaftLog log(election_dir/"raft.log");
        RaftCommitIndexStore commit(election_dir/"commit.bin");
        AppendEntriesHandler append(metadata,log,commit);
        RaftNode candidate("a",{"b","c"},metadata,log,append);

        const auto first_term=candidate.begin_election();
        candidate.record_vote_response("c",{first_term,true});
        require(candidate.role()==RaftRole::Leader,
                "first reordered vote response must be sufficient with the durable self-vote");

        // A delayed higher-term response must immediately invalidate leadership.
        candidate.record_vote_response("b",{first_term+1,false});
        require(candidate.role()==RaftRole::Follower&&candidate.current_term()==first_term+1,
                "higher-term vote response must durably step down a leader");
        require(!metadata.state().voted_for,
                "higher-term response must clear the previous durable self-vote");

        // The old successful response arrives after the higher-term response.
        candidate.record_vote_response("b",{first_term,true});
        candidate.record_vote_response("c",{first_term,true});
        require(candidate.role()==RaftRole::Follower&&candidate.current_term()==first_term+1,
                "late lower-term vote responses must not revive an obsolete candidacy");

        const auto next_term=candidate.begin_election();
        require(next_term==first_term+2&&candidate.role()==RaftRole::Candidate,
                "new election must start above the highest observed response term");
        candidate.record_vote_response("c",{next_term,true});
        candidate.record_vote_response("b",{next_term,true});
        candidate.record_vote_response("c",{next_term,true});
        require(candidate.role()==RaftRole::Leader,
                "reordered and duplicate current-term votes must elect exactly one leader");
    }

    const auto append_dir=root/"raft-stale-term-append";
    std::filesystem::create_directories(append_dir);
    {
        RaftMetadataStore metadata(append_dir/"metadata.bin");
        RaftLog log(append_dir/"raft.log");
        RaftCommitIndexStore commit(append_dir/"commit.bin");
        AppendEntriesHandler append(metadata,log,commit);

        const auto newer=append.handle({7,"b",0,0,{{7,"SET winner newer-term"}},0});
        require(newer.success&&metadata.state().current_term==7&&
                log.last_index()==1&&log.term_at(1)==7,
                "newer leader must replace the uncommitted suffix with its current-term entry");

        const auto stale=append.handle({6,"c",0,0,{{6,"SET winner stale-term"}},0});
        require(!stale.success&&stale.term==7&&metadata.state().current_term==7,
                "delayed lower-term AppendEntries must be rejected after a newer term is observed");
        require(log.last_index()==1&&log.term_at(1)==7&&
                log.entries_from(1).front().command=="SET winner newer-term",
                "stale AppendEntries must not overwrite a newer leader's uncommitted suffix");
    }
}

void test_raft_reordered_append_entries_preserves_committed_suffix(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto follower_port=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    TestRaftRuntimeNode follower(root/"reordered-follower","n3",{"n1","n2"},
        {{"n1",endpoint(unused_port())},{"n2",endpoint(unused_port())}},follower_port);
    follower.runtime.start();
    ReorderingRaftProxy proxy(follower.runtime.listen_port());
    const RaftEndpoint routed=endpoint(proxy.port());
    const std::vector<RaftLogEntry> first_batch{{1,"SET reordered-key first"}};
    const std::vector<RaftLogEntry> second_batch{
        {1,"SET reordered-key first"},{1,"SET reordered-key second"}};
    // The isolated test follower may advance its term while waiting for RPCs.
    // Use a term safely above its local election term so both reordered messages
    // represent the same current leader rather than stale traffic.
    const auto rpc_term=follower.node.current_term()+100;
    AppendEntriesRequest older{rpc_term,"n1",0,0,first_batch,0};
    AppendEntriesRequest newer{rpc_term,"n1",0,0,second_batch,2};
    std::optional<AppendEntriesResponse> older_response,newer_response;
    std::string older_error,newer_error;
    std::thread older_sender([&]{
        try{older_response=send_append_entries(routed,older,std::chrono::seconds(20));}catch(const std::exception& e){older_error=e.what();}catch(...){older_error="unknown older RPC failure";}
    });
    require(proxy.wait_for_first_request(std::chrono::seconds(8)),
            "reordering proxy must capture the first complete RPC before accepting the second");
    std::thread newer_sender([&]{
        try{newer_response=send_append_entries(routed,newer,std::chrono::seconds(8));}catch(const std::exception& e){newer_error=e.what();}catch(...){newer_error="unknown newer RPC failure";}
    });
    older_sender.join();newer_sender.join();
    require(proxy.reordered(),"proxy must deliberately forward the newer complete RPC first");
    if(!older_error.empty()||!newer_error.empty()) {
        std::cerr<<"reordered RPC errors: older="<<older_error<<" newer="<<newer_error<<"\\n";
        throw std::runtime_error("both reordered AppendEntries RPCs must receive valid responses");
    }
    require(older_response&&older_response->success&&newer_response&&newer_response->success,
            "follower must accept the newer batch followed by its older matching prefix");
    require(follower.log.last_index()==2,
            "late older AppendEntries must not truncate a matching committed suffix");
    require(follower.runtime.last_applied()==2&&
            follower.engine.get("reordered-key")=="second",
            "out-of-order AppendEntries delivery must preserve committed state-machine order");
    proxy.stop();
    follower.runtime.stop();
}

void test_raft_leader_isolation_forced_reelection_and_recovery(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port(),blackhole=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    TestRaftRuntimeNode n1(root/"leader-isolation-n1","n1",{"n2","n3"},
        {{"n2",endpoint(p2)},{"n3",endpoint(p3)}},p1);
    TestRaftRuntimeNode n2(root/"leader-isolation-n2","n2",{"n1","n3"},
        {{"n1",endpoint(p1)},{"n3",endpoint(p3)}},p2);
    TestRaftRuntimeNode n3(root/"leader-isolation-n3","n3",{"n1","n2"},
        {{"n1",endpoint(p1)},{"n2",endpoint(p2)}},p3);
    n1.runtime.start();n2.runtime.start();n3.runtime.start();
    const auto id=[&](TestRaftRuntimeNode* node) {
        return node->runtime.listen_port()==p1?std::string("n1"):
               node->runtime.listen_port()==p2?std::string("n2"):std::string("n3");
    };
    const auto port_for=[&](const std::string& peer) {
        return peer=="n1"?p1:(peer=="n2"?p2:p3);
    };
    const auto count_leaders=[&] {
        return static_cast<int>(n1.runtime.is_leader())+
               static_cast<int>(n2.runtime.is_leader())+
               static_cast<int>(n3.runtime.is_leader());
    };
    const auto election_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(std::chrono::steady_clock::now()<election_deadline&&count_leaders()!=1)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(count_leaders()==1,"leader isolation cluster must elect exactly one initial leader");
    TestRaftRuntimeNode* old_leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
    std::vector<TestRaftRuntimeNode*> followers;
    for(auto* node:{&n1,&n2,&n3})if(node!=old_leader)followers.push_back(node);
    require(followers.size()==2,"leader isolation test must identify two followers");
    const auto old_id=id(old_leader);
    require(shardkv::execute_command(old_leader->runtime,old_leader->engine,
            shardkv::parse_command("SET before-leader-isolation durable"))=="OK",
            "old leader must commit a baseline before isolation");

    // Cut both directions between the old leader and both followers. The two
    // followers remain connected, so they retain a voting majority.
    old_leader->runtime.register_peer_endpoints(std::vector<RaftPeerConfig>{
        RaftPeerConfig{id(followers[0]),endpoint(blackhole)},
        RaftPeerConfig{id(followers[1]),endpoint(blackhole)}});
    for(auto* follower:followers)
        follower->runtime.register_peer_endpoints(std::vector<RaftPeerConfig>{RaftPeerConfig{old_id,endpoint(blackhole)}});
    const auto reelection_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
    TestRaftRuntimeNode* replacement=nullptr;
    while(std::chrono::steady_clock::now()<reelection_deadline) {
        const int follower_leaders=static_cast<int>(followers[0]->runtime.is_leader())+
                                   static_cast<int>(followers[1]->runtime.is_leader());
        if(follower_leaders==1) {
            replacement=followers[0]->runtime.is_leader()?followers[0]:followers[1];
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    require(replacement!=nullptr,
            "connected follower majority must force a new election and isolate old leader must step down");
    // Raft leaders do not necessarily demote solely because quorum is lost;
    // the isolated node must nevertheless be unable to commit without quorum.
    bool isolated_proposal_rejected=false;
    try {
        (void)old_leader->runtime.propose("SET isolated-leader stale",std::chrono::milliseconds(750));
    } catch(const std::exception&) { isolated_proposal_rejected=true; }
    require(isolated_proposal_rejected,
            "isolated old leader must reject or time out proposals without a voting quorum");
    require(!old_leader->engine.get("isolated-leader").has_value(),
            "isolated old leader must not apply an uncommitted proposal");
    require(shardkv::execute_command(replacement->runtime,replacement->engine,
            shardkv::parse_command("SET during-leader-isolation majority"))=="OK",
            "replacement leader must commit writes with the connected voter majority");
    require(!old_leader->engine.get("during-leader-isolation").has_value(),
            "isolated old leader must not apply writes committed by the new majority");

    // Heal every peer path. The higher-term leader must demote the old leader,
    // and the old leader must replay the committed suffix without divergence.
    for(auto* node:{&n1,&n2,&n3}) {
        std::vector<RaftPeerConfig> peers;
        for(const std::string peer:{"n1","n2","n3"})
            if(peer!=id(node))peers.push_back({peer,endpoint(port_for(peer))});
        node->runtime.register_peer_endpoints(std::move(peers));
    }
    const auto recovery_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(12);
    while(std::chrono::steady_clock::now()<recovery_deadline) {
        if(old_leader->engine.get("during-leader-isolation")=="majority"&&
           n1.engine.get("during-leader-isolation")=="majority"&&
           n2.engine.get("during-leader-isolation")=="majority"&&
           n3.engine.get("during-leader-isolation")=="majority"&&count_leaders()==1)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    require(old_leader->engine.get("during-leader-isolation")=="majority",
            "healed former leader must catch up the majority-committed suffix");
    require(n1.engine.get("during-leader-isolation")=="majority"&&
            n2.engine.get("during-leader-isolation")=="majority"&&
            n3.engine.get("during-leader-isolation")=="majority",
            "all replicas must converge after leader isolation is healed");
    require(count_leaders()==1,
            "cluster must have exactly one leader after healing and term convergence");
    require(!old_leader->runtime.is_leader(),
            "former isolated leader must step down after learning the higher term during healing");
    require(old_leader->engine.get("before-leader-isolation")=="durable",
            "leader recovery must preserve previously committed state");
    n1.runtime.stop();n2.runtime.stop();n3.runtime.stop();
}

void test_live_joint_membership_replacement_and_restart(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    const std::vector<std::filesystem::path> dirs{
        root/"membership-live-n1",root/"membership-live-n2",root/"membership-live-n3"};
    std::string leader_id,retained_id,removed_id;
    {
        TestRaftRuntimeNode n1(dirs[0],"n1",{"n2","n3"},{{"n2",endpoint(p2)},{"n3",endpoint(p3)}},p1);
        TestRaftRuntimeNode n2(dirs[1],"n2",{"n1","n3"},{{"n1",endpoint(p1)},{"n3",endpoint(p3)}},p2);
        TestRaftRuntimeNode n3(dirs[2],"n3",{"n1","n2"},{{"n1",endpoint(p1)},{"n2",endpoint(p2)}},p3);
        n1.runtime.start(); n2.runtime.start(); n3.runtime.start();
        const auto election_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
        while(std::chrono::steady_clock::now()<election_deadline &&
              static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
              static_cast<int>(n3.runtime.is_leader())!=1)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        require(static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
                static_cast<int>(n3.runtime.is_leader())==1,
                "membership integration cluster must elect one leader");
        TestRaftRuntimeNode* leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
        TestRaftRuntimeNode* followers[2]; std::size_t count=0;
        for(auto* node:{&n1,&n2,&n3}) if(node!=leader) followers[count++]=node;
        auto* retained=followers[0];
        auto* removed=followers[1];
        leader_id=leader==&n1?"n1":(leader==&n2?"n2":"n3");
        retained_id=retained==&n1?"n1":(retained==&n2?"n2":"n3");
        removed_id=removed==&n1?"n1":(removed==&n2?"n2":"n3");
        const auto retained_port=retained==&n1?p1:(retained==&n2?p2:p3);
        leader->runtime.change_configuration(
            {leader_id,retained_id},{{retained_id,endpoint(retained_port)}},
            std::chrono::seconds(12));
        const auto convergence_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(6);
        const std::set<std::string> expected{leader_id,retained_id};
        while(std::chrono::steady_clock::now()<convergence_deadline) {
            const auto leader_config=leader->configurations.configuration();
            const auto retained_config=retained->configurations.configuration();
            if(leader_config.phase()==RaftConfiguration::Phase::Stable&&leader_config.members()==expected&&
               retained_config.phase()==RaftConfiguration::Phase::Stable&&retained_config.members()==expected) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        for(auto* node:{leader,retained}) {
            const auto config=node->configurations.configuration();
            require(config.phase()==RaftConfiguration::Phase::Stable&&config.members()==expected,
                    "both surviving replicas must apply the finalized replacement voter set");
        }
        bool removed_vote_rejected=false;
        try { (void)leader->node.handle_request_vote(
            {leader->node.current_term()+1,removed_id,removed->log.last_index(),removed->log.last_term()}); }
        catch(const std::invalid_argument&) { removed_vote_rejected=true; }
        require(removed_vote_rejected,
                "active voters must reject RequestVote from a removed node even if it has stale membership");
        bool removed_leader_rejected=false;
        try { (void)leader->node.handle_append_entries(
            {leader->node.current_term()+1,removed_id,0,0,{},0}); }
        catch(const std::invalid_argument&) { removed_leader_rejected=true; }
        require(removed_leader_rejected,
                "active voters must reject AppendEntries from a removed node");
        n1.runtime.stop(); n2.runtime.stop(); n3.runtime.stop();
    }
    {
        const auto removed_dir=dirs[removed_id=="n1"?0:(removed_id=="n2"?1:2)];
        RaftMetadataStore removed_metadata(removed_dir/"metadata.bin");
        RaftLog removed_log(removed_dir/"raft.log");
        RaftCommitIndexStore removed_commit(removed_dir/"commit.bin");
        RaftConfigurationStore removed_configuration(removed_dir/"configuration.bin");
        AppendEntriesHandler removed_append(removed_metadata,removed_log,removed_commit);
        std::vector<std::string> restarted_peers{"n1","n2","n3"};
        std::erase(restarted_peers,removed_id);
        RaftNode restarted(removed_id,restarted_peers,removed_metadata,removed_log,
                           removed_append,removed_configuration);
        const auto term=restarted.is_voter()?restarted.begin_election():removed_metadata.state().current_term+1;
        for(const auto& active_id:{leader_id,retained_id}) {
            const auto active_dir=dirs[active_id=="n1"?0:(active_id=="n2"?1:2)];
            RaftMetadataStore metadata(active_dir/"metadata.bin");
            RaftLog log(active_dir/"raft.log");
            RaftCommitIndexStore commit(active_dir/"commit.bin");
            RaftConfigurationStore configurations(active_dir/"configuration.bin");
            AppendEntriesHandler append(metadata,log,commit);
            std::vector<std::string> active_peers{"n1","n2","n3"};
            std::erase(active_peers,active_id);
            RaftNode active(active_id,active_peers,metadata,log,append,configurations);
            bool vote_rejected=false;
            try { (void)active.handle_request_vote({term,removed_id,removed_log.last_index(),removed_log.last_term()}); }
            catch(const std::invalid_argument&) { vote_rejected=true; }
            require(vote_rejected,
                    "after restart, a removed node must not obtain votes from the active configuration");
            bool append_rejected=false;
            try { (void)active.handle_append_entries({term,removed_id,0,0,{},0}); }
            catch(const std::invalid_argument&) { append_rejected=true; }
            require(append_rejected,
                    "after restart, a removed node must not act as leader for the active configuration");
        }
    }
}

void test_joint_configuration_leader_failover_and_resume(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    const std::vector<std::filesystem::path> dirs{
        root/"joint-failover-n1",root/"joint-failover-n2",root/"joint-failover-n3"};
    RaftConfiguration joint({"n1","n2","n3"});
    joint.begin_joint({"n2","n3"});
    const auto encoded=RaftConfigurationLogEntry::encode(joint);
    // Simulate a crash after the joint entry was committed and applied,
    // before the previous leader could append the stable successor.
    for(const auto& dir:dirs) {
        std::filesystem::create_directories(dir);
        RaftConfigurationStore configurations(dir/"configuration.bin");
        configurations.persist(RaftConfiguration({"n1","n2","n3"}));
        RaftLog log(dir/"raft.log");
        log.replace_suffix(1,{{1,encoded}});
        RaftCommitIndexStore commit(dir/"commit.bin");
        commit.persist(1);
        RaftCommitIndexStore applied(dir/"applied.bin");
        shardkv::Engine engine(dir/"engine");
        RaftStateMachine machine(engine,applied,configurations);
        require(machine.apply_committed(log,1)==1,
                "joint configuration must be durable before failover recovery starts");
    }
    {
        // The old leader n1 is unavailable. The two new voters must elect
        // a leader under dual-majority rules and finish the same transition.
        TestRaftRuntimeNode n2(dirs[1],"n2",{"n1","n3"},
            {{"n1",endpoint(p1)},{"n3",endpoint(p3)}},p2);
        TestRaftRuntimeNode n3(dirs[2],"n3",{"n1","n2"},
            {{"n1",endpoint(p1)},{"n2",endpoint(p2)}},p3);
        n2.runtime.start(); n3.runtime.start();
        const auto election_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
        while(std::chrono::steady_clock::now()<election_deadline &&
              n2.runtime.is_leader()==n3.runtime.is_leader())
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        require(n2.runtime.is_leader()!=n3.runtime.is_leader(),
                "remaining joint voters must elect exactly one replacement leader");
        auto* leader=n2.runtime.is_leader()?&n2:&n3;
        const auto leader_id=leader==&n2?std::string("n2"):std::string("n3");
        const auto other_id=leader==&n2?std::string("n3"):std::string("n2");
        const auto other_port=leader==&n2?p3:p2;
        leader->runtime.change_configuration(
            {"n2","n3"},{{other_id,endpoint(other_port)}},std::chrono::seconds(10));
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
        const std::set<std::string> expected{"n2","n3"};
        while(std::chrono::steady_clock::now()<deadline &&
              (n2.configurations.configuration().phase()!=RaftConfiguration::Phase::Stable||
               n3.configurations.configuration().phase()!=RaftConfiguration::Phase::Stable))
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        require(n2.configurations.configuration().phase()==RaftConfiguration::Phase::Stable&&
                n2.configurations.configuration().members()==expected&&
                n3.configurations.configuration().phase()==RaftConfiguration::Phase::Stable&&
                n3.configurations.configuration().members()==expected,
                "replacement leader must finalize and replicate the stable configuration after failover");
        n2.runtime.stop(); n3.runtime.stop();
        (void)leader_id;
    }
}

void test_live_non_voter_bootstrap_and_voter_addition(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port(),p4=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    const auto d1=root/"membership-add-n1",d2=root/"membership-add-n2";
    const auto d3=root/"membership-add-n3",d4=root/"membership-add-n4";
    {
        RaftConfigurationStore bootstrap(d4/"configuration.bin");
        bootstrap.persist(RaftConfiguration({"n1","n2","n3"}));
    }
    TestRaftRuntimeNode n1(d1,"n1",{"n2","n3"},
        {{"n2",endpoint(p2)},{"n3",endpoint(p3)},{"n4",endpoint(p4)}},p1);
    TestRaftRuntimeNode n2(d2,"n2",{"n1","n3"},
        {{"n1",endpoint(p1)},{"n3",endpoint(p3)},{"n4",endpoint(p4)}},p2);
    TestRaftRuntimeNode n3(d3,"n3",{"n1","n2"},
        {{"n1",endpoint(p1)},{"n2",endpoint(p2)},{"n4",endpoint(p4)}},p3);
    TestRaftRuntimeNode n4(d4,"n4",{"n1","n2","n3"},
        {{"n1",endpoint(p1)},{"n2",endpoint(p2)},{"n3",endpoint(p3)}},p4);
    require(!n4.node.is_voter(),
            "a bootstrapped prospective node must not campaign before membership commits");
    n1.runtime.start(); n2.runtime.start(); n3.runtime.start(); n4.runtime.start();
    const auto election_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(std::chrono::steady_clock::now()<election_deadline &&
          static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
          static_cast<int>(n3.runtime.is_leader())!=1)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
            static_cast<int>(n3.runtime.is_leader())==1,
            "original voters must elect a leader while the prospective node remains a non-voter");
    TestRaftRuntimeNode* leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
    require(shardkv::execute_command(leader->runtime,leader->engine,
            shardkv::parse_command("SET before-join durable"))=="OK",
            "leader must commit data before adding the prospective voter");
    leader->runtime.register_learner({"n4", endpoint(p4)});
    require(!leader->progress.has_quorum({"n4"}),
            "a learner acknowledgement must never satisfy the voter quorum");
    bool early_promotion_rejected = false;
    try { leader->runtime.promote_learner("n4", std::chrono::seconds(2)); }
    catch (const std::logic_error&) { early_promotion_rejected = true; }
    require(early_promotion_rejected,
            "a learner behind the committed log must not be promoted");
    const auto catchup_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    while (std::chrono::steady_clock::now() < catchup_deadline &&
           leader->runtime.learner_match_index("n4") < leader->runtime.commit_index())
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(leader->runtime.learner_match_index("n4") >= leader->runtime.commit_index(),
            "learner must replicate all committed entries before promotion");
    require(n4.engine.get("before-join") == "durable",
            "learner must apply replicated committed data before promotion");
    leader->runtime.promote_learner("n4", std::chrono::seconds(12));
    const auto convergence_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    const std::set<std::string> expected{"n1","n2","n3","n4"};
    while(std::chrono::steady_clock::now()<convergence_deadline) {
        if(n1.configurations.configuration().phase()==RaftConfiguration::Phase::Stable&&
           n2.configurations.configuration().phase()==RaftConfiguration::Phase::Stable&&
           n3.configurations.configuration().phase()==RaftConfiguration::Phase::Stable&&
           n4.configurations.configuration().phase()==RaftConfiguration::Phase::Stable&&
           n4.engine.get("before-join")=="durable") break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    for(auto* node:{&n1,&n2,&n3,&n4}) {
        const auto config=node->configurations.configuration();
        require(config.phase()==RaftConfiguration::Phase::Stable&&config.members()==expected,
                "all four nodes must converge on the finalized voter configuration");
    }
    require(n4.engine.get("before-join")=="durable",
            "new voter must catch up pre-existing committed data before test completion");
    require(shardkv::execute_command(leader->runtime,leader->engine,
            shardkv::parse_command("SET after-join replicated"))=="OK",
            "newly added voter must participate in subsequent quorum writes");
    const auto apply_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(6);
    while(std::chrono::steady_clock::now()<apply_deadline&&
          n4.engine.get("after-join")!="replicated")
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(n4.engine.get("after-join")=="replicated",
            "new voter must apply writes committed after promotion");
    n1.runtime.stop(); n2.runtime.stop(); n3.runtime.stop(); n4.runtime.stop();
}

void test_raft_durable_learner_restart_recovery(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port(),p4=unused_port();
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    const auto d1=root/"learner-restart-n1",d2=root/"learner-restart-n2",d3=root/"learner-restart-n3";
    {
        TestRaftRuntimeNode n1(d1,"n1",{"n2","n3"},
            {{"n2",endpoint(p2)},{"n3",endpoint(p3)},{"n4",endpoint(p4)}},p1,1);
        TestRaftRuntimeNode n2(d2,"n2",{"n1","n3"},
            {{"n1",endpoint(p1)},{"n3",endpoint(p3)},{"n4",endpoint(p4)}},p2,1);
        TestRaftRuntimeNode n3(d3,"n3",{"n1","n2"},
            {{"n1",endpoint(p1)},{"n2",endpoint(p2)},{"n4",endpoint(p4)}},p3,1);
        n1.runtime.start();n2.runtime.start();n3.runtime.start();
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
        while(std::chrono::steady_clock::now()<deadline&&
              static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
              static_cast<int>(n3.runtime.is_leader())!=1)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        require(static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
                static_cast<int>(n3.runtime.is_leader())==1,
                "learner persistence cluster must elect one leader");
        auto* leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
        leader->runtime.register_learner({"n4",endpoint(p4)});
        const auto applied_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(6);
        while(std::chrono::steady_clock::now()<applied_deadline&&
              (!n1.configurations.configuration().learners().contains("n4")||
               !n2.configurations.configuration().learners().contains("n4")||
               !n3.configurations.configuration().learners().contains("n4")))
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        for(auto* node:{&n1,&n2,&n3})
            require(node->configurations.configuration().learners().contains("n4"),
                    "learner registration must be applied by every voter before restart");
        require(static_cast<bool>(n1.snapshots.load())||static_cast<bool>(n2.snapshots.load())||
                static_cast<bool>(n3.snapshots.load()),
                "a leader snapshot must capture the committed learner registry");
        n1.runtime.stop();n2.runtime.stop();n3.runtime.stop();
    }
    {
        TestRaftRuntimeNode n1(d1,"n1",{"n2","n3"},
            {{"n2",endpoint(p2)},{"n3",endpoint(p3)}},p1);
        TestRaftRuntimeNode n2(d2,"n2",{"n1","n3"},
            {{"n1",endpoint(p1)},{"n3",endpoint(p3)}},p2);
        TestRaftRuntimeNode n3(d3,"n3",{"n1","n2"},
            {{"n1",endpoint(p1)},{"n2",endpoint(p2)}},p3);
        for(auto* node:{&n1,&n2,&n3}) {
            const auto learners=node->configurations.configuration().learners();
            const auto learner=learners.find("n4");
            require(learner!=learners.end()&&learner->second.first=="127.0.0.1"&&
                    learner->second.second==p4,
                    "restarted replicas must recover the durable learner endpoint");
        }
        n1.runtime.start();n2.runtime.start();n3.runtime.start();
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
        while(std::chrono::steady_clock::now()<deadline&&
              static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
              static_cast<int>(n3.runtime.is_leader())!=1)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        require(static_cast<int>(n1.runtime.is_leader())+static_cast<int>(n2.runtime.is_leader())+
                static_cast<int>(n3.runtime.is_leader())==1,
                "restarted voter cluster must elect one leader");
        auto* leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
        require(leader->runtime.learner_match_index("n4")==0,
                "new leader must recreate learner replication progress after restart");
        require(!leader->progress.has_quorum({"n4"}),
                "recovered learner must remain excluded from the voter quorum");
        n1.runtime.stop();n2.runtime.stop();n3.runtime.stop();
    }
}

void test_raft_joint_configuration() {
    using shardkv::replication::RaftConfiguration;
    RaftConfiguration config({"a", "b", "c"});
    require(config.phase() == RaftConfiguration::Phase::Stable &&
            config.quorum_size() == 2,
            "stable Raft configuration must require a simple majority");
    require(config.has_quorum({"a", "c"}) && !config.has_quorum({"a"}),
            "stable quorum must count only configured voters");

    config.begin_joint({"b", "c", "d", "e"});
    require(config.phase() == RaftConfiguration::Phase::Joint &&
            config.members() == std::set<std::string>({"a", "b", "c", "d", "e"}),
            "joint membership must expose the union of old and new voters");
    require(!config.has_quorum({"a", "b", "c"}),
            "old majority alone must not satisfy a joint quorum");
    require(!config.has_quorum({"c", "d", "e"}),
            "new majority alone must not satisfy a joint quorum");
    require(config.has_quorum({"a", "b", "c", "d"}),
            "joint quorum must require and accept both majorities");
    require(config.quorum_size() == 5,
            "joint quorum count must sum old and new majority requirements");

    bool nested_rejected = false;
    try { config.begin_joint({"x", "y", "z"}); }
    catch (const std::logic_error&) { nested_rejected = true; }
    require(nested_rejected, "a second joint transition must be rejected");

    config.finalize();
    require(config.phase() == RaftConfiguration::Phase::Stable &&
            config.members() == std::set<std::string>({"b", "c", "d", "e"}) &&
            config.quorum_size() == 3,
            "finalizing joint consensus must activate only the new voter set");
    require(!config.contains("a") && config.contains("e"),
            "removed voters must leave membership after finalization");

    bool empty_rejected = false;
    try { config.begin_joint({}); }
    catch (const std::invalid_argument&) { empty_rejected = true; }
    require(empty_rejected, "empty next configurations must be rejected");
}



void test_joint_consensus_commit_quorum(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    RaftLog log(root/"joint-quorum.log");
    RaftCommitIndexStore commit(root/"joint-quorum.commit");
    RaftReplicationProgress progress("a",{"b","c","d"},log,commit);
    progress.become_leader(1);
    log.replace_suffix(1,{{1,"SET quorum value"}});
    RaftConfiguration joint({"a","b","c"});
    joint.begin_joint({"b","c","d"});
    progress.set_configuration(joint);
    require(progress.has_quorum({"b","c"}),
            "linearizable-read quorum must accept overlapping old/new majorities");
    require(!progress.has_quorum({"a","b"}),
            "linearizable-read quorum must reject an old-only majority");

    progress.record_success("b",1);
    progress.record_success("c",0);
    progress.record_success("d",0);
    require(progress.advance_commit()==0,
            "old configuration majority alone must not commit a joint-consensus entry");

    progress.record_success("c",1);
    progress.record_success("d",1);
    require(progress.advance_commit()==1,
            "entry must commit after both old and new configurations acknowledge it");

    RaftConfiguration next({"b","c","d"});
    bool removed_leader_rejected=false;
    try { progress.set_configuration(next); }
    catch(const std::invalid_argument&) { removed_leader_rejected=true; }
    require(removed_leader_rejected,
            "a leader removed by final configuration must not continue using its progress tracker");
}

void test_non_voter_bootstrap_does_not_vote(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"raft-non-voter";
    RaftMetadataStore metadata(dir/"metadata.bin");
    RaftLog log(dir/"log.bin");
    RaftCommitIndexStore commit(dir/"commit.bin");
    RaftConfigurationStore configurations(dir/"configuration.bin");
    configurations.persist(RaftConfiguration({"a","b","c"}));
    AppendEntriesHandler append(metadata,log,commit);
    RaftNode learner("d",{"a","b","c"},metadata,log,append,configurations);
    const auto response=learner.handle_request_vote({1,"a",0,0});
    require(!response.vote_granted&&metadata.state().current_term==1&&
            !metadata.state().voted_for,
            "a bootstrapped non-voter must observe higher terms without granting votes");
    auto joint=RaftConfiguration({"a","b","c"});
    joint.begin_joint({"a","c","d"});
    learner.set_configuration(joint);
    const auto promoted=learner.handle_request_vote({2,"a",0,0});
    require(promoted.vote_granted&&metadata.state().voted_for==std::optional<std::string>("a"),
            "a node must become eligible to vote after the committed joint configuration includes it");
}
void test_raft_joint_election_quorum(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"raft-joint-election";
    RaftMetadataStore metadata(dir/"metadata.bin");
    RaftLog log(dir/"log.bin");
    RaftCommitIndexStore commit(dir/"commit.bin");
    AppendEntriesHandler append(metadata,log,commit);
    RaftNode node("a",{"b","c"},metadata,log,append);
    RaftConfiguration joint({"a","b","c"});
    joint.begin_joint({"b","c","d","e"});
    node.set_configuration(joint);
    require(node.quorum_size()==5,"joint election quorum must expose both majority requirements");
    const auto term=node.begin_election();
    node.record_vote_response("b",{term,true});
    node.record_vote_response("c",{term,true});
    require(node.role()==RaftRole::Candidate,
            "old configuration majority alone must not elect a leader during joint consensus");
    node.record_vote_response("d",{term,true});
    require(node.role()==RaftRole::Leader,
            "joint election must succeed after both old and new voter majorities respond");
    RaftConfiguration finalized({"b","c","d","e"});
    node.set_configuration(finalized);
    require(node.role()==RaftRole::Follower && !node.is_voter(),
            "a leader removed by the finalized configuration must step down and lose voter status");
    bool non_voter_election_rejected=false;
    try { (void)node.begin_election(); }
    catch(const std::logic_error&) { non_voter_election_rejected=true; }
    require(non_voter_election_rejected,
            "a removed voter must not start another election");
    bool removed_candidate_rejected=false;
    try { (void)node.handle_request_vote({term+1,"a",0,0}); }
    catch(const std::invalid_argument&) { removed_candidate_rejected=true; }
    require(removed_candidate_rejected,
            "removed voters must not receive votes after final configuration");
}

void test_follower_activates_configuration_on_append_entries(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"follower-config-activation";
    shardkv::Engine engine(dir/"engine");
    RaftMetadataStore metadata(dir/"metadata.bin");
    RaftLog log(dir/"raft.log");
    RaftCommitIndexStore commit(dir/"commit.bin"),applied(dir/"applied.bin");
    RaftConfigurationStore configurations(dir/"configuration.bin");
    configurations.persist(RaftConfiguration({"a","b","c"}));
    RaftStateMachine machine(engine,applied,configurations);
    AppendEntriesHandler append(metadata,log,commit,machine);
    RaftNode node("a",{"b","c"},metadata,log,append,configurations);
    RaftConfiguration joint({"a","b","c"});
    joint.begin_joint({"a","c","d"});
    const auto response=node.handle_append_entries(
        {1,"b",0,0,{{1,RaftConfigurationLogEntry::encode(joint)}},1});
    require(response.success&&node.is_configured_peer("d")&&node.is_configured_peer("b")&&
            node.is_voter()&&configurations.configuration().phase()==RaftConfiguration::Phase::Joint,
            "follower must activate newly committed joint membership before acknowledging AppendEntries");
}
void test_runtime_activates_committed_configuration(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    const auto b_port=unused_port(),c_port=unused_port(),d_port=unused_port();
    TestRaftRuntimeNode node(root/"raft-runtime-commit-config","a",{"b","c"},
        {{"b",endpoint(b_port)},{"c",endpoint(c_port)}},unused_port());
    RaftConfiguration joint({"a","b","c"});
    joint.begin_joint({"a","c","d"});
    bool direct_configuration_proposal_rejected=false;
    try { (void)node.runtime.propose(RaftConfigurationLogEntry::encode(joint)); }
    catch(const std::invalid_argument&) { direct_configuration_proposal_rejected=true; }
    require(direct_configuration_proposal_rejected,
            "ordinary proposals must not bypass the joint-consensus membership workflow");
    node.log.replace_suffix(1,{{1,RaftConfigurationLogEntry::encode(joint)}});
    require(node.machine.apply_committed(node.log,1)==1,
            "committed joint configuration must apply to durable configuration store");
    node.runtime.register_peer_endpoints({{"d",endpoint(d_port)}});
    require(node.node.is_configured_peer("d")&&node.node.is_configured_peer("b")&&
            node.runtime.peer_count()==3,
            "runtime must activate committed joint membership when the new endpoint is registered");
    require(node.progress.quorum_size()==4,
            "runtime replication progress must adopt the joint dual-majority quorum");
}
void test_raft_runtime_endpoint_reconfiguration(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto p1=unused_port(),p2=unused_port(),p3=unused_port();
    const auto endpoint=[](std::uint16_t p){return RaftEndpoint{"127.0.0.1",p};};
    TestRaftRuntimeNode node(root/"raft-reconfigure","a",{"b","c"},
        {{"b",endpoint(p2)},{"c",endpoint(p3)}},p1);
    RaftConfiguration joint({"a","b","c"});
    joint.begin_joint({"a","c","d"});
    node.configurations.persist(joint);
    node.runtime.apply_committed_configuration(joint,{{"b",endpoint(p2)},{"c",endpoint(p3)},{"d",endpoint(unused_port())}});
    require(node.runtime.peer_count()==3&&node.node.is_configured_peer("d"),
            "runtime must install endpoints for the complete joint voter union");
    require(!node.node.is_configured_peer("e"),
            "runtime must not retain endpoints outside the active voter union");
    RaftConfiguration finalized({"a","c","d"});
    node.configurations.persist(finalized);
    node.runtime.apply_committed_configuration(finalized,{{"c",endpoint(p3)},{"d",endpoint(unused_port())}});
    require(node.runtime.peer_count()==2&&!node.node.is_configured_peer("b")&&node.node.is_configured_peer("d"),
            "runtime must drop removed voter endpoints after finalization");
}

void test_raft_configuration_durability(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto path=root/"raft-configuration.bin";
    {
        RaftConfiguration initial({"node-a","node-b","node-c"});
        RaftConfigurationStore store(path);
        store.persist(initial);
    }
    {
        RaftConfigurationStore recovered(path);
        const auto stable=recovered.configuration();
        require(stable.phase()==RaftConfiguration::Phase::Stable &&
                stable.members()==std::set<std::string>({"node-a","node-b","node-c"}),
                "stable Raft configuration must recover after restart");
        auto joint=stable;
        joint.begin_joint({"node-b","node-c","node-d"});
        recovered.persist(joint);
    }
    {
        RaftConfigurationStore recovered(path);
        const auto joint=recovered.configuration();
        require(joint.phase()==RaftConfiguration::Phase::Joint &&
                joint.has_quorum({"node-a","node-b","node-c","node-d"}),
                "joint Raft configuration and dual-majority rule must survive restart");
    }
    {
        std::fstream file(path,std::ios::binary|std::ios::in|std::ios::out);
        file.seekp(8);char byte=0x7f;file.write(&byte,1);
    }
    bool corruption_rejected=false;
    try { RaftConfigurationStore corrupt(path); }
    catch(const std::runtime_error&) { corruption_rejected=true; }
    require(corruption_rejected,"corrupt durable Raft configuration must be rejected");
}
void test_replay_committed_configuration_after_restart(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"committed-config-replay";
    std::filesystem::create_directories(dir);
    {
        RaftConfigurationStore configurations(dir/"configuration.bin");
        configurations.persist(RaftConfiguration({"a","b","c"}));
        RaftLog log(dir/"raft.log");
        RaftConfiguration joint({"a","b","c"});
        joint.begin_joint({"a","c","d"});
        log.replace_suffix(1,{{1,RaftConfigurationLogEntry::encode(joint)},
                              {1,"SET replayed-key replayed-value"}});
        RaftCommitIndexStore commit(dir/"commit.bin");
        commit.persist(2);
        // Simulate a crash after commit-index fsync but before state-machine apply.
    }
    {
        shardkv::Engine engine(dir/"engine");
        RaftCommitIndexStore applied(dir/"applied.bin");
        RaftCommitIndexStore commit(dir/"commit.bin");
        RaftConfigurationStore configurations(dir/"configuration.bin");
        RaftLog log(dir/"raft.log");
        RaftStateMachine machine(engine,applied,configurations);
        require(machine.apply_committed(log,commit.value())==2,
                "startup recovery must replay committed but unapplied log entries");
        require(configurations.configuration().phase()==RaftConfiguration::Phase::Joint&&
                configurations.configuration().contains("d"),
                "restart replay must recover committed voter membership before elections");
        require(engine.get("replayed-key")==std::optional<std::string>("replayed-value"),
                "restart replay must apply committed KV entries after configuration entries");
    }
}
void test_snapshot_restores_voter_configuration(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto source=root/"snapshot-config-source";
    const auto destination=root/"snapshot-config-destination";
    std::filesystem::create_directories(source);
    std::filesystem::create_directories(destination);
    RaftSnapshot snapshot;
    {
        shardkv::Engine engine(source/"engine");
        RaftCommitIndexStore applied(source/"applied.bin");
        RaftConfigurationStore configurations(source/"configuration.bin");
        RaftLog log(source/"raft.log");
        RaftStateMachine machine(engine,applied,configurations);
        RaftConfiguration stable({"a","b","c"});
        configurations.persist(stable);
        auto joint=stable;
        joint.begin_joint({"a","c","d"});
        log.replace_suffix(1,{{1,RaftConfigurationLogEntry::encode(joint)},
                              {1,"SET snapshot-key snapshot-value"}});
        require(machine.apply_committed(log,2)==2,
                "source node must apply voter transition before snapshotting");
        RaftSnapshotStore store(source/"snapshot.bin");
        snapshot=machine.create_snapshot(log,store);
    }
    {
        shardkv::Engine engine(destination/"engine");
        RaftCommitIndexStore applied(destination/"applied.bin");
        RaftConfigurationStore configurations(destination/"configuration.bin");
        RaftSnapshotStore snapshots(destination/"snapshot.bin");
        snapshots.persist(snapshot);
        RaftStateMachine recovered(engine,applied,snapshots,configurations);
        const auto restored=configurations.configuration();
        require(restored.phase()==RaftConfiguration::Phase::Joint&&
                restored.members()==std::set<std::string>({"a","b","c","d"}),
                "snapshot installation must restore the committed joint voter configuration");
        require(engine.get("snapshot-key")==std::optional<std::string>("snapshot-value")&&
                recovered.last_applied()==2,
                "snapshot installation must restore keyspace and applied index with membership");
    }
    {
        shardkv::Engine engine(destination/"engine");
        RaftCommitIndexStore applied(destination/"applied.bin");
        RaftConfigurationStore configurations(destination/"configuration.bin");
        RaftSnapshotStore snapshots(destination/"snapshot.bin");
        // A crash may leave lastApplied at the snapshot boundary while the
        // membership metadata is missing or stale.
        configurations.persist(RaftConfiguration({"a","b","c"}));
        RaftStateMachine recovered(engine,applied,snapshots,configurations);
        require(configurations.configuration().phase()==RaftConfiguration::Phase::Joint &&
                configurations.configuration().contains("d"),
                "snapshot at the applied boundary must repair stale voter metadata on restart");
    }
}
void test_committed_raft_configuration_log_entry(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    std::filesystem::create_directories(root);
    shardkv::Engine engine(root/"engine");
    RaftCommitIndexStore applied(root/"applied.bin");
    RaftConfigurationStore configurations(root/"configuration.bin");
    RaftLog log(root/"raft.log");
    RaftStateMachine machine(engine,applied,configurations);
    configurations.persist(RaftConfiguration({"a","b","c"}));
    RaftConfiguration joint({"a","b","c"});
    joint.begin_joint({"a","c","d"});
    const auto encoded=RaftConfigurationLogEntry::encode(joint);
    const auto decoded=RaftConfigurationLogEntry::decode(encoded);
    require(decoded&&decoded->phase()==RaftConfiguration::Phase::Joint&&decoded->members()==joint.members(),
            "configuration log entry must round-trip joint voter sets");
    log.replace_suffix(1,{{1,encoded},{1,"SET config-safe value"}});
    require(machine.apply_committed(log,2)==2,"committed configuration and KV entries must both advance applied index");
    require(configurations.configuration().phase()==RaftConfiguration::Phase::Joint,
            "configuration must become durable only through committed log application");
    log.replace_suffix(3,{{1,RaftConfigurationLogEntry::encode(RaftConfiguration({"a","b","c"}))}});
    bool invalid_transition_rejected=false;
    try { (void)machine.apply_committed(log,3); }
    catch(const std::runtime_error&) { invalid_transition_rejected=true; }
    require(invalid_transition_rejected&&machine.last_applied()==2&&
            configurations.configuration().phase()==RaftConfiguration::Phase::Joint,
            "state machine must reject a direct rollback that bypasses joint consensus");
    require(engine.get("config-safe")==std::optional<std::string>("value"),
            "configuration log entry must not be executed as a KV command");
    auto corrupt=encoded;corrupt.back()^=0x01;
    bool checksum_rejected=false;
    try{(void)RaftConfigurationLogEntry::decode(corrupt);}catch(const std::runtime_error&){checksum_rejected=true;}
    require(checksum_rejected,"corrupt configuration log entry must be rejected");
    {
        RaftConfigurationStore recovered(root/"configuration.bin");
        require(recovered.configuration().phase()==RaftConfiguration::Phase::Joint,
                "applied configuration log entry must survive restart");
    }
}
void test_resumable_snapshot_staging(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto path=root/"resumable-snapshot.bin";
    const std::vector<std::uint8_t> payload{'s','n','a','p','s','h','o','t','-','d','a','t','a'};
    auto checksum=[](const std::vector<std::uint8_t>& bytes) {
        std::uint32_t crc=0xffffffffU;
        for(auto byte:bytes){crc^=byte;for(int i=0;i<8;++i)crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));}
        return ~crc;
    };
    {
        RaftSnapshotTransferStore staging(path);
        const auto begun=staging.begin("transfer-001",12,4,payload.size(),checksum(payload));
        require(begun.durable_offset==0,"new snapshot transfer must start at offset zero");
        const auto first=staging.append("transfer-001",0,std::span<const std::uint8_t>(payload.data(),5));
        require(first.durable_offset==5,"snapshot chunk acknowledgement must follow durable write");
        const auto duplicate=staging.append("transfer-001",0,std::span<const std::uint8_t>(payload.data(),5));
        require(duplicate.durable_offset==5,"identical duplicate chunk must be idempotent");
        bool gap_rejected=false;
        try{(void)staging.append("transfer-001",6,std::span<const std::uint8_t>(payload.data()+5,2));}
        catch(const std::invalid_argument&){gap_rejected=true;}
        require(gap_rejected,"snapshot staging must reject non-contiguous chunk offsets");
        // Simulate bytes written after the last acknowledged metadata checkpoint.
        {
            std::ofstream tail(path.string()+".incoming",std::ios::binary|std::ios::app);
            tail.write("uncommitted-tail",16);
            require(static_cast<bool>(tail),"test should append an uncommitted staging tail");
        }
    }
    {
        RaftSnapshotTransferStore staging(path);
        require(std::filesystem::file_size(path.string()+".incoming")==5,
                "recovery must truncate bytes beyond the durable transfer offset");
        require(staging.status().durable_offset==5,"snapshot transfer offset must recover after restart");
        bool incomplete_rejected=false;
        RaftSnapshotStore snapshots(path);
        try{(void)staging.finish("transfer-001",snapshots);}
        catch(const std::runtime_error&){incomplete_rejected=true;}
        require(incomplete_rejected&&!snapshots.load(),"incomplete transfer must never publish a snapshot");
        (void)staging.append("transfer-001",5,std::span<const std::uint8_t>(payload.data()+5,payload.size()-5));
        const auto complete=staging.finish("transfer-001",snapshots);
        require(complete.last_included_index==12&&complete.last_included_term==4&&complete.state==payload,
                "completed resumable transfer must publish the exact verified snapshot");
        require(snapshots.load()&&*snapshots.load()==complete,"published snapshot must be durable and readable");
    }
    {
        RaftSnapshotTransferStore recovered(path);
        bool absent=false;try{(void)recovered.status();}catch(const std::runtime_error&){absent=true;}
        require(absent,"completed transfer staging files must be cleaned up");
    }
    {
        // Snapshot transfer progress checkpoints are encrypted and authenticated
        // when the storage keyring is enabled.
        const auto keyring_path=root/"transfer-metadata-keyring.conf";
        {
            std::ofstream ring(keyring_path,std::ios::trunc);
            ring<<"active=transfer-key\ntransfer-key="<<std::string(64,'1')<<"\n";
            ring.close();
            if(!ring||::chmod(keyring_path.c_str(),S_IRUSR|S_IWUSR)<0)
                throw std::runtime_error("create transfer metadata keyring");
        }
        const char* prior_key=std::getenv("SHARDKV_WAL_KEY_FILE");
        const char* prior_ring=std::getenv("SHARDKV_WAL_KEYRING_FILE");
        const bool had_key=prior_key&&*prior_key,had_ring=prior_ring&&*prior_ring;
        const std::string saved_key=had_key?prior_key:"",saved_ring=had_ring?prior_ring:"";
        if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0||
           ::unsetenv("SHARDKV_WAL_KEYRING_FILE")<0)
            throw std::runtime_error("prepare legacy plaintext transfer metadata fixture");
        const auto legacy_path=root/"legacy-plaintext-resumable-snapshot.bin";
        {
            RaftSnapshotTransferStore legacy(legacy_path);
            const std::vector<std::uint8_t> legacy_data{'o','l','d'};
            (void)legacy.begin("legacy-transfer",2,1,legacy_data.size(),checksum(legacy_data));
            (void)legacy.append("legacy-transfer",0,legacy_data);
        }
        if(::setenv("SHARDKV_WAL_KEYRING_FILE",keyring_path.c_str(),1)<0)
            throw std::runtime_error("enable transfer metadata encryption");
        bool plaintext_transfer_rejected=false;
        try { RaftSnapshotTransferStore invalid(legacy_path); }
        catch(const std::runtime_error&) { plaintext_transfer_rejected=true; }
        require(plaintext_transfer_rejected,
                "encrypted mode must reject legacy plaintext transfer checkpoints");
        const auto encrypted_path=root/"encrypted-resumable-snapshot.bin";
        const std::vector<std::uint8_t> data{'m','e','t','a'};
        {
            RaftSnapshotTransferStore staging(encrypted_path);
            const auto sum=checksum(data);
            (void)staging.begin("encrypted-transfer",3,2,data.size(),sum);
            (void)staging.append("encrypted-transfer",0,data);
        }
        {
            std::ifstream metadata(encrypted_path.string()+".incoming.meta",std::ios::binary);
            std::array<std::uint8_t,8> magic{};
            metadata.read(reinterpret_cast<char*>(magic.data()),static_cast<std::streamsize>(magic.size()));
            const std::array<std::uint8_t,8> expected{'S','K','V','T','R','N','1',0};
            require(metadata.gcount()==static_cast<std::streamsize>(magic.size())&&magic==expected,
                    "snapshot transfer checkpoints must use encrypted key-ID envelopes");
        }
        {
            RaftSnapshotTransferStore recovered(encrypted_path);
            require(recovered.status().durable_offset==data.size(),
                    "encrypted snapshot transfer metadata must recover its authenticated offset");
        }
        (void)::unsetenv("SHARDKV_WAL_KEYRING_FILE");
        (void)::unsetenv("SHARDKV_WAL_KEY_FILE");
        bool missing_key_rejected=false;
        try { RaftSnapshotTransferStore invalid(encrypted_path); }
        catch(const std::runtime_error&) { missing_key_rejected=true; }
        require(missing_key_rejected,"encrypted transfer checkpoints must reject recovery without their key");
        if(had_key)(void)::setenv("SHARDKV_WAL_KEY_FILE",saved_key.c_str(),1);
        if(had_ring)(void)::setenv("SHARDKV_WAL_KEYRING_FILE",saved_ring.c_str(),1);
    }
}


void test_raft_disk_write_failures_preserve_durable_state(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"raft-disk-write-failures";
    std::filesystem::create_directories(dir);
    const auto inject_temp_creation_failure=[](const std::filesystem::path& target,
                                                const auto& operation,
                                                const char* message) {
        const auto blocker=std::filesystem::path(target.string()+".tmp."+std::to_string(::getpid()));
        std::filesystem::remove_all(blocker);
        std::filesystem::create_directory(blocker);
        bool failed=false;
        try { operation(); }
        catch(const std::exception&) { failed=true; }
        std::filesystem::remove_all(blocker);
        require(failed,message);
    };

    const auto metadata_path=dir/"metadata.bin";
    {
        RaftMetadataStore metadata(metadata_path);
        metadata.persist(4,std::string("candidate-a"));
        inject_temp_creation_failure(metadata_path,[&] {
            metadata.persist(5,std::string("candidate-b"));
        },"metadata persistence must surface temporary-file creation failures");
        require(metadata.state().current_term==4&&metadata.state().voted_for=="candidate-a",
                "failed metadata publication must not change in-memory term or vote");
    }
    {
        RaftMetadataStore recovered(metadata_path);
        require(recovered.state().current_term==4&&recovered.state().voted_for=="candidate-a",
                "metadata restart must retain the last successfully published term and vote");
    }

    const auto log_path=dir/"raft.log";
    {
        RaftLog log(log_path);
        log.replace_suffix(1,{{1,"SET durable baseline"}});
        inject_temp_creation_failure(log_path,[&] {
            log.replace_suffix(2,{{2,"SET must-not-appear value"}});
        },"Raft log append must surface temporary-file creation failures");
        require(log.last_index()==1&&log.entries_from(1).front().command=="SET durable baseline",
                "failed log publication must leave the in-memory log unchanged");
    }
    {
        RaftLog recovered(log_path);
        require(recovered.last_index()==1&&recovered.entries_from(1).front().command=="SET durable baseline",
                "log restart must retain only the last successfully published suffix");
    }

    const auto commit_path=dir/"commit.bin";
    {
        RaftCommitIndexStore commit(commit_path);
        commit.persist(1);
        inject_temp_creation_failure(commit_path,[&] {
            commit.persist(2);
        },"commit-index persistence must surface temporary-file creation failures");
        require(commit.value()==1,
                "failed commit-index publication must not advance the in-memory commit index");
    }
    {
        RaftCommitIndexStore recovered(commit_path);
        require(recovered.value()==1,
                "commit-index restart must retain the last successfully published index");
    }
}

void test_raft_fsync_and_rename_failures_preserve_recoverable_state(
    const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"raft-fsync-rename-failures";
    std::filesystem::create_directories(dir);

    const auto expect_injected_failure=[](bool fsync_failure,const auto& operation,
                                           const char* message) {
        if(fsync_failure) test_hooks::fail_next(test_hooks::FailurePoint::Fsync);
        else test_hooks::fail_next(test_hooks::FailurePoint::Rename);
        bool failed=false;
        try { operation(); }
        catch(const std::exception&) { failed=true; }
        test_hooks::fail_next(test_hooks::FailurePoint::None);
        require(failed,message);
    };

    for(const bool fail_fsync : {true,false}) {
        const auto suffix=fail_fsync?"fsync":"rename";
        {
            const auto path=dir/(std::string("metadata-")+suffix+".bin");
            {
                RaftMetadataStore store(path);
                store.persist(2,std::string("old-candidate"));
                expect_injected_failure(fail_fsync,[&] {
                    store.persist(3,std::string("new-candidate"));
                },"metadata fsync/rename fault must be reported");
                require(store.state().current_term==2&&store.state().voted_for=="old-candidate",
                        "metadata must not publish new state after file fsync/rename failure");
            }
            RaftMetadataStore recovered(path);
            require(recovered.state().current_term==2&&recovered.state().voted_for=="old-candidate",
                    "metadata restart must recover the previous vote after fsync/rename failure");
        }
        {
            const auto path=dir/(std::string("log-")+suffix+".bin");
            {
                RaftLog store(path);
                store.replace_suffix(1,{{1,"SET old value"}});
                expect_injected_failure(fail_fsync,[&] {
                    store.replace_suffix(2,{{2,"SET new value"}});
                },"Raft log fsync/rename fault must be reported");
                require(store.last_index()==1&&store.entries_from(1).front().command=="SET old value",
                        "Raft log memory must remain unchanged after fsync/rename failure");
            }
            RaftLog recovered(path);
            require(recovered.last_index()==1&&recovered.entries_from(1).front().command=="SET old value",
                    "Raft log restart must recover the old suffix after fsync/rename failure");
        }
        {
            const auto path=dir/(std::string("commit-")+suffix+".bin");
            {
                RaftCommitIndexStore store(path);
                store.persist(1);
                expect_injected_failure(fail_fsync,[&] {
                    store.persist(2);
                },"commit-index fsync/rename fault must be reported");
                require(store.value()==1,
                        "commit index must not advance after file fsync/rename failure");
            }
            RaftCommitIndexStore recovered(path);
            require(recovered.value()==1,
                    "commit-index restart must recover the previous value after fsync/rename failure");
        }
        {
            const auto path=dir/(std::string("snapshot-")+suffix+".bin");
            const RaftSnapshot old_snapshot{1,1,{1,2,3}};
            const RaftSnapshot new_snapshot{2,2,{4,5,6}};
            {
                RaftSnapshotStore store(path);
                store.persist(old_snapshot);
                expect_injected_failure(fail_fsync,[&] {
                    store.persist(new_snapshot);
                },"snapshot fsync/rename fault must be reported");
                require(store.load()==old_snapshot,
                        "snapshot memory must retain the previous snapshot after fsync/rename failure");
            }
            RaftSnapshotStore recovered(path);
            require(recovered.load()==old_snapshot,
                    "snapshot restart must recover the previous snapshot after fsync/rename failure");
        }
    }

    // Short writes and close failures must leave each durable store's old
    // published state intact and remove every incomplete temporary file.
    for (const auto point : {test_hooks::FailurePoint::ShortWrite, test_hooks::FailurePoint::Close}) {
        {
            const auto path = dir / (point == test_hooks::FailurePoint::ShortWrite
                ? "metadata-short-close.bin" : "metadata-close-error.bin");
            {
                RaftMetadataStore store(path);
                store.persist(2, std::string("stable-candidate"));
                test_hooks::fail_next(point);
                bool failed = false;
                try { store.persist(3, std::string("incomplete-candidate")); }
                catch (const std::exception&) { failed = true; }
                test_hooks::fail_next(test_hooks::FailurePoint::None);
                require(failed, "Raft metadata must surface short-write and close failures");
                require(store.state().current_term == 2 && store.state().voted_for == "stable-candidate",
                        "metadata state must remain unchanged after a pre-publication failure");
                require(!std::filesystem::exists(path.string() + ".tmp." + std::to_string(::getpid())),
                        "metadata failure must remove its incomplete temporary file");
            }
            RaftMetadataStore recovered(path);
            require(recovered.state().current_term == 2 && recovered.state().voted_for == "stable-candidate",
                    "metadata restart must recover the old state after short-write or close failure");
        }
        {
            const auto path = dir / (point == test_hooks::FailurePoint::ShortWrite
                ? "commit-short-write.bin" : "commit-close-error.bin");
            {
                RaftCommitIndexStore store(path);
                store.persist(1);
                test_hooks::fail_next(point);
                bool failed = false;
                try { store.persist(2); }
                catch (const std::exception&) { failed = true; }
                test_hooks::fail_next(test_hooks::FailurePoint::None);
                require(failed, "Raft commit index must surface short-write and close failures");
                require(store.value() == 1, "commit index must not advance after a pre-publication failure");
                require(!std::filesystem::exists(path.string() + ".tmp." + std::to_string(::getpid())),
                        "commit-index failure must remove its incomplete temporary file");
            }
            RaftCommitIndexStore recovered(path);
            require(recovered.value() == 1,
                    "commit-index restart must recover the old value after short-write or close failure");
        }
        {
            const auto path = dir / (point == test_hooks::FailurePoint::ShortWrite
                ? "snapshot-short-write.bin" : "snapshot-close-error.bin");
            const RaftSnapshot old_snapshot{1, 1, {1, 2, 3, 4, 5, 6}};
            const RaftSnapshot new_snapshot{2, 2, {7, 8, 9, 10, 11, 12}};
            {
                RaftSnapshotStore store(path);
                store.persist(old_snapshot);
                test_hooks::fail_next(point);
                bool failed = false;
                try { store.persist(new_snapshot); }
                catch (const std::exception&) { failed = true; }
                test_hooks::fail_next(test_hooks::FailurePoint::None);
                require(failed, "Raft snapshot must surface short-write and close failures");
                require(store.load() == old_snapshot,
                        "snapshot state must remain unchanged after a pre-publication failure");
                bool found_temp = false;
                const auto prefix = path.filename().string() + ".tmp." + std::to_string(::getpid()) + ".";
                for (const auto& entry : std::filesystem::directory_iterator(path.parent_path())) {
                    if (entry.path().filename().string().starts_with(prefix)) found_temp = true;
                }
                require(!found_temp, "snapshot failure must remove its incomplete temporary file");
            }
            RaftSnapshotStore recovered(path);
            require(recovered.load() == old_snapshot,
                    "snapshot restart must recover the old snapshot after short-write or close failure");
        }
        {
            const auto path = dir / (point == test_hooks::FailurePoint::ShortWrite
                ? "log-short-write-all-stores.bin" : "log-close-error-all-stores.bin");
            {
                RaftLog store(path);
                store.replace_suffix(1, {{1, "SET stable baseline"}});
                test_hooks::fail_next(point);
                bool failed = false;
                try { store.replace_suffix(2, {{2, "SET incomplete value"}}); }
                catch (const std::exception&) { failed = true; }
                test_hooks::fail_next(test_hooks::FailurePoint::None);
                require(failed, "Raft log must surface short-write and close failures");
                require(store.last_index() == 1 &&
                        store.entries_from(1).front().command == "SET stable baseline",
                        "Raft log memory must remain unchanged after a pre-publication failure");
                require(!std::filesystem::exists(path.string() + ".tmp." + std::to_string(::getpid())),
                        "Raft log failure must remove its incomplete temporary file");
            }
            RaftLog recovered(path);
            require(recovered.last_index() == 1 &&
                    recovered.entries_from(1).front().command == "SET stable baseline",
                    "Raft log restart must recover the old log after short-write or close failure");
        }
    }

    // Exercise close-stage failures for the descriptors used by sync_path().
    // The stores before rename must retain their old state; snapshot directory
    // sync happens after rename, so its in-memory state must match the new file.
    {
        const auto path=dir/"metadata-sync-close.bin";
        { RaftMetadataStore store(path); store.persist(2,std::string("old-candidate"));
          test_hooks::fail_next(test_hooks::FailurePoint::SyncClose);
          bool failed=false; try { store.persist(3,std::string("new-candidate")); } catch(const std::system_error&) { failed=true; }
          test_hooks::fail_next(test_hooks::FailurePoint::None);
          require(failed,"metadata must report fsync-descriptor close failure");
          require(store.state().current_term==2&&store.state().voted_for=="old-candidate","metadata must retain old state after temp descriptor close failure");
          require(!std::filesystem::exists(path.string()+".tmp."+std::to_string(::getpid())),"metadata must clean temp after fsync-descriptor close failure"); }
        RaftMetadataStore recovered(path);
        require(recovered.state().current_term==2&&recovered.state().voted_for=="old-candidate","metadata restart must retain old state after fsync-descriptor close failure");
    }
    {
        const auto path=dir/"commit-sync-close.bin";
        { RaftCommitIndexStore store(path); store.persist(1);
          test_hooks::fail_next(test_hooks::FailurePoint::SyncClose);
          bool failed=false; try { store.persist(2); } catch(const std::system_error&) { failed=true; }
          test_hooks::fail_next(test_hooks::FailurePoint::None);
          require(failed,"commit index must report fsync-descriptor close failure");
          require(store.value()==1,"commit index must retain old value after temp descriptor close failure");
          require(!std::filesystem::exists(path.string()+".tmp."+std::to_string(::getpid())),"commit index must clean temp after descriptor close failure"); }
        RaftCommitIndexStore recovered(path);
        require(recovered.value()==1,"commit-index restart must retain old value after descriptor close failure");
    }
    {
        const auto path=dir/"log-sync-close.bin";
        { RaftLog store(path); store.replace_suffix(1,{{1,"SET old value"}});
          test_hooks::fail_next(test_hooks::FailurePoint::SyncClose);
          bool failed=false; try { store.replace_suffix(2,{{2,"SET new value"}}); } catch(const std::system_error&) { failed=true; }
          test_hooks::fail_next(test_hooks::FailurePoint::None);
          require(failed,"Raft log must report fsync-descriptor close failure");
          require(store.last_index()==1&&store.entries_from(1).front().command=="SET old value","Raft log must retain old suffix after descriptor close failure");
          require(!std::filesystem::exists(path.string()+".tmp."+std::to_string(::getpid())),"Raft log must clean temp after descriptor close failure"); }
        RaftLog recovered(path);
        require(recovered.last_index()==1&&recovered.entries_from(1).front().command=="SET old value","Raft log restart must retain old suffix after descriptor close failure");
    }
    {
        const auto path=dir/"snapshot-sync-close.bin";
        const RaftSnapshot old_snapshot{1,1,{1,2,3}},new_snapshot{2,2,{4,5,6}};
        { RaftSnapshotStore store(path); store.persist(old_snapshot);
          test_hooks::fail_next(test_hooks::FailurePoint::SyncClose);
          bool failed=false; try { store.persist(new_snapshot); } catch(const std::system_error&) { failed=true; }
          test_hooks::fail_next(test_hooks::FailurePoint::None);
          require(failed,"snapshot store must report directory-descriptor close failure");
          require(store.load()==new_snapshot,"snapshot memory must match the renamed file after directory close failure");
          const auto prefix=path.filename().string()+".tmp."+std::to_string(::getpid())+".";
          for(const auto& entry:std::filesystem::directory_iterator(path.parent_path()))
              require(!entry.path().filename().string().starts_with(prefix),"snapshot must clean temp after directory close failure"); }
        RaftSnapshotStore recovered(path);
        require(recovered.load()==new_snapshot,"snapshot restart must observe the renamed snapshot after directory close failure");
    }

    // Directory fsync happens after rename. Its failure is reported, but the
    // replacement is already visible and in-memory state must match that file.
    {
        const auto path=dir/"metadata-directory-fsync.bin";
        {
            RaftMetadataStore store(path);
            store.persist(2,std::string("old-candidate"));
            test_hooks::fail_next(test_hooks::FailurePoint::DirectoryFsync);
            bool failed=false;
            try { store.persist(3,std::string("new-candidate")); }
            catch(const std::system_error&) { failed=true; }
            test_hooks::fail_next(test_hooks::FailurePoint::None);
            require(failed,"metadata must report parent-directory fsync failure");
            require(store.state().current_term==3&&store.state().voted_for=="new-candidate",
                    "metadata memory must match the file already published by rename");
        }
        RaftMetadataStore recovered(path);
        require(recovered.state().current_term==3&&recovered.state().voted_for=="new-candidate",
                "metadata restart must observe the renamed file after directory-fsync error");
    }
    {
        const auto path=dir/"log-directory-fsync.bin";
        {
            RaftLog store(path);
            store.replace_suffix(1,{{1,"SET old value"}});
            test_hooks::fail_next(test_hooks::FailurePoint::DirectoryFsync);
            bool failed=false;
            try { store.replace_suffix(2,{{2,"SET new value"}}); }
            catch(const std::system_error&) { failed=true; }
            test_hooks::fail_next(test_hooks::FailurePoint::None);
            require(failed,"Raft log must report parent-directory fsync failure");
            require(store.last_index()==2&&store.entries_from(2).front().command=="SET new value",
                    "Raft log memory must match the suffix already published by rename");
        }
        RaftLog recovered(path);
        require(recovered.last_index()==2&&recovered.entries_from(2).front().command=="SET new value",
                "Raft log restart must observe the renamed suffix after directory-fsync error");
    }
    {
        const auto path=dir/"commit-directory-fsync.bin";
        {
            RaftCommitIndexStore store(path);
            store.persist(1);
            test_hooks::fail_next(test_hooks::FailurePoint::DirectoryFsync);
            bool failed=false;
            try { store.persist(2); }
            catch(const std::system_error&) { failed=true; }
            test_hooks::fail_next(test_hooks::FailurePoint::None);
            require(failed,"commit index must report parent-directory fsync failure");
            require(store.value()==2,
                    "commit index memory must match the value already published by rename");
        }
        RaftCommitIndexStore recovered(path);
        require(recovered.value()==2,
                "commit-index restart must observe the renamed value after directory-fsync error");
    }
    {
        const auto path=dir/"snapshot-directory-fsync.bin";
        const RaftSnapshot old_snapshot{1,1,{1,2,3}};
        const RaftSnapshot new_snapshot{2,2,{4,5,6}};
        {
            RaftSnapshotStore store(path);
            store.persist(old_snapshot);
            test_hooks::fail_next(test_hooks::FailurePoint::DirectoryFsync);
            bool failed=false;
            try { store.persist(new_snapshot); }
            catch(const std::system_error&) { failed=true; }
            test_hooks::fail_next(test_hooks::FailurePoint::None);
            require(failed,"snapshot store must report parent-directory fsync failure");
            require(store.load()==new_snapshot,
                    "snapshot memory must match the snapshot already published by rename");
        }
        RaftSnapshotStore recovered(path);
        require(recovered.load()==new_snapshot,
                "snapshot restart must observe the renamed snapshot after directory-fsync error");
    }

}

void test_raft_process_crash_recovery_and_suffix_repair(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"raft-process-crash";
    std::filesystem::create_directories(dir);
    int ready_pipe[2]{};
    require(::pipe(ready_pipe)==0,"SIGKILL crash test must create its readiness pipe");
    const auto child=::fork();
    if(child<0) { ::close(ready_pipe[0]); ::close(ready_pipe[1]); throw std::runtime_error("fork failed for Raft crash recovery test"); }
    if(child==0) {
        ::close(ready_pipe[0]);
        try {
            RaftMetadataStore metadata(dir/"metadata.bin");
            metadata.persist(2,std::string("node-b"));
            RaftLog log(dir/"raft.log");
            // The first entry is committed; the second is a durable but uncommitted suffix.
            log.replace_suffix(1,{{1,"SET committed durable"},{2,"SET orphan stale"}});
            RaftCommitIndexStore commit(dir/"commit.bin");
            commit.persist(1);
            const char ready='R';
            if(::write(ready_pipe[1],&ready,1)!=1) ::_exit(91);
            // Remain alive in the writer process until the parent sends SIGKILL.
            for(;;) ::pause();
        } catch(...) { ::_exit(92); }
    }
    ::close(ready_pipe[1]);
    char ready{};
    const auto received=::read(ready_pipe[0],&ready,1);
    ::close(ready_pipe[0]);
    require(received==1&&ready=='R',
            "writer process must finish durable committed and uncommitted Raft writes before crash");
    require(::kill(child,SIGKILL)==0,"test must SIGKILL the Raft writer without graceful shutdown");
    int status=0;
    require(::waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL,
            "Raft writer must be terminated by SIGKILL rather than normal process exit");

    {
        RaftMetadataStore metadata(dir/"metadata.bin");
        RaftLog log(dir/"raft.log");
        RaftCommitIndexStore commit(dir/"commit.bin");
        RaftCommitIndexStore applied(dir/"applied.bin");
        RaftSnapshotStore snapshots(dir/"snapshot.bin");
        RaftConfigurationStore configurations(dir/"configuration.bin");
        shardkv::Engine engine(dir/"engine");
        RaftStateMachine machine(engine,applied,snapshots,configurations);
        AppendEntriesHandler append(metadata,log,commit,machine);
        require(metadata.state().current_term==2&&metadata.state().voted_for=="node-b",
                "restart must retain the highest durable term and vote");
        require(commit.value()==1&&applied.value()==1,
                "restart must replay exactly the committed prefix before serving RPCs");
        require(engine.get("committed")=="durable"&&!engine.get("orphan"),
                "restart must apply committed data and ignore the uncommitted suffix");

        const auto response=append.handle({3,"node-c",1,1,{{3,"SET recovered replacement"}},2});
        require(response.success&&response.match_index==2,
                "a new leader must replace a conflicting uncommitted suffix after restart");
        require(engine.get("recovered")=="replacement"&&!engine.get("orphan"),
                "suffix repair must apply replacement data without exposing the discarded command");
        require(log.last_index()==2&&log.term_at(2)==3&&commit.value()==2&&applied.value()==2,
                "repaired log, commit index, and applied index must converge durably");
    }
}

void test_raft_snapshot_install_crash_windows(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto source = root / "raft-snapshot-install-source";
    std::filesystem::create_directories(source);
    RaftSnapshot snapshot;
    {
        shardkv::Engine engine(source / "engine");
        engine.put("snapshot-key", "snapshot-value");
        RaftCommitIndexStore applied(source / "applied.bin");
        applied.persist(3);
        RaftLog log(source / "raft.log");
        log.replace_suffix(1, {{1,"SET first value"},{1,"SET second value"},{2,"SET snapshot-key snapshot-value"}});
        RaftSnapshotStore snapshots(source / "snapshot.bin");
        RaftStateMachine machine(engine, applied);
        snapshot = machine.create_snapshot(log, snapshots);
    }

    const std::array<test_hooks::FailurePoint,2> crash_points{
        test_hooks::FailurePoint::AfterSnapshotRestore, test_hooks::FailurePoint::AfterSnapshotLogUpdate};
    for (const auto point : crash_points) {
        const auto dir = root / (point == test_hooks::FailurePoint::AfterSnapshotRestore
            ? "raft-install-crash-after-restore" : "raft-install-crash-after-log");
        std::filesystem::create_directories(dir);
        {
            shardkv::Engine engine(dir / "engine");
            engine.put("old-state", "must-be-replaced");
            RaftMetadataStore metadata(dir / "metadata.bin");
            RaftLog log(dir / "raft.log");
            // The follower has committed two entries; the incoming snapshot
            // advances the durable state to index three with a conflicting term.
            log.replace_suffix(1, {{1,"SET old-state must-be-replaced"},
                                   {1,"SET old-two value"},{1,"SET stale-tail value"}});
            RaftCommitIndexStore commit(dir / "commit.bin");
            commit.persist(2);
            RaftCommitIndexStore applied(dir / "applied.bin");
            applied.persist(2);
        }
        const auto child = ::fork();
        if (child < 0) throw std::runtime_error("fork failed for snapshot-install crash test");
        if (child == 0) {
            try {
                shardkv::Engine engine(dir / "engine");
                RaftMetadataStore metadata(dir / "metadata.bin");
                RaftLog log(dir / "raft.log");
                RaftCommitIndexStore commit(dir / "commit.bin");
                RaftCommitIndexStore applied(dir / "applied.bin");
                RaftSnapshotStore snapshots(dir / "snapshot.bin");
                RaftStateMachine machine(engine, applied, snapshots);
                AppendEntriesHandler append(metadata, log, commit, machine);
                test_hooks::fail_next(point);
                (void)append.install_snapshot({2,"leader",snapshot}, snapshots);
                ::_exit(91); // The selected crash point must interrupt installation.
            } catch (const std::system_error&) {
                ::_exit(0);
            } catch (...) {
                ::_exit(92);
            }
        }
        int status = 0;
        require(::waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                WEXITSTATUS(status) == 0,
                "snapshot installation must stop at the selected crash window");

        {
            shardkv::Engine engine(dir / "engine");
            RaftMetadataStore metadata(dir / "metadata.bin");
            RaftLog log(dir / "raft.log");
            RaftCommitIndexStore commit(dir / "commit.bin");
            RaftCommitIndexStore applied(dir / "applied.bin");
            RaftSnapshotStore snapshots(dir / "snapshot.bin");
            RaftStateMachine machine(engine, applied, snapshots);
            require(machine.last_applied() == 3 && engine.get("snapshot-key") == "snapshot-value" &&
                    !engine.get("old-state"),
                    "restart must restore the durable snapshot state before serving requests");
            AppendEntriesHandler append(metadata, log, commit, machine);
            require(commit.value() == 3 && append.commit_index() == 3 && applied.value() == 3,
                    "restart must reconcile commit and applied indexes to the installed snapshot");
            require(log.base_index() == 3 && log.base_term() == 2 && log.last_index() == 3,
                    "restart must repair the Raft log boundary from the installed snapshot");
        }
    }
}

void test_raft_snapshot_crash_window_recovery(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"raft-snapshot-crash-window";
    std::filesystem::create_directories(dir);
    const auto child=::fork();
    if(child<0) throw std::runtime_error("fork failed for snapshot crash-window test");
    if(child==0) {
        try {
            shardkv::Engine engine(dir/"engine");
            engine.put("snapshot-survivor","persisted");
            RaftCommitIndexStore applied(dir/"applied.bin");
            applied.persist(3);
            RaftLog log(dir/"raft.log");
            log.replace_suffix(1,{{1,"SET one value"},{2,"SET two value"},{3,"SET three value"}});
            RaftSnapshotStore snapshots(dir/"snapshot.bin");
            RaftStateMachine machine(engine,applied,snapshots);
            (void)machine.create_snapshot(log,snapshots);
            // Crash after the snapshot's atomic publish, before log compaction.
            ::_exit(0);
        } catch(...) { ::_exit(92); }
    }
    int status=0;
    require(::waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,
            "snapshot writer must crash after publishing a durable snapshot");

    shardkv::Engine engine(dir/"engine");
    RaftCommitIndexStore applied(dir/"applied.bin");
    RaftSnapshotStore snapshots(dir/"snapshot.bin");
    RaftStateMachine recovered(engine,applied,snapshots);
    RaftLog log(dir/"raft.log");
    require(snapshots.load().has_value()&&snapshots.load()->last_included_index==3,
            "restart must discover the snapshot published before the crash");
    require(applied.value()==3&&engine.get("snapshot-survivor")=="persisted",
            "snapshot recovery must restore state and last-applied consistently");
    require(log.base_index()==0&&log.last_index()==3,
            "the test must preserve the pre-compaction log crash window");
    log.compact_prefix(3,log.term_at(3));
    require(log.base_index()==3&&log.last_index()==3,
            "recovered snapshot boundary must permit safe log compaction");
}

void test_raft_persistent_store_corruption_rejection(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"raft-corruption-matrix";
    std::filesystem::create_directories(dir);
    const auto corrupt_last_byte=[](const std::filesystem::path& path) {
        std::fstream file(path,std::ios::binary|std::ios::in|std::ios::out);
        if(!file) throw std::runtime_error("cannot open persistence fixture for corruption");
        file.seekg(-1,std::ios::end);
        char byte{};
        file.read(&byte,1);
        if(!file) throw std::runtime_error("cannot read persistence fixture tail");
        byte=static_cast<char>(byte^0x5a);
        file.seekp(-1,std::ios::end);
        file.write(&byte,1);
        file.flush();
        if(!file) throw std::runtime_error("cannot corrupt persistence fixture");
    };
    {
        RaftMetadataStore store(dir/"metadata-valid.bin");
        store.persist(7,std::string("candidate"));
    }
    {
        RaftLog store(dir/"log-valid.bin");
        store.replace_suffix(1,{{1,"SET checksum value"}});
    }
    {
        RaftCommitIndexStore store(dir/"commit-valid.bin");
        store.persist(1);
    }
    {
        RaftSnapshotStore store(dir/"snapshot-valid.bin");
        store.persist({1,1,{1,2,3,4,5}});
    }
    const std::array<std::pair<std::string,std::filesystem::path>,4> fixtures{{
        {"metadata",dir/"metadata-valid.bin"},{"log",dir/"log-valid.bin"},
        {"commit index",dir/"commit-valid.bin"},{"snapshot",dir/"snapshot-valid.bin"}}};
    for(const auto& [name,source]:fixtures) {
        auto damaged=dir/(name+"-damaged.bin");
        std::filesystem::copy_file(source,damaged,std::filesystem::copy_options::overwrite_existing);
        corrupt_last_byte(damaged);
        bool rejected=false;
        try {
            if(name=="metadata") { RaftMetadataStore store(damaged); }
            else if(name=="log") { RaftLog store(damaged); }
            else if(name=="commit index") { RaftCommitIndexStore store(damaged); }
            else { RaftSnapshotStore store(damaged); }
        } catch(const std::runtime_error&) { rejected=true; }
        require(rejected,"corrupt durable Raft store must fail closed during recovery");
    }
}



void test_raft_vote_persistence_across_crash(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const auto dir=root/"raft-vote-crash";
    std::filesystem::create_directories(dir);
    const auto cast_vote_and_crash=[&](const std::string& candidate,std::uint64_t term) {
        const auto child=::fork();
        if(child<0) throw std::runtime_error("fork failed for durable vote crash test");
        if(child==0) {
            try {
                RaftMetadataStore metadata(dir/"metadata.bin");
                RaftLog log(dir/"raft.log");
                RaftCommitIndexStore commit(dir/"commit.bin");
                AppendEntriesHandler append(metadata,log,commit);
                RaftNode node("voter",{"candidate-a","candidate-b"},metadata,log,append);
                const auto response=node.handle_request_vote({term,candidate,0,0});
                if(!response.vote_granted) ::_exit(93);
                // Deliberately bypass destructors immediately after the vote response.
                ::_exit(0);
            } catch(...) { ::_exit(94); }
        }
        int status=0;
        require(::waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,
                "voter process must crash immediately after durably granting its vote");
    };

    cast_vote_and_crash("candidate-a",9);
    {
        RaftMetadataStore metadata(dir/"metadata.bin");
        RaftLog log(dir/"raft.log");
        RaftCommitIndexStore commit(dir/"commit.bin");
        AppendEntriesHandler append(metadata,log,commit);
        RaftNode recovered("voter",{"candidate-a","candidate-b"},metadata,log,append);
        require(metadata.state().current_term==9&&
                metadata.state().voted_for==std::optional<std::string>("candidate-a"),
                "restart must recover the exact term and candidate voted for before the crash");
        const auto competing=recovered.handle_request_vote({9,"candidate-b",0,0});
        require(!competing.vote_granted,
                "a restarted voter must not grant a second candidate a vote in the same term");
        const auto retry=recovered.handle_request_vote({9,"candidate-a",0,0});
        require(retry.vote_granted,
                "a restarted voter may safely repeat its already-granted vote");
    }

    cast_vote_and_crash("candidate-b",10);
    {
        RaftMetadataStore metadata(dir/"metadata.bin");
        RaftLog log(dir/"raft.log");
        RaftCommitIndexStore commit(dir/"commit.bin");
        AppendEntriesHandler append(metadata,log,commit);
        RaftNode recovered("voter",{"candidate-a","candidate-b"},metadata,log,append);
        require(metadata.state().current_term==10&&
                metadata.state().voted_for==std::optional<std::string>("candidate-b"),
                "a second abrupt restart must preserve the newer term and vote");
        const auto stale=recovered.handle_request_vote({9,"candidate-a",0,0});
        require(!stale.vote_granted&&recovered.current_term()==10,
                "a restarted voter must reject stale-term requests without rolling back its term");
    }
}



void test_raft_sigkill_during_live_replication(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const std::array<std::uint16_t,3> ports{unused_port(),unused_port(),unused_port()};
    const std::array<std::string,3> ids{"live1","live2","live3"};
    const std::array<std::filesystem::path,3> dirs{
        root/"sigkill-live-repl-1",root/"sigkill-live-repl-2",root/"sigkill-live-repl-3"};
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    int ready_pipe[2]{};
    require(::pipe(ready_pipe)==0,"live replication crash test must create readiness pipe");
    const auto child=::fork();
    if(child<0) {
        ::close(ready_pipe[0]); ::close(ready_pipe[1]);
        throw std::runtime_error("fork failed for live replication SIGKILL test");
    }
    if(child==0) {
        ::close(ready_pipe[0]);
        try {
            std::array<std::unique_ptr<TestRaftRuntimeNode>,3> nodes;
            for(std::size_t i=0;i<3;++i) {
                std::vector<std::string> peers;
                std::vector<RaftPeerConfig> configs;
                for(std::size_t j=0;j<3;++j) if(i!=j) {
                    peers.push_back(ids[j]); configs.push_back({ids[j],endpoint(ports[j])});
                }
                nodes[i]=std::make_unique<TestRaftRuntimeNode>(dirs[i],ids[i],peers,configs,ports[i]);
                nodes[i]->runtime.start();
            }
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(12);
            std::size_t leader_index=3;
            while(std::chrono::steady_clock::now()<deadline) {
                std::size_t count=0;
                for(std::size_t i=0;i<3;++i) if(nodes[i]->runtime.is_leader()) {
                    leader_index=i; ++count;
                }
                if(count==1) break;
                leader_index=3;
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            if(leader_index==3) ::_exit(101);
            auto& leader=*nodes[leader_index];
            const auto baseline=leader.runtime.propose("SET live-baseline durable",std::chrono::seconds(8));
            if(!baseline||leader.runtime.last_applied()<baseline) ::_exit(102);
            const auto followers=[&] {
                std::array<std::size_t,2> result{}; std::size_t n=0;
                for(std::size_t i=0;i<3;++i) if(i!=leader_index) result[n++]=i;
                return result;
            }();
            const auto baseline_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(6);
            while(std::chrono::steady_clock::now()<baseline_deadline &&
                  (nodes[followers[0]]->runtime.last_applied()<baseline ||
                   nodes[followers[1]]->runtime.last_applied()<baseline))
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            if(nodes[followers[0]]->runtime.last_applied()<baseline ||
               nodes[followers[1]]->runtime.last_applied()<baseline) ::_exit(103);

            // A large value keeps the append/replication path active long enough
            // for the parent to terminate this live cluster process with SIGKILL.
            const std::string payload(512*1024,'x');
            std::thread writer([&] {
                try { (void)leader.runtime.propose("SET live-inflight "+payload,std::chrono::seconds(20)); }
                catch(...) {}
            });
            const auto replication_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
            bool replicated=false;
            while(std::chrono::steady_clock::now()<replication_deadline) {
                if(leader.log.last_index()>baseline &&
                   (nodes[followers[0]]->log.last_index()>baseline ||
                    nodes[followers[1]]->log.last_index()>baseline)) {
                    replicated=true; break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            if(!replicated) ::_exit(104);
            const char marker='R';
            if(::write(ready_pipe[1],&marker,1)!=1) ::_exit(105);
            // Do not stop runtimes or join the writer: parent SIGKILLs us now.
            for(;;) ::pause();
        } catch(...) { ::_exit(106); }
    }
    ::close(ready_pipe[1]);
    char marker{};
    const auto received=::read(ready_pipe[0],&marker,1);
    ::close(ready_pipe[0]);
    require(received==1&&marker=='R',
            "test cluster must confirm a proposal reached a follower during live replication");
    require(::kill(child,SIGKILL)==0,
            "parent must SIGKILL the live Raft cluster during its replication workload");
    int status=0;
    require(::waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL,
            "live replication process must terminate specifically by SIGKILL");

    // Reopen all three independently persisted replicas and let Raft reconcile
    // whichever side of the commit boundary the interrupted proposal reached.
    std::array<std::unique_ptr<TestRaftRuntimeNode>,3> recovered;
    for(std::size_t i=0;i<3;++i) {
        std::vector<std::string> peers;
        std::vector<RaftPeerConfig> configs;
        for(std::size_t j=0;j<3;++j) if(i!=j) {
            peers.push_back(ids[j]); configs.push_back({ids[j],endpoint(ports[j])});
        }
        recovered[i]=std::make_unique<TestRaftRuntimeNode>(dirs[i],ids[i],peers,configs,ports[i]);
        recovered[i]->runtime.start();
    }
    const auto election_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(15);
    while(std::chrono::steady_clock::now()<election_deadline) {
        std::size_t leaders=0;
        for(const auto& node:recovered) if(node->runtime.is_leader()) ++leaders;
        if(leaders==1) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    std::size_t new_leader=3;
    for(std::size_t i=0;i<3;++i) if(recovered[i]->runtime.is_leader()) new_leader=i;
    require(new_leader<3,"recovered cluster must elect exactly one leader after SIGKILL");
    const auto recovery_write=recovered[new_leader]->runtime.propose(
        "SET after-live-crash recovered",std::chrono::seconds(10));
    require(recovery_write>0,"recovered leader must commit a fresh write after reconciliation");
    const auto convergence_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(12);
    while(std::chrono::steady_clock::now()<convergence_deadline) {
        bool converged=true;
        for(const auto& node:recovered)
            if(node->runtime.last_applied()<recovery_write) converged=false;
        if(converged) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    for(const auto& node:recovered) {
        require(node->runtime.last_applied()>=recovery_write,
                "every restarted replica must apply the post-crash committed prefix");
        require(node->engine.get("live-baseline")=="durable",
                "all replicas must retain data committed before the live replication crash");
        require(node->engine.get("after-live-crash")=="recovered",
                "all replicas must converge on the first post-crash committed write");
    }
    const auto interrupted_value=recovered[0]->engine.get("live-inflight");
    for(std::size_t i=1;i<3;++i)
        require(recovered[i]->engine.get("live-inflight")==interrupted_value,
                "the interrupted proposal must be either consistently committed or consistently absent");
    for(auto& node:recovered) node->runtime.stop();
}

void test_raft_leader_loss_failover_committed_consistency(const std::filesystem::path& root) {
    using namespace shardkv::replication;
    const std::array<std::uint16_t,3> ports{unused_port(),unused_port(),unused_port()};
    const std::array<std::string,3> ids{"n1","n2","n3"};
    const std::array<std::filesystem::path,3> dirs{
        root/"leader-crash-n1",root/"leader-crash-n2",root/"leader-crash-n3"};
    const auto endpoint=[](std::uint16_t port){return RaftEndpoint{"127.0.0.1",port};};
    const auto make_node=[&](std::size_t i) {
        std::vector<std::string> peer_ids;
        std::vector<RaftPeerConfig> peers;
        for(std::size_t j=0;j<3;++j) if(j!=i) {
            peer_ids.push_back(ids[j]);
            peers.push_back({ids[j],endpoint(ports[j])});
        }
        return std::make_unique<TestRaftRuntimeNode>(dirs[i],ids[i],peer_ids,peers,ports[i]);
    };
    std::array<std::unique_ptr<TestRaftRuntimeNode>,3> nodes{
        make_node(0),make_node(1),make_node(2)};
    for(auto& node:nodes) node->runtime.start();
    const auto wait_for_leader=[&](std::chrono::seconds timeout) {
        const auto deadline=std::chrono::steady_clock::now()+timeout;
        while(std::chrono::steady_clock::now()<deadline) {
            std::size_t count=0;
            for(const auto& node:nodes) if(node&&node->runtime.is_leader()) ++count;
            if(count==1) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return false;
    };
    require(wait_for_leader(std::chrono::seconds(10)),
            "three-node cluster must elect one initial leader before crash injection");
    std::size_t old_leader=0;
    for(std::size_t i=0;i<3;++i) if(nodes[i]->runtime.is_leader()) old_leader=i;
    auto* leader=nodes[old_leader].get();
    const std::array<std::pair<std::string,std::string>,3> baseline{{
        {"crash-key-1","committed-one"},{"crash-key-2","committed-two"},
        {"crash-key-3","committed-three"}}};
    for(const auto& [key,value]:baseline) {
        const auto index=leader->runtime.propose("SET "+key+" "+value,std::chrono::seconds(8));
        require(index>0&&leader->runtime.commit_index()>=index&&leader->runtime.last_applied()>=index,
                "leader must acknowledge a write only after quorum commit and local application");
    }
    for(std::size_t i=0;i<3;++i) if(i!=old_leader) {
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
        while(std::chrono::steady_clock::now()<deadline&&
              nodes[i]->runtime.last_applied()<leader->runtime.commit_index())
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        require(nodes[i]->runtime.last_applied()>=leader->runtime.commit_index(),
                "both followers must apply the committed baseline before leader loss");
    }

    // Remove the leader's RPC endpoint and runtime, preserving only its on-disk
    // state. This is a deterministic node-loss injection at the cluster boundary.
    nodes[old_leader]->runtime.stop();
    nodes[old_leader].reset();
    require(wait_for_leader(std::chrono::seconds(10)),
            "the surviving majority must elect a replacement after leader loss");
    std::size_t replacement=0;
    for(std::size_t i=0;i<3;++i) if(nodes[i]&&nodes[i]->runtime.is_leader()) replacement=i;
    require(replacement!=old_leader,
            "the unavailable former leader must not remain the elected leader");

    const auto failover_index=nodes[replacement]->runtime.propose(
        "SET after-failover majority-write",std::chrono::seconds(8));
    require(failover_index>0&&nodes[replacement]->runtime.commit_index()>=failover_index,
            "replacement leader must commit new data with the surviving majority");
    const std::size_t survivor=3-old_leader-replacement;
    const auto survivor_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    while(std::chrono::steady_clock::now()<survivor_deadline&&
          nodes[survivor]->runtime.last_applied()<failover_index)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(nodes[survivor]->runtime.last_applied()>=failover_index,
            "remaining follower must apply the post-failover committed entry");
    for(const auto& [key,value]:baseline)
        require(nodes[replacement]->engine.get(key)==value&&nodes[survivor]->engine.get(key)==value,
                "committed pre-crash values must remain identical on the surviving majority");
    require(nodes[replacement]->engine.get("after-failover")=="majority-write"&&
            nodes[survivor]->engine.get("after-failover")=="majority-write",
            "post-failover committed value must match on both surviving replicas");

    // Restart the failed node from its durable files and require it to catch up.
    nodes[old_leader]=make_node(old_leader);
    nodes[old_leader]->runtime.start();
    const auto recovery_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
    while(std::chrono::steady_clock::now()<recovery_deadline&&
          nodes[old_leader]->runtime.last_applied()<failover_index)
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    require(nodes[old_leader]->runtime.last_applied()>=failover_index,
            "restarted former leader must recover and apply the complete committed prefix");
    for(const auto& [key,value]:baseline)
        require(nodes[old_leader]->engine.get(key)==value,
                "restarted former leader must retain every pre-crash committed value");
    require(nodes[old_leader]->engine.get("after-failover")=="majority-write",
            "restarted former leader must catch up the entry committed during its outage");
    for(auto& node:nodes) if(node) node->runtime.stop();
}


void test_raft_independent_node_sigkill_and_catchup(const std::filesystem::path& root) {
    using namespace std::chrono_literals;
    const auto executable=std::filesystem::read_symlink("/proc/self/exe");
    const auto node_binary=executable.parent_path()/"shardkv-raft-node";
    require(std::filesystem::exists(node_binary),
            "independent-node SIGKILL test requires the shardkv-raft-node executable beside the test binary");
    std::filesystem::create_directories(root);
    const std::array<std::string,3> ids{"proc1","proc2","proc3"};
    std::array<std::uint16_t,6> ports{};
    std::set<std::uint16_t> allocated;
    for(auto& port:ports) {
        do { port=unused_port(); } while(!allocated.insert(port).second);
    }
    const std::array<std::uint16_t,3> client_ports{ports[0],ports[1],ports[2]};
    const std::array<std::uint16_t,3> raft_ports{ports[3],ports[4],ports[5]};
    const std::array<std::filesystem::path,3> dirs{
        root/"node-1",root/"node-2",root/"node-3"};
    std::array<pid_t,3> pids{-1,-1,-1};
    struct ProcessCleanup {
        std::array<pid_t,3>& pids;
        ~ProcessCleanup() {
            for(auto& pid:pids) if(pid>0) {
                (void)::kill(pid,SIGTERM);
                int status=0;
                if(::waitpid(pid,&status,0)<0 && errno==EINTR) (void)::waitpid(pid,&status,0);
                pid=-1;
            }
        }
    } cleanup{pids};

    const auto launch=[&](std::size_t index) {
        const auto client=std::to_string(client_ports[index]);
        const auto raft=std::to_string(raft_ports[index]);
        const auto peer_a=(index==0?ids[1]:ids[0])+"@127.0.0.1:"+
            std::to_string(raft_ports[index==0?1:0]);
        const auto peer_b=(index==2?ids[1]:ids[2])+"@127.0.0.1:"+
            std::to_string(raft_ports[index==2?1:2]);
        const auto directory=dirs[index].string();
        const auto pid=::fork();
        if(pid<0) throw std::runtime_error("fork failed launching independent Raft node");
        if(pid==0) {
            ::execl(node_binary.c_str(),node_binary.c_str(),ids[index].c_str(),
                    directory.c_str(),client.c_str(),raft.c_str(),
                    peer_a.c_str(),peer_b.c_str(),static_cast<char*>(nullptr));
            _exit(127);
        }
        pids[index]=pid;
    };
    const auto admin_status=[&](std::size_t index)->std::string {
        const auto path=(dirs[index]/"raft-admin.sock").string();
        const int fd=::socket(AF_UNIX,SOCK_STREAM,0);
        if(fd<0) return {};
        sockaddr_un address{};
        address.sun_family=AF_UNIX;
        if(path.size()>=sizeof(address.sun_path)) { ::close(fd); return {}; }
        std::memcpy(address.sun_path,path.c_str(),path.size()+1);
        timeval timeout{1,0};
        (void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
        if(::connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))!=0) {
            ::close(fd); return {};
        }
        const std::string command="STATUS\n";
        if(::send(fd,command.data(),command.size(),MSG_NOSIGNAL)!=static_cast<ssize_t>(command.size())) {
            ::close(fd); return {};
        }
        std::string response;
        char buffer[512]{};
        const auto count=::recv(fd,buffer,sizeof(buffer)-1,0);
        if(count>0) response.assign(buffer,static_cast<std::size_t>(count));
        ::close(fd);
        return response;
    };
    const auto wait_for=[&](const std::function<bool()>& condition,
                            std::chrono::milliseconds timeout,const char* failure) {
        const auto deadline=std::chrono::steady_clock::now()+timeout;
        while(std::chrono::steady_clock::now()<deadline) {
            if(condition()) return;
            std::this_thread::sleep_for(25ms);
        }
        require(condition(),failure);
    };

    for(std::size_t i=0;i<3;++i) launch(i);
    wait_for([&] {
        for(std::size_t i=0;i<3;++i) {
            int status=0;
            if(::waitpid(pids[i],&status,WNOHANG)==pids[i]) {
                pids[i]=-1;
                return false;
            }
        }
        int leaders=0;
        for(std::size_t i=0;i<3;++i)
            if(admin_status(i).find("role=leader")!=std::string::npos) ++leaders;
        return leaders==1;
    },15s,"independent Raft node processes must elect exactly one leader");

    std::size_t leader=0;
    for(std::size_t i=0;i<3;++i)
        if(admin_status(i).find("role=leader")!=std::string::npos) leader=i;
    require(request(client_ports[leader],"SET sigkill-baseline durable")== "OK",
            "independent process cluster must commit a baseline write");
    const auto applied_index=[](const std::string& info)->std::uint64_t {
        const auto marker=info.find("last_applied=");
        if(marker==std::string::npos) return 0;
        const auto begin=marker+std::string("last_applied=").size();
        try { return std::stoull(info.substr(begin)); }
        catch(...) { return 0; }
    };
    const auto baseline_info=request(client_ports[leader],"INFO");
    const auto baseline_index=applied_index(baseline_info);
    require(baseline_index>0,"leader must report its applied baseline log index");
    const auto admin_info=admin_status(leader);
    require(admin_info.find("leader_id=")!=std::string::npos &&
            admin_info.find("last_applied=")!=std::string::npos &&
            admin_info.find("apply_lag=0")!=std::string::npos &&
            admin_info.find("peer_count=")!=std::string::npos,
            "Raft admin STATUS must expose leader identity and apply progress");
    wait_for([&] {
        for(std::size_t i=0;i<3;++i)
            if(applied_index(request(client_ports[i],"INFO"))<baseline_index) return false;
        return true;
    },10s,"all independent Raft processes must apply the baseline log entry");

    std::size_t follower=(leader+1)%3;
    const auto killed_pid=pids[follower];
    require(::kill(killed_pid,SIGKILL)==0,"test must SIGKILL exactly one follower process");
    int killed_status=0;
    require(::waitpid(killed_pid,&killed_status,0)==killed_pid,
            "test must reap the SIGKILLed follower process");
    pids[follower]=-1;
    require(WIFSIGNALED(killed_status)&&WTERMSIG(killed_status)==SIGKILL,
            "the isolated Raft follower must terminate from SIGKILL");

    require(request(client_ports[leader],"SET during-sigkill one")=="OK",
            "remaining two-node majority must commit while one follower process is dead");
    require(request(client_ports[leader],"SET during-sigkill two")=="OK",
            "remaining majority must continue committing subsequent writes");
    require(request(client_ports[leader],"SET during-sigkill three")=="OK",
            "remaining majority must continue committing under sustained follower loss");
    require(admin_status(leader).find("role=leader")!=std::string::npos,
            "leader must retain leadership while the two-node majority remains available");

    launch(follower);
    wait_for([&] {
        const auto status=admin_status(follower);
        return status.find("OK node=")!=std::string::npos;
    },10s,"SIGKILLed follower must restart using its existing durable data directory");
    const auto final_info=request(client_ports[leader],"INFO");
    const auto final_index=applied_index(final_info);
    require(final_index>baseline_index,"leader must apply the writes committed during follower outage");
    wait_for([&] {
        return applied_index(request(client_ports[follower],"INFO"))>=final_index;
    },15s,"restarted follower must catch up every committed write from the surviving majority");
    require(request(client_ports[leader],"GET during-sigkill")=="VALUE three",
            "leader must expose the final committed value after follower recovery");
    for(std::size_t i=0;i<3;++i)
        require(applied_index(request(client_ports[i],"INFO"))>=final_index,
                "all three independent nodes must apply the final committed log index");
}

int main() {
    const auto root = std::filesystem::temp_directory_path() / "shardkv-test-data";
    const auto dir = root / "storage";
    const auto replica_dir = root / "replica";
    std::filesystem::remove_all(root);
    pid_t replica_pid=-1;
    pid_t managed_replica_pid=-1;
    std::vector<pid_t> gateway_children;
    try {
        // The legacy ReplicaLog TCP integration now runs exclusively over mTLS.
        const auto replica_tls_dir=root/"replica-test-tls";
        std::filesystem::create_directories(replica_tls_dir);
        const auto replica_ca_key=replica_tls_dir/"ca.key";
        const auto replica_ca_cert=replica_tls_dir/"ca.crt";
        const auto replica_key=replica_tls_dir/"node.key";
        const auto replica_csr=replica_tls_dir/"node.csr";
        const auto replica_cert=replica_tls_dir/"node.crt";
        const auto replica_ext=replica_tls_dir/"node.ext";
        const auto quote=[](const std::filesystem::path& p){return std::string("'")+p.string()+"'";};
        if(std::system(("openssl req -x509 -newkey rsa:2048 -nodes -keyout "+quote(replica_ca_key)+
            " -out "+quote(replica_ca_cert)+" -days 2 -subj /CN=ShardKV-Replica-Test-CA >/dev/null 2>&1").c_str())!=0 ||
           std::system(("openssl req -newkey rsa:2048 -nodes -keyout "+quote(replica_key)+
            " -out "+quote(replica_csr)+" -subj /CN=test-replica >/dev/null 2>&1").c_str())!=0)
            throw std::runtime_error("generate replica mTLS test CA and key");
        { std::ofstream ext(replica_ext); ext <<
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=clientAuth,serverAuth\nsubjectAltName=URI:spiffe://shardkv/raft/node/test-replica\n"; }
        if(std::system(("openssl x509 -req -in "+quote(replica_csr)+" -CA "+quote(replica_ca_cert)+
            " -CAkey "+quote(replica_ca_key)+" -CAcreateserial -out "+quote(replica_cert)+
            " -days 2 -sha256 -extfile "+quote(replica_ext)+" >/dev/null 2>&1").c_str())!=0 ||
           ::chmod(replica_key.c_str(),S_IRUSR|S_IWUSR)<0)
            throw std::runtime_error("issue replica mTLS test certificate");
        if(::setenv("SHARDKV_REPLICA_TLS_CA",replica_ca_cert.c_str(),1)<0 ||
           ::setenv("SHARDKV_REPLICA_TLS_CERT",replica_cert.c_str(),1)<0 ||
           ::setenv("SHARDKV_REPLICA_TLS_KEY",replica_key.c_str(),1)<0 ||
           ::setenv("SHARDKV_REPLICA_NODE_ID","test-replica",1)<0 ||
           ::setenv("SHARDKV_REPLICA_PEER_ID","test-replica",1)<0)
            throw std::runtime_error("configure replica mTLS integration test");
        {
            const std::string ca=replica_ca_cert.string(), cert=replica_cert.string(), key=replica_key.string();
            require(::unsetenv("SHARDKV_REPLICA_TLS_CERT")==0,
                    "temporarily remove replica certificate for missing-credential negative test");
            bool missing_credentials_rejected=false;
            try {
                (void)shardkv::replication::send_record({"127.0.0.1",1},1,
                    shardkv::replication::Operation::Put,"no-plaintext","no",0);
            } catch(const std::exception&) { missing_credentials_rejected=true; }
            require(::setenv("SHARDKV_REPLICA_TLS_CA",ca.c_str(),1)==0 &&
                    ::setenv("SHARDKV_REPLICA_TLS_CERT",cert.c_str(),1)==0 &&
                    ::setenv("SHARDKV_REPLICA_TLS_KEY",key.c_str(),1)==0,
                    "restore replica TLS credentials after negative test");
            require(missing_credentials_rejected,
                    "replica sender must reject missing TLS credentials instead of falling back to plaintext");
        }

        // Signed offline backup, restore, forgery, rotation, and live-node exclusion regressions.
        {
            const auto src=root/"backup-src", backup=root/"backup-image", restored=root/"backup-restored";
            const auto key_a_priv=root/"backup-key-a-private.pem",key_a_pub=root/"backup-key-a-public.pem";
            const auto key_b_priv=root/"backup-key-b-private.pem",key_b_pub=root/"backup-key-b-public.pem";
            const auto encryption_a=root/"backup-encryption-a.key",encryption_b=root/"backup-encryption-b.key";
            generate_backup_encryption_key(encryption_a,17);generate_backup_encryption_key(encryption_b,93);
            generate_backup_keypair(key_a_priv,key_a_pub);
            generate_backup_keypair(key_b_priv,key_b_pub);
            std::filesystem::create_directories(src/"engine");
            { shardkv::Engine e(src/"engine"); e.put("backup-key","durable-value"); e.flush(); }
            { std::ofstream f(src/"raft.log",std::ios::binary); f<<"raft-log-bytes"; }
            shardkv::backup::create(src,backup,key_a_priv,encryption_a);
            shardkv::backup::verify(backup,key_a_pub,encryption_a);
            { std::ifstream f(backup/"raft.log",std::ios::binary);std::string bytes((std::istreambuf_iterator<char>(f)),{});require(bytes.find("raft-log-bytes")==std::string::npos,"backup payload must not expose plaintext at rest"); }
            bool wrong_encryption_key=false;try{shardkv::backup::verify(backup,key_a_pub,encryption_b);}catch(const std::runtime_error&){wrong_encryption_key=true;}
            require(wrong_encryption_key,"backup must reject an incorrect AES-256 key");
            const auto tampered=root/"backup-tampered-ciphertext";std::filesystem::copy(backup,tampered,std::filesystem::copy_options::recursive);
            {std::fstream f(tampered/"raft.log",std::ios::binary|std::ios::in|std::ios::out);f.seekp(-1,std::ios::end);f.put('X');}
            rewrite_test_manifest_entry(tampered,"raft.log",key_a_priv);
            bool ciphertext_tamper=false;try{shardkv::backup::verify(tampered,key_a_pub,encryption_a);}catch(const std::runtime_error&){ciphertext_tamper=true;}
            require(ciphertext_tamper,"modified GCM ciphertext/tag must fail authenticated decryption even with a re-signed inventory");std::filesystem::remove_all(tampered);
            bool tampered_restore=false;
            try { shardkv::backup::restore(tampered,root/"tampered-restore",key_a_pub,encryption_a); } catch(const std::runtime_error&) { tampered_restore=true; }
            require(tampered_restore&&!std::filesystem::exists(root/"tampered-restore"),"restore must not publish data after authenticated-decryption failure");
            std::filesystem::remove_all(tampered);
            const auto symlink_manifest=root/"backup-symlink-manifest";
            std::filesystem::copy(backup,symlink_manifest,std::filesystem::copy_options::recursive);
            std::filesystem::remove(symlink_manifest/"MANIFEST.sha256");
            std::filesystem::create_symlink(backup/"MANIFEST.sha256",symlink_manifest/"MANIFEST.sha256");
            bool symlink_manifest_rejected=false;
            try { shardkv::backup::verify(symlink_manifest,key_a_pub,encryption_a); } catch(const std::runtime_error&) { symlink_manifest_rejected=true; }
            require(symlink_manifest_rejected,"backup verifier must reject symlinked signed metadata");
            std::filesystem::remove_all(symlink_manifest);

            const auto insecure_key=root/"backup-insecure-encryption.key";std::filesystem::copy_file(encryption_a,insecure_key);::chmod(insecure_key.c_str(),S_IRUSR|S_IWUSR|S_IRGRP);
            bool insecure_key_rejected=false;try{shardkv::backup::verify(backup,key_a_pub,insecure_key);}catch(const std::runtime_error&){insecure_key_rejected=true;}
            require(insecure_key_rejected,"backup utility must reject group-readable encryption keys");

            bool wrong_key=false;
            try { shardkv::backup::verify(backup,key_b_pub,encryption_a); } catch(const std::runtime_error&) { wrong_key=true; }
            require(wrong_key,"backup signed by retired key must fail under the replacement trusted key");
            const auto rotated=root/"backup-image-rotated";
            shardkv::backup::create(src,rotated,key_b_priv,encryption_b);
            shardkv::backup::verify(rotated,key_b_pub,encryption_b);
            const auto keyring=root/"backup-keyring";std::filesystem::create_directories(keyring);::chmod(keyring.c_str(),S_IRUSR|S_IWUSR|S_IXUSR);
            std::filesystem::copy_file(encryption_a,keyring/(backup_test_key_id(encryption_a)+".key"));
            std::filesystem::copy_file(encryption_b,keyring/(backup_test_key_id(encryption_b)+".key"));
            shardkv::backup::verify_with_keyring(rotated,key_b_pub,keyring);
            shardkv::backup::verify_with_keyring(backup,key_a_pub,keyring);
            const auto keyring_restore=root/"backup-keyring-restore";shardkv::backup::restore_with_keyring(rotated,keyring_restore,key_b_pub,keyring);
            { shardkv::Engine e(keyring_restore/"engine");require(e.get("backup-key")==std::optional<std::string>("durable-value"),"keyring must auto-select the signed encryption key"); }
            const auto old_keyring_restore=root/"backup-old-keyring-restore";shardkv::backup::restore_with_keyring(backup,old_keyring_restore,key_a_pub,keyring);
            { shardkv::Engine e(old_keyring_restore/"engine");require(e.get("backup-key")==std::optional<std::string>("durable-value"),"keyring must retain automatic access to backups encrypted before rotation"); }
            const auto symlink_keyring=root/"backup-keyring-symlink";std::filesystem::create_directory(symlink_keyring);::chmod(symlink_keyring.c_str(),S_IRUSR|S_IWUSR|S_IXUSR);
            std::filesystem::create_symlink(encryption_a,symlink_keyring/(backup_test_key_id(encryption_a)+".key"));
            bool keyring_symlink_rejected=false;try{shardkv::backup::verify_with_keyring(backup,key_a_pub,symlink_keyring);}catch(const std::exception&){keyring_symlink_rejected=true;}
            require(keyring_symlink_rejected,"keyring lookup must reject symlinked key files");
            const auto legacy_v3=root/"backup-legacy-v3";std::filesystem::copy(backup,legacy_v3,std::filesystem::copy_options::recursive);
            {std::ifstream in(legacy_v3/"MANIFEST.sha256",std::ios::binary);std::string data((std::istreambuf_iterator<char>(in)),{});auto nl=data.find('\n');data.replace(0,nl,"SHARDKV-BACKUP-3");std::ofstream out(legacy_v3/"MANIFEST.sha256",std::ios::binary|std::ios::trunc);out<<data;}
            resign_test_manifest(legacy_v3,key_a_priv);shardkv::backup::verify(legacy_v3,key_a_pub,encryption_a);
            bool legacy_auto_rejected=false;try{shardkv::backup::verify_with_keyring(legacy_v3,key_a_pub,keyring);}catch(const std::runtime_error&){legacy_auto_rejected=true;}
            require(legacy_auto_rejected,"legacy v3 backup must remain explicit-key only");std::filesystem::remove_all(legacy_v3);
                        // Rotation is forward-only: old archives remain recoverable with their original key pair.
            const auto old_after_rotation=root/"backup-old-after-rotation";
            shardkv::backup::verify(backup,key_a_pub,encryption_a);
            shardkv::backup::restore(backup,old_after_rotation,key_a_pub,encryption_a);
            { shardkv::Engine e(old_after_rotation/"engine");
              require(e.get("backup-key")==std::optional<std::string>("durable-value"),
                      "pre-rotation backup must remain restorable with its retained old key"); }
            bool new_backup_rejects_old_encryption_key=false;
            try { shardkv::backup::verify(rotated,key_b_pub,encryption_a); }
            catch(const std::runtime_error&) { new_backup_rejects_old_encryption_key=true; }
            require(new_backup_rejects_old_encryption_key,
                    "post-rotation backup must not silently accept the retired encryption key");
            const auto unavailable_key=root/"backup-encryption-key-lost.key";
            bool lost_key_fails_closed=false;
            try { shardkv::backup::restore(backup,root/"lost-key-restore",key_a_pub,unavailable_key); }
            catch(const std::exception&) { lost_key_fails_closed=true; }
            require(lost_key_fails_closed&&!std::filesystem::exists(root/"lost-key-restore"),
                    "missing encryption key must fail closed without publishing partial restored data");
            bool retired_key=false;
            try { shardkv::backup::verify(rotated,key_a_pub,encryption_b); } catch(const std::runtime_error&) { retired_key=true; }
            require(retired_key,"backup signed after key rotation must reject the retired public key");
            bool wrong_restore_key=false;
            try { shardkv::backup::restore(backup,root/"wrong-key-restore",key_b_pub,encryption_a); }
            catch(const std::runtime_error&) { wrong_restore_key=true; }
            require(wrong_restore_key&&!std::filesystem::exists(root/"wrong-key-restore"),
                    "restore must reject an untrusted signing key before publishing data");
            bool nested_create=false;
            try { shardkv::backup::create(src,src/"nested-backup",key_a_priv,encryption_a); }
            catch(const std::runtime_error&) { nested_create=true; }
            require(nested_create&&!std::filesystem::exists(src/"nested-backup"),
                    "backup must reject a destination nested inside its source before creating it");
            bool nested_restore=false;
            try { shardkv::backup::restore(backup,backup/"nested-restore",key_a_pub,encryption_a); }
            catch(const std::runtime_error&) { nested_restore=true; }
            require(nested_restore&&!std::filesystem::exists(backup/"nested-restore"),
                    "restore must reject a destination nested inside its backup before creating it");
            const auto forged=root/"backup-forged-manifest";
            std::filesystem::copy(backup,forged,std::filesystem::copy_options::recursive);
            { std::fstream m(forged/"MANIFEST.sha256",std::ios::binary|std::ios::in|std::ios::out);
              m.seekp(0);m.put('X'); }
            bool forged_rejected=false;
            try { shardkv::backup::verify(forged,key_a_pub,encryption_a); }
            catch(const std::runtime_error&) { forged_rejected=true; }
            require(forged_rejected,"forged manifest must fail Ed25519 signature verification");
            std::filesystem::remove_all(forged);
            const auto hostile=root/"backup-hostile";
            std::filesystem::copy(backup,hostile,std::filesystem::copy_options::recursive);
            { std::ofstream m(hostile/"MANIFEST.sha256",std::ios::trunc);
              m<<"SHARDKV-BACKUP-3\n"<<std::string(64,'0')<<" 1 "<<std::quoted("../escape")<<"\n"; }
            resign_test_manifest(hostile,key_a_priv);
            bool traversal=false;
            try { shardkv::backup::verify(hostile,key_a_pub,encryption_a); } catch(const std::runtime_error&) { traversal=true; }
            require(traversal,"backup verification must reject forged manifest path traversal");
            std::filesystem::remove_all(hostile);
            const auto linked=root/"backup-symlink";
            std::filesystem::copy(backup,linked,std::filesystem::copy_options::recursive);
            std::filesystem::create_symlink(linked/"raft.log",linked/"external-link");
            bool symlink_rejected=false;
            try { shardkv::backup::verify(linked,key_a_pub,encryption_a); } catch(const std::runtime_error&) { symlink_rejected=true; }
            require(symlink_rejected,"backup verification must reject symlink entries");
            std::filesystem::remove_all(linked);
            shardkv::backup::restore(backup,restored,key_a_pub,encryption_a);
            { shardkv::Engine e(restored/"engine");
              require(e.get("backup-key")==std::optional<std::string>("durable-value"),
                      "restored engine must recover durable keyspace"); }
            require(std::filesystem::file_size(restored/"raft.log")==14,
                    "restore must preserve Raft log bytes");
            bool overwrite=false;
            try { shardkv::backup::restore(backup,restored,key_a_pub,encryption_a); } catch(const std::runtime_error&) { overwrite=true; }
            require(overwrite,"restore must refuse to overwrite existing node data");
            { std::fstream f(backup/"raft.log",std::ios::binary|std::ios::in|std::ios::out); f.seekp(0); f.put('X'); }
            bool corrupt=false;
            try { shardkv::backup::verify(backup,key_a_pub,encryption_a); } catch(const std::runtime_error&) { corrupt=true; }
            require(corrupt,"backup verification must reject modified durable files");
            const auto live=root/"backup-live"; std::filesystem::create_directories(live/"engine");
            { shardkv::Engine e(live/"engine"); bool refused=false;
              try { shardkv::backup::create(live,root/"backup-live-image",key_a_priv,encryption_a); }
              catch(const std::runtime_error&) { refused=true; }
              require(refused,"backup must refuse while node engine lock is held"); }
        }
        test_raft_joint_configuration();
        test_raft_disk_write_failures_preserve_durable_state(root);
        test_raft_fsync_and_rename_failures_preserve_recoverable_state(root);
        test_raft_process_crash_recovery_and_suffix_repair(root);
        test_raft_vote_persistence_across_crash(root);
        test_raft_sigkill_during_live_replication(root);
        test_raft_independent_node_sigkill_and_catchup(root/"raft-independent-node-sigkill");
        test_raft_leader_loss_failover_committed_consistency(root);
        test_raft_snapshot_crash_window_recovery(root);
        test_raft_snapshot_install_crash_windows(root);
        test_raft_persistent_store_corruption_rejection(root);
        test_raft_unavailable_follower_catchup(root/"raft-unavailable-follower");
        test_raft_reordered_vote_responses_and_stale_term_messages(root);
        test_raft_reordered_append_entries_preserves_committed_suffix(root/"raft-reordered-append");
        test_raft_leader_isolation_forced_reelection_and_recovery(root/"raft-leader-isolation");
        test_raft_symmetric_partition_and_healing(root/"raft-symmetric-partition");
        test_raft_delayed_rpc_delivery_and_recovery(root/"raft-delayed-rpc");
        test_live_joint_membership_replacement_and_restart(root);
        test_joint_configuration_leader_failover_and_resume(root);
        test_live_non_voter_bootstrap_and_voter_addition(root);
        test_raft_durable_learner_restart_recovery(root);
        test_raft_joint_election_quorum(root);
        test_non_voter_bootstrap_does_not_vote(root);
        test_raft_configuration_durability(root/"raft-config-test");
        test_committed_raft_configuration_log_entry(root/"raft-config-entry-test");
        test_replay_committed_configuration_after_restart(root);
        test_snapshot_restores_voter_configuration(root/"raft-snapshot-config-test");
        test_follower_activates_configuration_on_append_entries(root);
        test_runtime_activates_committed_configuration(root/"raft-runtime-config-test");

        test_joint_consensus_commit_quorum(root/"raft-joint-quorum-test");
        test_resumable_snapshot_staging(root/"raft-transfer-test");
        {
            using namespace shardkv::replication;
            const auto log_path=root/"raft"/"append-log.bin";
            const auto metadata_path=root/"raft"/"append-meta.bin";
            const auto commit_path=root/"raft"/"append-commit.bin";
            {
                RaftMetadataStore metadata(metadata_path);
                RaftLog log(log_path);
                RaftCommitIndexStore commit_index(commit_path);
                AppendEntriesHandler handler(metadata,log,commit_index);
                auto response=handler.handle({1,"leader-a",0,0,{{1,"SET a 1"},{1,"SET b 2"}},1});
                require(response.success&&response.term==1&&response.match_index==2,
                        "AppendEntries should append a valid initial leader suffix");
                require(log.last_index()==2&&log.last_term()==1,
                        "Raft log should expose its durable last index and term");
                require(handler.commit_index()==1,
                        "follower commit index must advance only to leaderCommit and local last index");
                response=handler.handle({2,"leader-a",1,1,{{1,"SET b 2"},{2,"SET c 3"}},1});
                require(response.success&&log.last_index()==3&&log.last_term()==2,
                        "matching entries should be retained and new suffix appended");
                require(handler.commit_index()==1,
                        "commit index must be bounded by leaderCommit");
                response=handler.handle({2,"leader-a",1,99,{},3});
                require(!response.success,
                        "AppendEntries must reject a mismatched previous-log term");
                response=handler.handle({2,"leader-a",4,2,{},3});
                require(!response.success,
                        "AppendEntries must reject a previous-log index beyond local end");
                response=handler.handle({1,"stale-leader",0,0,{},3});
                require(!response.success&&response.term==2,
                        "AppendEntries must reject stale leader terms");
                response=handler.handle({3,"leader-b",1,1,{{2,"SET b replacement"}},3});
                require(response.success&&log.last_index()==2&&log.last_term()==2,
                        "uncommitted conflicting suffix must be truncated and replaced");
                require(handler.commit_index()==2,
                        "commit index must never exceed the resulting local log end");
                response=handler.handle({3,"leader-b",1,1,{{1,"SET b invalid"}},3});
                require(!response.success&&log.last_index()==2&&handler.commit_index()==2,
                        "AppendEntries must not overwrite an already committed entry");
            }
            {
                RaftLog recovered(log_path);
                require(recovered.last_index()==2&&recovered.term_at(2)==2,
                        "Raft log suffix replacement must survive restart");
                require(recovered.entries_from(2).front().command=="SET b replacement",
                        "recovered replacement entry must preserve command bytes");
            }
            {
                RaftMetadataStore metadata(metadata_path);
                RaftLog log(log_path);
                RaftCommitIndexStore commit_index(commit_path);
                AppendEntriesHandler recovered(metadata, log, commit_index);
                require(recovered.commit_index() == 2,
                        "follower commit index must survive handler and process restart");
                bool rollback_rejected = false;
                try { commit_index.persist(1); }
                catch (const std::invalid_argument&) { rollback_rejected = true; }
                require(rollback_rejected, "durable Raft commit index must reject rollback");
            }



        {
            using namespace shardkv::replication;
            const auto install_root=root/"raft-install-receiver";
            shardkv::Engine follower_engine(install_root/"engine");
            follower_engine.put("stale","remove-me");
            RaftMetadataStore follower_metadata(install_root/"metadata.bin");
            RaftLog follower_log(install_root/"raft.log");
            RaftCommitIndexStore follower_commit(install_root/"commit.bin");
            RaftCommitIndexStore follower_applied(install_root/"applied.bin");
            RaftSnapshotStore follower_snapshots(install_root/"snapshot.bin");
            RaftStateMachine follower_machine(follower_engine,follower_applied);
            AppendEntriesHandler follower_append(follower_metadata,follower_log,follower_commit,follower_machine);
            RaftNode follower("follower",{"leader"},follower_metadata,follower_log,follower_append);
            follower_log.replace_suffix(1,{{1,"SET old value"},{2,"SET replaced value"},{3,"SET suffix retained"}});
            RaftSnapshot incoming;
            incoming.last_included_index=2;incoming.last_included_term=2;
            const auto put32=[](std::vector<std::uint8_t>&out,std::uint32_t v){
                for(int shift=24;shift>=0;shift-=8)out.push_back(static_cast<std::uint8_t>((v>>shift)&0xffU));
            };
            put32(incoming.state,5);
            incoming.state.insert(incoming.state.end(),{'a','l','p','h','a'});
            put32(incoming.state,5);
            incoming.state.insert(incoming.state.end(),{'v','a','l','u','e'});
            RaftRpcServer rpc_server(unused_port(),follower,follower_snapshots);
            rpc_server.start();
            const RaftEndpoint endpoint{"127.0.0.1",rpc_server.port()};
            const auto installed=send_install_snapshot(endpoint,{2,"leader",incoming});
            require(installed.success&&installed.term==2&&installed.last_included_index==2,
                    "follower should acknowledge a valid current-term snapshot");
            require(follower_engine.get("alpha")=="value"&&!follower_engine.get("stale"),
                    "snapshot installation must replace the follower's complete keyspace");
            require(follower_log.base_index()==2&&follower_log.base_term()==2&&follower_log.last_index()==3&&
                    follower_log.entries_from(3).front().command=="SET suffix retained",
                    "matching snapshot installation must compact only the covered log prefix");
            require(follower_commit.value()==2&&follower_applied.value()==2,
                    "snapshot installation must durably advance commit and applied indexes");
            const auto stale=send_install_snapshot(endpoint,{1,"leader",incoming});
            require(!stale.success&&stale.term==2,"follower must reject stale-term snapshot installation");
            (void)follower.begin_election();
            RaftSnapshot future_term=incoming;future_term.last_included_term=5;
            bool future_term_rejected=false;
            try{(void)send_install_snapshot(endpoint,{4,"leader",future_term});}
            catch(const std::runtime_error&){future_term_rejected=true;}
            require(future_term_rejected&&follower.role()==RaftRole::Follower&&follower.current_term()==4,
                    "higher-term InstallSnapshot must force step-down even when its boundary is invalid");
            rpc_server.stop();
        }

        {
            using namespace shardkv::replication;
            const auto install_root=root/"raft-install-receiver";
            shardkv::Engine recovered_engine(install_root/"engine");
            RaftMetadataStore recovered_metadata(install_root/"metadata.bin");
            RaftLog recovered_log(install_root/"raft.log");
            RaftCommitIndexStore recovered_commit(install_root/"commit.bin");
            RaftCommitIndexStore recovered_applied(install_root/"applied.bin");
            RaftSnapshotStore recovered_snapshots(install_root/"snapshot.bin");
            RaftStateMachine recovered_machine(recovered_engine,recovered_applied,recovered_snapshots);
            AppendEntriesHandler recovered_append(recovered_metadata,recovered_log,recovered_commit,recovered_machine);
            require(recovered_engine.get("alpha")=="value"&&!recovered_engine.get("stale"),
                    "installed snapshot keyspace must survive follower restart");
            require(recovered_log.base_index()==2&&recovered_log.base_term()==2&&
                    recovered_log.last_index()==3&&recovered_commit.value()==2&&recovered_applied.value()==2,
                    "snapshot boundary, commit index, and applied index must recover consistently");
            require(recovered_log.entries_from(3).front().command=="SET suffix retained",
                    "follower restart must retain the log suffix after the installed snapshot");
        }

        {
            using namespace shardkv::replication;
            const auto compact_path=root/"raft-compact"/"raft.log";
            {
                RaftLog log(compact_path);
                log.replace_suffix(1,{{1,"SET a one"},{1,"SET b two"},{2,"SET c three"},{2,"SET d four"}});
                log.compact_prefix(2,1);
                require(log.base_index()==2&&log.base_term()==1&&log.last_index()==4,
                        "Raft compaction must advance the durable base without changing the log end");
                require(log.term_at(2)==1&&log.term_at(3)==2&&log.entries_from(3).front().command=="SET c three",
                        "compacted log must retain the boundary term and later entries");
                bool compacted_prefix_rejected=false;
                try{(void)log.entries_from(2);}catch(const std::out_of_range&){compacted_prefix_rejected=true;}
                require(compacted_prefix_rejected,"compacted entries must not be exposed as retained entries");
                bool wrong_term_rejected=false;
                try{log.compact_prefix(3,1);}catch(const std::invalid_argument&){wrong_term_rejected=true;}
                require(wrong_term_rejected,"compaction must reject a mismatched boundary term");
            }
            {
                RaftLog recovered(compact_path);
                require(recovered.base_index()==2&&recovered.base_term()==1&&recovered.last_index()==4,
                        "compacted Raft log base and suffix must survive restart");
                require(recovered.term_at(4)==2&&recovered.entries_from(4).front().command=="SET d four",
                        "recovered compacted suffix must preserve global Raft indexes");
                recovered.replace_suffix(4,{{3,"SET d replacement"}});
                require(recovered.last_index()==4&&recovered.term_at(4)==3,
                        "suffix replacement must remain correctly indexed after compaction");
            }
            const auto install_path=root/"raft-compact-install"/"raft.log";
            {
                RaftLog log(install_path);
                log.replace_suffix(1,{{1,"SET old value"},{2,"SET stale value"}});
                log.install_snapshot_boundary(8,4);
                require(log.base_index()==8&&log.base_term()==4&&log.last_index()==8&&log.entries().empty(),
                        "installing a non-matching snapshot must discard the old suffix at a global boundary");
                require(log.term_at(8)==4&&log.term_at(7)==std::numeric_limits<std::uint64_t>::max(),
                        "installed snapshot boundary must define the retained log's global index range");
                bool rollback_rejected=false;
                try{log.install_snapshot_boundary(7,3);}catch(const std::invalid_argument&){rollback_rejected=true;}
                require(rollback_rejected,"snapshot boundary installation must reject rollback");
            }
            {
                RaftLog recovered(install_path);
                require(recovered.base_index()==8&&recovered.base_term()==4&&recovered.last_index()==8,
                        "installed snapshot boundary must survive log restart");
                recovered.replace_suffix(9,{{5,"SET after snapshot value"}});
                require(recovered.last_index()==9&&recovered.term_at(9)==5,
                        "new entries must append after the installed snapshot's global boundary");
            }
        }

        {
            using namespace shardkv::replication;
            const auto snapshot_root=root/"raft-state-snapshot";
            const auto log_path_for_snapshot=snapshot_root/"raft.log";
            const auto snapshot_path_for_state=snapshot_root/"raft-snapshot.bin";
            const auto source_engine_path=snapshot_root/"source-engine";
            {
                shardkv::Engine source_engine(source_engine_path);
                RaftCommitIndexStore source_applied(snapshot_root/"source-applied.bin");
                RaftLog source_log(log_path_for_snapshot);
                source_log.replace_suffix(1,{{1,"SET alpha one"},{1,"SET beta two"},{2,"DELETE alpha"}});
                RaftStateMachine source_machine(source_engine,source_applied);
                require(source_machine.apply_committed(source_log,3)==3,"source state machine should apply committed snapshot prefix");
                RaftSnapshotStore snapshot_store(snapshot_path_for_state);
                const auto created=source_machine.create_snapshot(source_log,snapshot_store);
                require(created.last_included_index==3&&created.last_included_term==2,
                        "snapshot must record exact applied log boundary and term");
                require(source_machine.last_applied()==3,"snapshot creation must not change lastApplied");
            }
            const auto restored_engine_path=snapshot_root/"restored-engine";
            {
                shardkv::Engine restored_engine(restored_engine_path);
                RaftCommitIndexStore restored_applied(snapshot_root/"restored-applied.bin");
                RaftSnapshotStore snapshot_store(snapshot_path_for_state);
                RaftStateMachine restored_machine(restored_engine,restored_applied,snapshot_store);
                require(restored_machine.last_applied()==3,"startup must advance lastApplied to restored snapshot boundary");
                require(!restored_machine.get("alpha")&&restored_machine.get("beta")=="two",
                        "startup must restore exact snapshot keyspace");
                RaftLog source_log(log_path_for_snapshot);
                require(restored_machine.apply_committed(source_log,3)==0,"replaying snapshotted prefix must be a no-op");
            }
            {
                shardkv::Engine recovered_engine(restored_engine_path);
                require(!recovered_engine.get("alpha")&&recovered_engine.get("beta")=="two",
                        "installed snapshot state must survive Engine restart");
            }
            bool rollback_rejected=false;
            {
                shardkv::Engine restored_engine(snapshot_root/"rollback-engine");
                RaftCommitIndexStore restored_applied(snapshot_root/"rollback-applied.bin");
                RaftSnapshotStore snapshot_store(snapshot_path_for_state);
                RaftStateMachine machine(restored_engine,restored_applied,snapshot_store);
                try{machine.restore_snapshot({2,1,{}},snapshot_store);}
                catch(const std::invalid_argument&){rollback_rejected=true;}
            }
            require(rollback_rejected,"snapshot restore must reject applied-index rollback");
        }

        {
            using namespace shardkv::replication;
            const auto snapshot_path = root / "raft-snapshot" / "state.bin";
            const RaftSnapshot first{12, 4, {'s', 't', 'a', 't', 'e', 0, 'x'}};
            {
                RaftSnapshotStore store(snapshot_path);
                require(!store.load().has_value(), "new Raft snapshot store should be empty");
                store.persist(first);
                require(store.load() == std::optional<RaftSnapshot>(first),
                        "Raft snapshot store should expose the published snapshot");
                store.persist(first);
                bool rollback_rejected = false;
                try { store.persist({11, 4, {'o', 'l', 'd'}}); }
                catch (const std::invalid_argument&) { rollback_rejected = true; }
                require(rollback_rejected, "Raft snapshot store must reject index rollback");
                bool same_index_rejected = false;
                try { store.persist({12, 4, {'x'}}); }
                catch (const std::invalid_argument&) { same_index_rejected = true; }
                require(same_index_rejected, "Raft snapshot store must reject conflicting same-index data");
                store.persist({18, 6, {'n', 'e', 'w'}});
            }
            {
                RaftSnapshotStore recovered(snapshot_path);
                require(recovered.load() == std::optional<RaftSnapshot>(
                            RaftSnapshot{18, 6, {'n', 'e', 'w'}}),
                        "Raft snapshot metadata and opaque state must survive restart");
            }
            const auto corrupt_path = root / "raft-snapshot" / "corrupt.bin";
            std::filesystem::copy_file(snapshot_path, corrupt_path);
            {
                std::fstream file(corrupt_path, std::ios::binary | std::ios::in | std::ios::out);
                file.seekg(30);
                char byte{};
                file.get(byte);
                file.seekp(30);
                file.put(static_cast<char>(byte ^ 0x40));
            }
            bool checksum_rejected = false;
            try { RaftSnapshotStore corrupt(corrupt_path); }
            catch (const std::runtime_error&) { checksum_rejected = true; }
            require(checksum_rejected, "Raft snapshot recovery must reject checksum corruption");
            const auto truncated_path = root / "raft-snapshot" / "truncated.bin";
            std::filesystem::copy_file(snapshot_path, truncated_path);
            std::filesystem::resize_file(truncated_path, 10);
            bool truncation_rejected = false;
            try { RaftSnapshotStore truncated(truncated_path); }
            catch (const std::runtime_error&) { truncation_rejected = true; }
            require(truncation_rejected, "Raft snapshot recovery must reject truncated files");
        }

            const auto damaged_commit=root/"raft"/"damaged-commit.bin";
            std::filesystem::copy_file(commit_path, damaged_commit);
            {
                std::fstream file(damaged_commit, std::ios::binary | std::ios::in | std::ios::out);
                file.seekg(7); char byte{}; file.get(byte); file.seekp(7);
                file.put(static_cast<char>(byte ^ 1));
            }
            bool bad_commit_rejected = false;
            try { RaftCommitIndexStore corrupt(damaged_commit); }
            catch (const std::runtime_error&) { bad_commit_rejected = true; }
            require(bad_commit_rejected, "Raft commit index recovery must reject checksum corruption");
            const auto damaged=root/"raft"/"damaged-log.bin";
            std::filesystem::copy_file(log_path,damaged);
            {
                std::fstream file(damaged,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(12);char byte{};file.get(byte);file.seekp(12);file.put(static_cast<char>(byte^1));
            }
            bool rejected=false;
            try { RaftLog corrupt(damaged); } catch(const std::runtime_error&) { rejected=true; }
            require(rejected,"Raft log recovery must reject checksum corruption");
        }


        {
            using namespace shardkv::replication;
            const auto state_dir = root / "raft-state-machine";
            const auto log_path = state_dir / "raft.log";
            const auto applied_path = state_dir / "applied.bin";
            const auto engine_dir = state_dir / "engine";
            std::filesystem::create_directories(state_dir);
            {
                RaftLog log(log_path);
                log.replace_suffix(1, {{1, "SET account balance 125"}, {1, "SET greeting hello world"}, {1, "DELETE obsolete"}});
                shardkv::Engine engine(engine_dir);
                RaftCommitIndexStore applied(applied_path);
                RaftStateMachine machine(engine, applied);
                require(machine.apply_committed(log, 2) == 2,
                        "state machine must apply only the committed prefix");
                require(engine.get("account") == "balance 125" &&
                        engine.get("greeting") == "hello world",
                        "state machine SET must preserve spaces in values");
                require(machine.last_applied() == 2,
                        "state machine must durably record its applied index");
                require(machine.apply_committed(log, 2) == 0,
                        "reapplying an already applied prefix must be a no-op");
            }
            {
                RaftLog log(log_path);
                shardkv::Engine engine(engine_dir);
                RaftCommitIndexStore applied(applied_path);
                RaftStateMachine machine(engine, applied);
                require(machine.apply_committed(log, 3) == 1,
                        "state machine must continue from its durable applied index after restart");
                require(!engine.get("obsolete"),
                        "state machine DELETE must remove the key");
                require(machine.last_applied() == 3,
                        "state machine applied index must survive restart");
                bool rejected = false;
                try { (void)machine.apply_committed(log, 4); }
                catch (const std::out_of_range&) { rejected = true; }
                require(rejected, "state machine must reject commits beyond the recovered log");
            }
            {
                RaftLog log(log_path);
                log.replace_suffix(4, {{1, "INVALID command"}});
                shardkv::Engine engine(engine_dir);
                RaftCommitIndexStore applied(applied_path);
                RaftStateMachine machine(engine, applied);
                bool rejected = false;
                try { (void)machine.apply_committed(log, 4); }
                catch (const std::invalid_argument&) { rejected = true; }
                require(rejected && machine.last_applied() == 3,
                        "unsupported commands must not advance the applied index");
            }
        }

        {
            using namespace shardkv::replication;
            const auto apply_dir = root / "append-apply";
            const auto log_path = apply_dir / "raft.log";
            const auto metadata_path = apply_dir / "metadata.bin";
            const auto commit_path = apply_dir / "commit.bin";
            const auto applied_path = apply_dir / "applied.bin";
            const auto engine_dir = apply_dir / "engine";
            std::filesystem::create_directories(apply_dir);
            {
                RaftMetadataStore metadata(metadata_path);
                RaftLog log(log_path);
                RaftCommitIndexStore commit(commit_path);
                RaftCommitIndexStore applied(applied_path);
                shardkv::Engine engine(engine_dir);
                RaftStateMachine machine(engine, applied);
                AppendEntriesHandler handler(metadata, log, commit, machine);
                const auto response = handler.handle(
                    {1, "leader-apply", 0, 0,
                     {{1, "SET replicated durable-value"}, {1, "DELETE removed-key"}}, 2});
                require(response.success && handler.commit_index() == 2,
                        "AppendEntries should durably commit a follower prefix");
                require(engine.get("replicated") == "durable-value",
                        "AppendEntries must apply committed SET entries to the engine");
                require(machine.last_applied() == 2,
                        "AppendEntries must advance the durable applied index");
            }
            {
                RaftMetadataStore metadata(metadata_path);
                RaftLog log(log_path);
                RaftCommitIndexStore commit(commit_path);
                RaftCommitIndexStore applied(applied_path);
                shardkv::Engine engine(engine_dir);
                RaftStateMachine machine(engine, applied);
                AppendEntriesHandler recovered(metadata, log, commit, machine);
                require(recovered.commit_index() == 2 && machine.last_applied() == 2,
                        "follower restart must recover commit and applied indexes");
                require(engine.get("replicated") == "durable-value",
                        "follower restart must retain committed engine state");
            }
        }

        {
            using namespace shardkv::replication;
            const auto vote_path = root / "raft" / "request-vote.bin";
            RaftMetadataStore metadata(vote_path);
            RequestVoteHandler handler(metadata);

            auto response = handler.handle({1, "candidate-a", 4, 2}, 4, 2);
            require(response.term == 1 && response.vote_granted,
                    "up-to-date candidate should receive the first vote in a term");
            response = handler.handle({1, "candidate-b", 5, 2}, 4, 2);
            require(!response.vote_granted && response.term == 1,
                    "node must not grant a second vote in the same term");

            response = handler.handle({1, "candidate-a", 3, 2}, 4, 2);
            require(!response.vote_granted,
                    "candidate with a shorter log must not receive a vote");
            response = handler.handle({1, "candidate-a", 1, 3}, 4, 2);
            require(response.vote_granted,
                    "higher last-log term makes a candidate log more up-to-date");

            response = handler.handle({2, "candidate-old-log", 1, 1}, 4, 2);
            require(!response.vote_granted && response.term == 2,
                    "higher request term must be persisted even when its log is stale");
            require(metadata.state().current_term == 2 && !metadata.state().voted_for,
                    "higher term must clear the previous term vote durably");

            response = handler.handle({1, "candidate-a", 99, 99}, 4, 2);
            require(!response.vote_granted && response.term == 2,
                    "stale-term vote requests must be rejected");

            response = handler.handle({2, "candidate-c", 4, 2}, 4, 2);
            require(response.vote_granted,
                    "node may vote in the new term after rejecting a stale log");
            {
                RaftMetadataStore recovered(vote_path);
                require(recovered.state().current_term == 2 &&
                        recovered.state().voted_for == std::string("candidate-c"),
                        "granted RequestVote must survive restart");
            }
        }

        {
            using namespace shardkv::replication;
            const auto now=RaftElectionTimer::Clock::time_point{};
            RaftElectionTimer timer(std::chrono::milliseconds(100),
                                    std::chrono::milliseconds(200),42);
            timer.reset(now);
            require(!timer.expired(now+std::chrono::milliseconds(99)),
                    "randomized election timer must not expire before its minimum");
            require(timer.expired(now+std::chrono::milliseconds(200)),
                    "randomized election timer must expire by its maximum");
            const auto progress_dir=root/"raft-progress";
            std::filesystem::create_directories(progress_dir);
            RaftLog log(progress_dir/"log.bin");
            RaftCommitIndexStore commit(progress_dir/"commit.bin");
            log.replace_suffix(1,{{1,"SET x one"},{2,"SET x two"},{2,"SET y three"}});
            RaftReplicationProgress progress("n1",{"n2","n3"},log,commit);
            progress.become_leader(2);
            require(progress.next_index("n2")==4,
                    "new leader must initialize peer nextIndex after local log end");
            progress.record_success("n2",3);
            require(progress.advance_commit()==3,
                    "leader plus one follower must form a majority in a three-node cluster");
            progress.record_success("n3",2);
            require(progress.advance_commit()==3,
                    "additional follower acknowledgement must not roll back a durable commit");
            require(commit.value()==3,"leader commit index must be durable");
        }

        {
            using namespace shardkv::replication;
            const auto p1=unused_port(),p2=unused_port(),p3=unused_port();
            const auto endpoint=[](std::uint16_t p){return RaftEndpoint{"127.0.0.1",p};};
            TestRaftRuntimeNode n1(root/"cluster-n1","n1",{"n2","n3"},
                {{"n2",endpoint(p2)},{"n3",endpoint(p3)}},p1);
            TestRaftRuntimeNode n2(root/"cluster-n2","n2",{"n1","n3"},
                {{"n1",endpoint(p1)},{"n3",endpoint(p3)}},p2);
            TestRaftRuntimeNode n3(root/"cluster-n3","n3",{"n1","n2"},
                {{"n1",endpoint(p1)},{"n2",endpoint(p2)}},p3);
            n1.runtime.start();n2.runtime.start();n3.runtime.start();
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
            while(std::chrono::steady_clock::now()<deadline &&
                  static_cast<int>(n1.runtime.is_leader())+
                  static_cast<int>(n2.runtime.is_leader())+
                  static_cast<int>(n3.runtime.is_leader())!=1)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            require(static_cast<int>(n1.runtime.is_leader())+
                    static_cast<int>(n2.runtime.is_leader())+
                    static_cast<int>(n3.runtime.is_leader())==1,
                    "three-node cluster must elect exactly one leader");
            TestRaftRuntimeNode* leader=n1.runtime.is_leader()?&n1:(n2.runtime.is_leader()?&n2:&n3);
            TestRaftRuntimeNode* initial_follower=leader==&n1?&n2:&n1;
            bool follower_read_rejected=false;
            try { (void)initial_follower->runtime.linearizable_get("cluster"); }
            catch(const std::runtime_error&) { follower_read_rejected=true; }
            require(follower_read_rejected,"followers must reject reads without a leader quorum barrier");
            require(shardkv::execute_command(initial_follower->runtime,initial_follower->engine,
                    shardkv::parse_command("GET cluster")).starts_with("NOT_LEADER leader_id="),
                    "client protocol must return a leader hint for follower reads");
            require(shardkv::execute_command(leader->runtime,leader->engine,
                    shardkv::parse_command("SET cluster replicated"))=="OK",
                    "client SET must return only after durable quorum commit");
            require(leader->runtime.linearizable_get("cluster").value_or("")=="replicated",
                    "leader linearizable read must return committed state after quorum confirmation");
            const auto replication_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
            while(std::chrono::steady_clock::now()<replication_deadline &&
                  !(n1.engine.get("cluster")=="replicated"&&
                    n2.engine.get("cluster")=="replicated"&&
                    n3.engine.get("cluster")=="replicated"))
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            require(n1.engine.get("cluster")=="replicated"&&
                    n2.engine.get("cluster")=="replicated"&&
                    n3.engine.get("cluster")=="replicated",
                    "committed Raft write must eventually apply on all three nodes");

            // Take one follower offline, compact the leader's committed prefix,
            // then verify InstallSnapshot followed by AppendEntries catch-up.
            initial_follower->runtime.stop();
            require(shardkv::execute_command(leader->runtime,leader->engine,
                    shardkv::parse_command("SET snapshot-key snapshot-value"))=="OK",
                    "leader must continue committing while one follower is offline");
            // Force the live RPC path to use multiple 1 MiB chunks.
            const std::string snapshot_payload(100U*1024U,'s');
            // Seed the backing engine directly: this test targets snapshot
            // transport, not the latency of fourteen separate proposals.
            for(int i=0;i<14;++i)
                leader->engine.put("chunked-"+std::to_string(i),snapshot_payload);
            const auto snapshot=leader->machine.create_snapshot(leader->log,leader->snapshots);
            require(snapshot.last_included_index>0&&snapshot.last_included_index==leader->runtime.last_applied(),
                    "leader snapshot must cover its complete applied prefix");
            leader->log.compact_prefix(snapshot.last_included_index,snapshot.last_included_term);
            initial_follower->runtime.start();
            const auto snapshot_catchup_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
            while(std::chrono::steady_clock::now()<snapshot_catchup_deadline &&
                  (initial_follower->engine.get("snapshot-key")!="snapshot-value"||
                   initial_follower->log.base_index()!=snapshot.last_included_index||
                   initial_follower->runtime.commit_index()<snapshot.last_included_index||
                   initial_follower->runtime.last_applied()<snapshot.last_included_index))
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            if(initial_follower->engine.get("snapshot-key")!="snapshot-value"||
               initial_follower->log.base_index()!=snapshot.last_included_index) {
                throw std::runtime_error("snapshot catch-up failed: snapshot="+std::to_string(snapshot.last_included_index)+
                    " follower_base="+std::to_string(initial_follower->log.base_index())+
                    " follower_last="+std::to_string(initial_follower->log.last_index())+
                    " follower_commit="+std::to_string(initial_follower->runtime.commit_index())+
                    " handler_commit="+std::to_string(initial_follower->append.commit_index())+
                    " follower_applied="+std::to_string(initial_follower->runtime.last_applied())+
                    " key_present="+std::to_string(initial_follower->engine.get("snapshot-key").has_value()));
            }
            require(initial_follower->engine.get("chunked-13")==snapshot_payload,
                    "multi-megabyte snapshot must transfer all chunks without truncation");
            require(shardkv::execute_command(leader->runtime,leader->engine,
                    shardkv::parse_command("SET after-snapshot replicated"))=="OK",
                    "leader must append new entries after snapshot transfer");
            const auto suffix_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
            while(std::chrono::steady_clock::now()<suffix_deadline &&
                  initial_follower->engine.get("after-snapshot")!="replicated")
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            require(initial_follower->engine.get("after-snapshot")=="replicated",
                    "lagging follower must resume AppendEntries after snapshot installation");
            leader->runtime.stop();
            TestRaftRuntimeNode* survivors[2];std::size_t count=0;
            for(auto* candidate:{&n1,&n2,&n3})if(candidate!=leader)survivors[count++]=candidate;
            const auto failover_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
            while(std::chrono::steady_clock::now()<failover_deadline &&
                  !(survivors[0]->runtime.is_leader()||survivors[1]->runtime.is_leader()))
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            require(survivors[0]->runtime.is_leader()!=survivors[1]->runtime.is_leader(),
                    "remaining majority must elect exactly one replacement leader");
            auto* replacement=survivors[0]->runtime.is_leader()?survivors[0]:survivors[1];
            require(shardkv::execute_command(replacement->runtime,replacement->engine,
                    shardkv::parse_command("SET failover recovered"))=="OK",
                    "client SET must commit through the replacement leader");
            const auto failover_apply_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
            while(std::chrono::steady_clock::now()<failover_apply_deadline &&
                  !(survivors[0]->engine.get("failover")=="recovered"&&
                    survivors[1]->engine.get("failover")=="recovered"))
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            require(survivors[0]->engine.get("failover")=="recovered"&&
                    survivors[1]->engine.get("failover")=="recovered",
                    "post-failover committed write must eventually apply on both survivors");
            auto* isolated_follower=replacement==survivors[0]?survivors[1]:survivors[0];
            isolated_follower->runtime.stop();
            bool minority_read_rejected=false;
            try { (void)replacement->runtime.linearizable_get("failover"); }
            catch(const std::runtime_error&) { minority_read_rejected=true; }
            require(minority_read_rejected,"leader must fail closed when it cannot confirm a read quorum");
            n1.runtime.stop();n2.runtime.stop();n3.runtime.stop();
        }

        {
            using namespace shardkv::replication;
            TestRaftRuntimeNode single(root/"cluster-single","solo",{}, {},unused_port(),1);
            single.runtime.start();
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
            while(!single.runtime.is_leader()&&std::chrono::steady_clock::now()<deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            require(single.runtime.is_leader(),"single-node Raft runtime must elect itself");
            require(!single.runtime.linearizable_get("missing").has_value(),
                    "single-node leader must serve a linearizable missing-key read");
            require(single.runtime.propose("SET solo ready")==2,
                    "single-node runtime must commit its first client write after its no-op barrier");
            const auto auto_snapshot=single.snapshots.load();
            require(auto_snapshot&&auto_snapshot->last_included_index==2&&single.log.base_index()==2,
                    "leader must automatically snapshot and compact after the configured entry threshold");
            require(single.runtime.linearizable_get("solo").value_or("")=="ready",
                    "single-node linearizable read must observe the committed write");
            single.runtime.stop();
        }

        {
            using namespace shardkv::replication;
            const auto node_dir = root / "raft-node-election";
            std::filesystem::create_directories(node_dir);
            RaftMetadataStore metadata(node_dir / "metadata.bin");
            RaftLog log(node_dir / "log.bin");
            RaftCommitIndexStore commit(node_dir / "commit.bin");
            AppendEntriesHandler append(metadata, log, commit);
            RaftNode node("node-a", {"node-b", "node-c"}, metadata, log, append);
            require(node.role() == RaftRole::Follower && node.quorum_size() == 2,
                    "new Raft node must start as follower with majority quorum");
            const auto term = node.begin_election();
            require(term == 1 && node.role() == RaftRole::Candidate &&
                    metadata.state().voted_for == std::string("node-a"),
                    "starting an election must durably self-vote in a new term");
            node.record_vote_response("node-b", {1, true});
            require(node.role() == RaftRole::Leader && node.leader_id() == std::string("node-a"),
                    "candidate must become leader after receiving a majority");
            node.record_vote_response("node-b", {1, true});
            require(node.role() == RaftRole::Leader,
                    "duplicate vote responses must not change the election result");
            require(node.observe_leader_contact("node-b", 1) &&
                    node.role() == RaftRole::Follower &&
                    node.leader_id() == std::string("node-b"),
                    "same-term leader contact must force a leader to step down");
            require(!node.observe_leader_contact("node-b", 0),
                    "zero-term leader contact must be rejected");
            bool unknown_peer_rejected = false;
            try { node.record_vote_response("node-x", {1, true}); }
            catch (const std::invalid_argument&) { unknown_peer_rejected = true; }
            require(unknown_peer_rejected,
                    "votes from peers outside configured membership must be rejected");
            bool unknown_candidate_rejected = false;
            try { (void)node.handle_request_vote({3, "node-x", 0, 0}); }
            catch (const std::invalid_argument&) { unknown_candidate_rejected = true; }
            require(unknown_candidate_rejected,
                    "RequestVote from an unconfigured candidate must be rejected");
            bool unknown_leader_rejected = false;
            try { (void)node.handle_append_entries({3, "node-x", 0, 0, {}, 0}); }
            catch (const std::invalid_argument&) { unknown_leader_rejected = true; }
            require(unknown_leader_rejected,
                    "AppendEntries from an unconfigured leader must be rejected");
            node.record_vote_response("node-c", {2, false});
            require(node.role() == RaftRole::Follower && node.current_term() == 2,
                    "a higher-term response must durably step the leader down");
            require(!metadata.state().voted_for,
                    "stepping down in a higher term must clear the previous vote");

            const auto single_dir = root / "raft-node-single";
            std::filesystem::create_directories(single_dir);
            RaftMetadataStore single_metadata(single_dir / "metadata.bin");
            RaftLog single_log(single_dir / "log.bin");
            RaftCommitIndexStore single_commit(single_dir / "commit.bin");
            AppendEntriesHandler single_append(single_metadata, single_log, single_commit);
            RaftNode single("solo", {}, single_metadata, single_log, single_append);
            (void)single.begin_election();
            require(single.role() == RaftRole::Leader,
                    "single-node cluster must reach quorum with its durable self-vote");
        }

        {
            const auto raft_path = root / "raft" / "state.bin";
            {
                shardkv::replication::RaftMetadataStore metadata(raft_path);
                const auto initial = metadata.state();
                require(initial.current_term == 0 && !initial.voted_for,
                        "new Raft metadata must start at term zero without a vote");
                metadata.persist(1, std::string("node-a"));
                metadata.persist(1, std::string("node-a"));
                bool rejected = false;
                try { metadata.persist(1, std::string("node-b")); }
                catch (const std::invalid_argument&) { rejected = true; }
                require(rejected, "Raft metadata must reject a second candidate in the same term");
                rejected = false;
                try { metadata.persist(1, std::nullopt); }
                catch (const std::invalid_argument&) { rejected = true; }
                require(rejected, "Raft metadata must not clear a vote within the same term");
                rejected = false;
                try { metadata.persist(0, std::nullopt); }
                catch (const std::invalid_argument&) { rejected = true; }
                require(rejected, "Raft metadata must reject a term rollback");
                metadata.persist(2, std::nullopt);
                metadata.persist(2, std::string("node-b"));
            }
            {
                shardkv::replication::RaftMetadataStore recovered(raft_path);
                const auto state = recovered.state();
                require(state.current_term == 2 && state.voted_for == std::string("node-b"),
                        "Raft term and vote must survive restart");
            }
            const auto corrupt_path = root / "raft" / "corrupt.bin";
            std::filesystem::copy_file(raft_path, corrupt_path);
            {
                std::fstream file(corrupt_path, std::ios::binary | std::ios::in | std::ios::out);
                file.seekp(5);
                char byte{};
                file.seekg(5);
                file.get(byte);
                file.seekp(5);
                file.put(static_cast<char>(byte ^ 0x01));
            }
            bool rejected = false;
            try { shardkv::replication::RaftMetadataStore corrupt(corrupt_path); }
            catch (const std::runtime_error&) { rejected = true; }
            require(rejected, "Raft metadata recovery must reject checksum corruption");
            const auto truncated_path = root / "raft" / "truncated.bin";
            {
                std::ofstream truncated(truncated_path, std::ios::binary);
                truncated.write("SKR", 3);
            }
            rejected = false;
            try { shardkv::replication::RaftMetadataStore truncated(truncated_path); }
            catch (const std::runtime_error&) { rejected = true; }
            require(rejected, "Raft metadata recovery must reject a truncated header");
        }

        {
            const auto key_path=root/"encrypted-wal.key";
            const auto write_key=[](const std::filesystem::path& path,unsigned char seed) {
                std::array<unsigned char,32> key{};
                for(std::size_t i=0;i<key.size();++i) key[i]=static_cast<unsigned char>(seed+i);
                std::ofstream out(path,std::ios::binary|std::ios::trunc);
                out.write(reinterpret_cast<const char*>(key.data()),static_cast<std::streamsize>(key.size()));
                out.close();
                if(!out||::chmod(path.c_str(),S_IRUSR|S_IWUSR)<0)
                    throw std::runtime_error("cannot create private WAL test key");
            };
            write_key(key_path,0x31);
            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable encrypted WAL test mode");
            const auto encrypted_dir=root/"encrypted-wal-recovery";
            std::uintmax_t durable_size=0;
            {
                shardkv::Engine encrypted(encrypted_dir);
                encrypted.put("encrypted-secret","must-not-appear-in-plaintext");
                encrypted.put("second-record","durable");
                encrypted.put("third-record","third");
                encrypted.put("fourth-record","fourth-tail-source");
            }
            const auto wal_path=encrypted_dir/"wal.log";
            std::vector<unsigned char> original;
            {
                std::ifstream in(wal_path,std::ios::binary);
                original.assign(std::istreambuf_iterator<char>(in),{});
            }
            const std::array<unsigned char,8> magic{'S','K','V','W','A','L','2',0};
            require(original.size()>40&&std::equal(magic.begin(),magic.end(),original.begin()),
                    "encrypted WAL must publish its versioned authenticated header");
            const std::string disk_bytes(original.begin(),original.end());
            require(disk_bytes.find("must-not-appear-in-plaintext")==std::string::npos,
                    "encrypted WAL must not expose stored values as plaintext");
            {
                const auto read_u32_at=[&](std::size_t offset) {
                    return (static_cast<std::uint32_t>(original[offset])<<24U)|
                           (static_cast<std::uint32_t>(original[offset+1])<<16U)|
                           (static_cast<std::uint32_t>(original[offset+2])<<8U)|
                           static_cast<std::uint32_t>(original[offset+3]);
                };
                const auto first_size=static_cast<std::size_t>(60U+read_u32_at(40));
                const auto second_start=40+first_size;
                const auto second_size=static_cast<std::size_t>(60U+read_u32_at(second_start));
                const auto third_start=second_start+second_size;
                const auto third_size=static_cast<std::size_t>(60U+read_u32_at(third_start));
                durable_size=third_start+third_size;
                require(durable_size<original.size(),
                        "encrypted WAL fixture must contain four complete frames");
                const auto reordered_dir=root/"encrypted-wal-reordered";
                std::filesystem::create_directories(reordered_dir);
                std::vector<unsigned char> reordered(original.begin(),original.begin()+40);
                reordered.insert(reordered.end(),original.begin()+static_cast<std::ptrdiff_t>(second_start),original.end());
                reordered.insert(reordered.end(),original.begin()+40,
                                 original.begin()+static_cast<std::ptrdiff_t>(second_start));
                std::ofstream out(reordered_dir/"wal.log",std::ios::binary|std::ios::trunc);
                out.write(reinterpret_cast<const char*>(reordered.data()),
                          static_cast<std::streamsize>(reordered.size()));
                out.close();
                require(static_cast<bool>(out),"fault injection must publish reordered encrypted frames");
                bool reorder_rejected=false;
                try { shardkv::Engine invalid(reordered_dir); }
                catch(const std::runtime_error&) { reorder_rejected=true; }
                require(reorder_rejected,
                        "authenticated WAL sequence numbers must reject reordered frames");
            }
            {
                // Simulate process death after the authenticated frame header
                // reached disk, but before its ciphertext and GCM tag did.
                std::filesystem::resize_file(wal_path,durable_size);
                std::ofstream tail(wal_path,std::ios::binary|std::ios::app);
                tail.write(reinterpret_cast<const char*>(original.data()+durable_size),44);
                require(static_cast<bool>(tail),"fault injection must append a partial encrypted frame");
            }
            {
                shardkv::Engine recovered(encrypted_dir);
                require(recovered.get("encrypted-secret")=="must-not-appear-in-plaintext"&&
                        recovered.get("second-record")=="durable"&&
                        recovered.get("third-record")=="third"&&
                        !recovered.get("fourth-record"),
                        "encrypted WAL recovery must preserve every complete authenticated record");
                require(std::filesystem::file_size(wal_path)==durable_size,
                        "recovery must truncate only the incomplete final encrypted frame");
                recovered.put("after-crash","new-frame");
            }
            {
                shardkv::Engine recovered(encrypted_dir);
                require(recovered.get("after-crash")=="new-frame",
                        "new encrypted appends after torn-tail repair must survive another restart");
                recovered.flush();
                require(std::filesystem::file_size(wal_path)==40,
                        "encrypted WAL flush must publish a fresh authenticated generation header");
                const auto snapshot_path=encrypted_dir/"snapshot.sst";
                std::vector<unsigned char> snapshot_bytes;
                {
                    std::ifstream snapshot(snapshot_path,std::ios::binary);
                    snapshot_bytes.assign(std::istreambuf_iterator<char>(snapshot),{});
                }
                const std::array<unsigned char,8> snapshot_magic{'S','K','V','S','N','P','3',0};
                require(snapshot_bytes.size()>36&&
                        std::equal(snapshot_magic.begin(),snapshot_magic.end(),snapshot_bytes.begin()),
                        "encrypted Engine snapshot must use the authenticated envelope");
                const std::string snapshot_disk(snapshot_bytes.begin(),snapshot_bytes.end());
                require(snapshot_disk.find("must-not-appear-in-plaintext")==std::string::npos,
                        "encrypted snapshot must not expose stored values as plaintext");
                struct stat snapshot_stat{};
                require(::stat(snapshot_path.c_str(),&snapshot_stat)==0&&
                        (snapshot_stat.st_mode&0077)==0,
                        "encrypted snapshot must be restricted to owner-only permissions");
                recovered.put("after-flush","fresh-generation");
            }

            {
                shardkv::Engine recovered(encrypted_dir);
                require(recovered.get("after-flush")=="fresh-generation"&&
                        recovered.get("encrypted-secret")=="must-not-appear-in-plaintext",
                        "encrypted WAL records must recover across an atomic flush generation reset");
            }

            const auto snapshot_tampered_dir=root/"encrypted-snapshot-tampered";
            std::filesystem::copy(encrypted_dir,snapshot_tampered_dir,
                                  std::filesystem::copy_options::recursive);
            {
                auto path=snapshot_tampered_dir/"snapshot.sst";
                std::fstream file(path,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(-1,std::ios::end);char byte{};file.get(byte);
                file.seekp(-1,std::ios::end);file.put(static_cast<char>(byte^0x01));
                require(static_cast<bool>(file),"fault injection must corrupt the encrypted snapshot tag");
            }
            bool snapshot_tamper_rejected=false;
            try { shardkv::Engine invalid(snapshot_tampered_dir); }
            catch(const std::runtime_error&) { snapshot_tamper_rejected=true; }
            require(snapshot_tamper_rejected,
                    "encrypted snapshot authentication failure must stop recovery without data loss");

            const auto legacy_snapshot_dir=root/"legacy-snapshot-migration";
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable encryption for legacy snapshot fixture");
            {
                shardkv::Engine legacy(legacy_snapshot_dir);
                legacy.put("legacy-snapshot-value","must-remain-unmigrated");
                legacy.flush();
            }
            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot re-enable encrypted snapshot mode");
            bool plaintext_snapshot_rejected=false;
            try { shardkv::Engine invalid(legacy_snapshot_dir); }
            catch(const std::runtime_error&) { plaintext_snapshot_rejected=true; }
            require(plaintext_snapshot_rejected,
                    "encrypted mode must reject legacy plaintext snapshots instead of silently migrating them");
            {
                std::ifstream snapshot(legacy_snapshot_dir/"snapshot.sst",std::ios::binary);
                std::array<unsigned char,4> prefix{};
                snapshot.read(reinterpret_cast<char*>(prefix.data()),static_cast<std::streamsize>(prefix.size()));
                const std::array<unsigned char,4> expected{'S','K','S','1'};
                require(snapshot.gcount()==static_cast<std::streamsize>(prefix.size())&&prefix==expected,
                        "rejected plaintext snapshot must remain unchanged for explicit offline migration");
            }

            const auto unreadable_snapshot_dir=root/"unreadable-snapshot";
            std::filesystem::create_directories(unreadable_snapshot_dir/"snapshot.sst");
            bool unreadable_snapshot_rejected=false;
            try { shardkv::Engine invalid(unreadable_snapshot_dir); }
            catch(const std::exception&) { unreadable_snapshot_rejected=true; }
            require(unreadable_snapshot_rejected,
                    "snapshot open/read failures other than ENOENT must fail recovery");

            const auto oversized_snapshot_dir=root/"oversized-snapshot";
            std::filesystem::create_directories(oversized_snapshot_dir);
            const auto oversized_snapshot_path=oversized_snapshot_dir/"snapshot.sst";
            {
                const int fd=::open(oversized_snapshot_path.c_str(),O_WRONLY|O_CREAT|O_TRUNC,0600);
                require(fd>=0,"create oversized sparse snapshot fixture");
                require(::ftruncate(fd,static_cast<off_t>(512ULL*1024ULL*1024ULL+1ULL))==0,
                        "size oversized sparse snapshot fixture");
                ::close(fd);
            }
            bool oversized_snapshot_rejected=false;
            try { shardkv::Engine invalid(oversized_snapshot_dir); }
            catch(const std::length_error&) { oversized_snapshot_rejected=true; }
            require(oversized_snapshot_rejected,
                    "Engine recovery must reject snapshots above the configured size limit");

            const auto close_failure_dir=root/"snapshot-close-failure";
            {
                shardkv::Engine engine(close_failure_dir);
                engine.put("close-failure","old-snapshot");
                if(::setenv("SHARDKV_TEST_ENGINE_ATOMIC_WRITE_CLOSE","1",1)<0)
                    throw std::runtime_error("enable Engine snapshot close failure injection");
                bool close_failure_reported=false;
                try { engine.flush(); }
                catch(const std::system_error&) { close_failure_reported=true; }
                if(::unsetenv("SHARDKV_TEST_ENGINE_ATOMIC_WRITE_CLOSE")<0)
                    throw std::runtime_error("disable Engine snapshot close failure injection");
                require(close_failure_reported,
                        "snapshot publication must report a temporary-file close failure");
                require(!std::filesystem::exists(close_failure_dir/"snapshot.sst"),
                        "snapshot close failure must prevent publishing the temporary snapshot");
            }

            const auto header_tampered_dir=root/"encrypted-wal-header-tampered";
            std::filesystem::create_directories(header_tampered_dir);
            {
                auto path=header_tampered_dir/"wal.log";
                std::ofstream out(path,std::ios::binary|std::ios::trunc);
                out.write(reinterpret_cast<const char*>(original.data()),
                          static_cast<std::streamsize>(original.size()));
                out.close();
                std::fstream file(path,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(68);char byte{};file.get(byte);
                file.seekp(68);file.put(static_cast<char>(byte^0x01));
                require(static_cast<bool>(file),"fault injection must corrupt the authenticated frame header");
            }
            bool header_tamper_rejected=false;
            try { shardkv::Engine invalid(header_tampered_dir); }
            catch(const std::runtime_error&) { header_tamper_rejected=true; }
            require(header_tamper_rejected,
                    "tampering with encrypted WAL length/sequence/nonce header authentication must fail closed");

            const auto tampered_dir=root/"encrypted-wal-tampered";
            std::filesystem::copy(encrypted_dir,tampered_dir,
                                  std::filesystem::copy_options::recursive);
            {
                auto path=tampered_dir/"wal.log";
                std::fstream file(path,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(-1,std::ios::end);char byte{};file.get(byte);
                file.seekp(-1,std::ios::end);file.put(static_cast<char>(byte^0x01));
                require(static_cast<bool>(file),"fault injection must corrupt the final GCM tag");
            }
            bool tamper_rejected=false;
            try { shardkv::Engine invalid(tampered_dir); }
            catch(const std::runtime_error&) { tamper_rejected=true; }
            require(tamper_rejected,
                    "a complete encrypted WAL frame with an invalid tag must fail closed");

            const auto wrong_key=root/"encrypted-wal-wrong.key";
            write_key(wrong_key,0x71);
            if(::setenv("SHARDKV_WAL_KEY_FILE",wrong_key.c_str(),1)<0)
                throw std::runtime_error("cannot switch WAL test key");
            bool wrong_key_rejected=false;
            try { shardkv::Engine invalid(encrypted_dir); }
            catch(const std::runtime_error&) { wrong_key_rejected=true; }
            require(wrong_key_rejected,"encrypted WAL header must reject an incorrect key");

            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable encrypted WAL test mode");
            bool missing_key_rejected=false;
            try { shardkv::Engine invalid(encrypted_dir); }
            catch(const std::runtime_error&) { missing_key_rejected=true; }
            require(missing_key_rejected,"encrypted WAL must never fall back to plaintext without its key");

            const auto legacy_dir=root/"legacy-wal-with-encryption-enabled";
            {
                shardkv::Engine legacy(legacy_dir);
                legacy.put("legacy","plaintext");
            }
            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot re-enable encrypted WAL test mode");
            bool legacy_migration_required=false;
            try { shardkv::Engine invalid(legacy_dir); }
            catch(const std::runtime_error&) { legacy_migration_required=true; }
            require(legacy_migration_required,
                    "encrypted mode must refuse legacy plaintext WAL instead of silently downgrading");

            // Engine keyring rotation uses durable key IDs for snapshots and
            // a WAL key-ID sidecar. Historical keys remain required until a
            // complete restart has verified the new generation.
            {
                const auto keyring_path=root/"engine-storage-keyring.conf";
                const auto key_hex=[](unsigned char seed) {
                    static constexpr char digits[]="0123456789abcdef";
                    std::string out;
                    for(std::size_t i=0;i<32;++i) {
                        const auto value=static_cast<unsigned char>(seed+i);
                        out.push_back(digits[value>>4U]);out.push_back(digits[value&0x0fU]);
                    }
                    return out;
                };
                const auto write_ring=[&](bool include_old,bool include_new) {
                    std::ofstream ring(keyring_path,std::ios::trunc);
                    ring<<"active="<<(include_new?"engine-new":"engine-old")<<"\n";
                    if(include_old)ring<<"engine-old="<<key_hex(0x21)<<"\n";
                    if(include_new)ring<<"engine-new="<<key_hex(0x61)<<"\n";
                    ring.close();
                    if(!ring||::chmod(keyring_path.c_str(),S_IRUSR|S_IWUSR)<0)
                        throw std::runtime_error("cannot write private Engine storage keyring");
                };
                if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0||
                   ::setenv("SHARDKV_WAL_KEYRING_FILE",keyring_path.c_str(),1)<0)
                    throw std::runtime_error("configure Engine keyring test mode");
                write_ring(true,false);
                const auto explicit_rotation_dir=root/"engine-explicit-key-rotation";
                {
                    shardkv::Engine engine(explicit_rotation_dir);
                    engine.put("rotation-key","preserve-across-key-change");
                    engine.flush();
                    write_ring(true,true);
                    engine.rotate_encryption_key();
                    require(engine.get("rotation-key")=="preserve-across-key-change",
                            "Engine key rotation must preserve live values");
                }
                write_ring(false,true);
                {
                    shardkv::Engine recovered(explicit_rotation_dir);
                    require(recovered.get("rotation-key")=="preserve-across-key-change",
                            "Engine must reopen using only the new key after completed rotation");
                    std::ifstream key_id(explicit_rotation_dir/"wal.log.keyid");
                    std::string id;std::getline(key_id,id);
                    require(id=="engine-new","Engine WAL key-ID sidecar must name the active key");
                }

                write_ring(true,false);
                const auto interrupted_rotation_dir=root/"engine-interrupted-key-rotation";
                {
                    shardkv::Engine engine(interrupted_rotation_dir);
                    engine.put("crash-rotation","durable-before-rotation");
                    engine.flush();
                }
                write_ring(true,true);
                if(::setenv("SHARDKV_TEST_ENGINE_ROTATION_FAIL_AFTER_SNAPSHOT","1",1)<0)
                    throw std::runtime_error("enable Engine rotation interruption");
                bool rotation_interrupted=false;
                try { shardkv::Engine interrupted(interrupted_rotation_dir); }
                catch(const std::runtime_error&) { rotation_interrupted=true; }
                if(::unsetenv("SHARDKV_TEST_ENGINE_ROTATION_FAIL_AFTER_SNAPSHOT")<0)
                    throw std::runtime_error("disable Engine rotation interruption");
                require(rotation_interrupted,
                        "fault injection must interrupt key rotation after publishing the new-key snapshot");
                {
                    shardkv::Engine recovered(interrupted_rotation_dir);
                    require(recovered.get("crash-rotation")=="durable-before-rotation",
                            "restart must recover old-key WAL with the new-key snapshot and finish rotation");
                }
                write_ring(false,true);
                {
                    shardkv::Engine verified(interrupted_rotation_dir);
                    require(verified.get("crash-rotation")=="durable-before-rotation",
                            "interrupted Engine key rotation must reopen with only the new key");
                }
                if(::unsetenv("SHARDKV_WAL_KEYRING_FILE")<0||
                   ::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                    throw std::runtime_error("restore legacy Engine key test configuration");
            }

            // Migrate an existing single-key Engine generation into a keyring.
            {
                const auto migration_dir=root/"engine-legacy-keyring-migration";
                {
                    shardkv::Engine legacy(migration_dir);
                    legacy.put("legacy-migration","preserve-existing-records");
                    legacy.flush();
                }
                std::array<unsigned char,32> legacy_key{};
                {
                    std::ifstream input(key_path,std::ios::binary);
                    input.read(reinterpret_cast<char*>(legacy_key.data()),static_cast<std::streamsize>(legacy_key.size()));
                    require(input.gcount()==static_cast<std::streamsize>(legacy_key.size()),
                            "legacy Engine key fixture must be readable");
                }
                static constexpr char digits[]="0123456789abcdef";
                std::string legacy_hex;
                for(const auto value:legacy_key) {
                    legacy_hex.push_back(digits[value>>4U]);
                    legacy_hex.push_back(digits[value&0x0fU]);
                }
                OPENSSL_cleanse(legacy_key.data(),legacy_key.size());
                const auto migration_ring=root/"engine-legacy-migration-keyring.conf";
                const auto write_migration_ring=[&](bool keep_legacy) {
                    std::ofstream ring(migration_ring,std::ios::trunc);
                    ring<<"active=engine-new\n";
                    if(keep_legacy)ring<<"legacy="<<legacy_hex<<"\n";
                    ring<<"engine-new="<<std::string(64,'2')<<"\n";
                    ring.close();
                    if(!ring||::chmod(migration_ring.c_str(),S_IRUSR|S_IWUSR)<0)
                        throw std::runtime_error("write Engine legacy migration keyring");
                };
                write_migration_ring(true);
                if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0||
                   ::setenv("SHARDKV_WAL_KEYRING_FILE",migration_ring.c_str(),1)<0)
                    throw std::runtime_error("enable Engine legacy keyring migration");
                {
                    shardkv::Engine migrated(migration_dir);
                    require(migrated.get("legacy-migration")=="preserve-existing-records",
                            "keyring migration must recover data encrypted with the legacy single key");
                }
                write_migration_ring(false);
                {
                    shardkv::Engine verified(migration_dir);
                    require(verified.get("legacy-migration")=="preserve-existing-records",
                            "migrated Engine must reopen after retiring the legacy key");
                }
                if(::unsetenv("SHARDKV_WAL_KEYRING_FILE")<0||
                   ::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                    throw std::runtime_error("restore legacy Engine key after migration test");
            }

            // Raft log encryption uses a per-file HKDF subkey and fresh salt/nonce
            // for each atomic replacement. The same external master key is shared
            // with Engine storage, but cryptographic contexts remain separated.
            const auto encrypted_raft_path=root/"encrypted-raft-log"/"raft.log";
            const auto raft_secret=std::string("raft-log-secret-never-on-disk");
            {
                shardkv::replication::RaftLog log(encrypted_raft_path);
                log.replace_suffix(1,{{1,"SET raft-secret "+raft_secret},{2,"DELETE obsolete"}});
            }
            std::vector<unsigned char> encrypted_raft_bytes;
            {
                std::ifstream in(encrypted_raft_path,std::ios::binary);
                encrypted_raft_bytes.assign(std::istreambuf_iterator<char>(in),{});
            }
            const std::array<unsigned char,8> raft_magic{'S','K','V','R','L','O','G','2'};
            require(encrypted_raft_bytes.size()>60&&
                    std::equal(raft_magic.begin(),raft_magic.end(),encrypted_raft_bytes.begin()),
                    "Raft log must use the versioned authenticated encryption envelope");
            const std::string raft_disk(encrypted_raft_bytes.begin(),encrypted_raft_bytes.end());
            require(raft_disk.find(raft_secret)==std::string::npos,
                    "Raft log encryption must not expose commands or values in plaintext");
            struct stat raft_stat{};
            require(::stat(encrypted_raft_path.c_str(),&raft_stat)==0&&
                    (raft_stat.st_mode&0077)==0,
                    "encrypted Raft log must be restricted to owner-only permissions");
            {
                shardkv::replication::RaftLog recovered(encrypted_raft_path);
                const auto entries=recovered.entries();
                require(entries.size()==2&&entries[0].command=="SET raft-secret "+raft_secret&&
                        entries[1].command=="DELETE obsolete",
                        "encrypted Raft log must preserve exact terms and commands after restart");
            }

            const auto raft_tampered_path=root/"encrypted-raft-log-tampered.bin";
            std::filesystem::copy_file(encrypted_raft_path,raft_tampered_path);
            {
                std::fstream file(raft_tampered_path,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(-1,std::ios::end);char byte{};file.get(byte);
                file.seekp(-1,std::ios::end);file.put(static_cast<char>(byte^0x01));
                require(static_cast<bool>(file),"fault injection must corrupt the encrypted Raft log tag");
            }
            bool raft_tamper_rejected=false;
            try { shardkv::replication::RaftLog invalid(raft_tampered_path); }
            catch(const std::runtime_error&) { raft_tamper_rejected=true; }
            require(raft_tamper_rejected,
                    "encrypted Raft log authentication failure must stop recovery");

            const auto raft_before_failure=encrypted_raft_bytes;
            {
                shardkv::replication::RaftLog log(encrypted_raft_path);
                shardkv::replication::test_hooks::fail_next(
                    shardkv::replication::test_hooks::FailurePoint::ShortWrite);
                bool short_write_rejected=false;
                try { log.replace_suffix(2,{{2,"SET must-not-publish partial"}}); }
                catch(const std::system_error&) { short_write_rejected=true; }
                require(short_write_rejected,
                        "injected short write must abort encrypted Raft log publication");
            }
            {
                std::ifstream in(encrypted_raft_path,std::ios::binary);
                const std::vector<unsigned char> after(
                    std::istreambuf_iterator<char>(in),{});
                require(after==raft_before_failure,
                        "failed encrypted Raft log publication must preserve the previous durable file");
                shardkv::replication::RaftLog recovered(encrypted_raft_path);
                require(recovered.entries().size()==2&&
                        recovered.entries().back().command=="DELETE obsolete",
                        "restart after failed encrypted Raft log publication must recover the old log");
            }

            if(::setenv("SHARDKV_WAL_KEY_FILE",wrong_key.c_str(),1)<0)
                throw std::runtime_error("cannot switch Raft log test key");
            bool raft_wrong_key_rejected=false;
            try { shardkv::replication::RaftLog invalid(encrypted_raft_path); }
            catch(const std::runtime_error&) { raft_wrong_key_rejected=true; }
            require(raft_wrong_key_rejected,"encrypted Raft log must reject an incorrect key");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for missing-key Raft log test");
            bool raft_missing_key_rejected=false;
            try { shardkv::replication::RaftLog invalid(encrypted_raft_path); }
            catch(const std::runtime_error&) { raft_missing_key_rejected=true; }
            require(raft_missing_key_rejected,"encrypted Raft log must never fall back without its key");

            const auto legacy_raft_path=root/"legacy-raft-log"/"raft.log";
            {
                shardkv::replication::RaftLog legacy(legacy_raft_path);
                legacy.replace_suffix(1,{{1,"SET legacy-raft preserved"}});
            }
            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for legacy Raft log compatibility test");
            bool legacy_raft_rejected=false;
            try { shardkv::replication::RaftLog invalid(legacy_raft_path); }
            catch(const std::runtime_error&) { legacy_raft_rejected=true; }
            require(legacy_raft_rejected,
                    "encrypted mode must refuse plaintext Raft logs until explicit offline migration");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for legacy Raft log compatibility test");
            {
                shardkv::replication::RaftLog legacy(legacy_raft_path);
                require(legacy.entries().size()==1&&
                        legacy.entries().front().command=="SET legacy-raft preserved",
                        "legacy plaintext Raft logs must remain readable when encryption is disabled");
            }

            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot restore plaintext WAL test mode");

            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for Raft snapshot encryption tests");
            const auto encrypted_snapshot_path=root/"encrypted-raft-snapshot"/"snapshot.bin";
            const std::string raft_snapshot_secret="raft-snapshot-secret-not-on-disk";
            shardkv::replication::RaftSnapshot snapshot{
                7,3,std::vector<std::uint8_t>(raft_snapshot_secret.begin(),raft_snapshot_secret.end())};
            {
                shardkv::replication::RaftSnapshotStore store(encrypted_snapshot_path);
                store.persist(snapshot);
            }
            std::vector<unsigned char> encrypted_snapshot_bytes;
            {
                std::ifstream in(encrypted_snapshot_path,std::ios::binary);
                encrypted_snapshot_bytes.assign(std::istreambuf_iterator<char>(in),{});
            }
            const std::array<unsigned char,8> raft_snapshot_magic{'S','K','V','R','S','N','P','2'};
            require(encrypted_snapshot_bytes.size()>92&&
                    std::equal(raft_snapshot_magic.begin(),raft_snapshot_magic.end(),encrypted_snapshot_bytes.begin()),
                    "Raft snapshot must use the versioned authenticated encryption envelope");
            const std::string snapshot_disk(encrypted_snapshot_bytes.begin(),encrypted_snapshot_bytes.end());
            require(snapshot_disk.find(raft_snapshot_secret)==std::string::npos,
                    "Raft snapshot encryption must not expose state bytes in plaintext");
            struct stat raft_snapshot_stat{};
            require(::stat(encrypted_snapshot_path.c_str(),&raft_snapshot_stat)==0&&
                    (raft_snapshot_stat.st_mode&0077)==0,
                    "encrypted Raft snapshot must be restricted to owner-only permissions");
            {
                shardkv::replication::RaftSnapshotStore recovered(encrypted_snapshot_path);
                const auto loaded=recovered.load();
                require(loaded&&*loaded==snapshot,
                        "encrypted Raft snapshot must preserve index, term, and state after restart");
            }

            const auto tampered_raft_snapshot=root/"encrypted-raft-snapshot-tampered.bin";
            std::filesystem::copy_file(encrypted_snapshot_path,tampered_raft_snapshot);
            {
                std::fstream file(tampered_raft_snapshot,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(-1,std::ios::end);char byte{};file.get(byte);
                file.seekp(-1,std::ios::end);file.put(static_cast<char>(byte^0x01));
                require(static_cast<bool>(file),"fault injection must corrupt the encrypted Raft snapshot tag");
            }
            bool raft_snapshot_tamper_rejected=false;
            try { shardkv::replication::RaftSnapshotStore invalid(tampered_raft_snapshot); }
            catch(const std::runtime_error&) { raft_snapshot_tamper_rejected=true; }
            require(raft_snapshot_tamper_rejected,
                    "encrypted Raft snapshot authentication failure must stop recovery");

            const auto snapshot_before_failure=encrypted_snapshot_bytes;
            {
                shardkv::replication::RaftSnapshotStore store(encrypted_snapshot_path);
                shardkv::replication::test_hooks::fail_next(
                    shardkv::replication::test_hooks::FailurePoint::ShortWrite);
                bool short_write_rejected=false;
                try {
                    shardkv::replication::RaftSnapshot next{8,3,
                        std::vector<std::uint8_t>{'n','e','w'}};
                    store.persist(next);
                } catch(const std::system_error&) { short_write_rejected=true; }
                require(short_write_rejected,
                        "injected short write must abort encrypted Raft snapshot publication");
            }
            {
                std::ifstream in(encrypted_snapshot_path,std::ios::binary);
                const std::vector<unsigned char> after(
                    std::istreambuf_iterator<char>(in),{});
                require(after==snapshot_before_failure,
                        "failed encrypted Raft snapshot publication must preserve the previous durable file");
                shardkv::replication::RaftSnapshotStore recovered(encrypted_snapshot_path);
                require(recovered.load()&&*recovered.load()==snapshot,
                        "restart after failed encrypted Raft snapshot publication must recover old state");
            }

            if(::setenv("SHARDKV_WAL_KEY_FILE",wrong_key.c_str(),1)<0)
                throw std::runtime_error("cannot switch Raft snapshot test key");
            bool raft_snapshot_wrong_key_rejected=false;
            try { shardkv::replication::RaftSnapshotStore invalid(encrypted_snapshot_path); }
            catch(const std::runtime_error&) { raft_snapshot_wrong_key_rejected=true; }
            require(raft_snapshot_wrong_key_rejected,"encrypted Raft snapshot must reject an incorrect key");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for missing-key Raft snapshot test");
            bool raft_snapshot_missing_key_rejected=false;
            try { shardkv::replication::RaftSnapshotStore invalid(encrypted_snapshot_path); }
            catch(const std::runtime_error&) { raft_snapshot_missing_key_rejected=true; }
            require(raft_snapshot_missing_key_rejected,
                    "encrypted Raft snapshot must never fall back without its key");

            const auto legacy_raft_snapshot_path=root/"legacy-raft-snapshot"/"snapshot.bin";
            {
                shardkv::replication::RaftSnapshotStore legacy(legacy_raft_snapshot_path);
                legacy.persist({4,2,std::vector<std::uint8_t>{'l','e','g','a','c','y'}});
            }
            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for legacy Raft snapshot compatibility test");
            bool legacy_raft_snapshot_rejected=false;
            try { shardkv::replication::RaftSnapshotStore invalid(legacy_raft_snapshot_path); }
            catch(const std::runtime_error&) { legacy_raft_snapshot_rejected=true; }
            require(legacy_raft_snapshot_rejected,
                    "encrypted mode must refuse plaintext Raft snapshots until explicit offline migration");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for legacy Raft snapshot compatibility test");
            {
                shardkv::replication::RaftSnapshotStore legacy(legacy_raft_snapshot_path);
                require(legacy.load()&&legacy.load()->state==std::vector<std::uint8_t>({'l','e','g','a','c','y'}),
                        "legacy plaintext Raft snapshots must remain readable when encryption is disabled");
            }

            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for Raft metadata encryption tests");
            const auto encrypted_metadata_path=root/"encrypted-raft-metadata"/"metadata.bin";
            {
                shardkv::replication::RaftMetadataStore metadata(encrypted_metadata_path);
                metadata.persist(7,std::string("node-secret-vote"));
            }
            std::vector<unsigned char> encrypted_metadata_bytes;
            {
                std::ifstream in(encrypted_metadata_path,std::ios::binary);
                encrypted_metadata_bytes.assign(std::istreambuf_iterator<char>(in),{});
            }
            const std::array<unsigned char,8> metadata_magic{'S','K','V','R','M','E','T','2'};
            require(encrypted_metadata_bytes.size()>60&&
                    std::equal(metadata_magic.begin(),metadata_magic.end(),encrypted_metadata_bytes.begin()),
                    "Raft term/vote metadata must use the authenticated encryption envelope");
            const std::string metadata_disk(encrypted_metadata_bytes.begin(),encrypted_metadata_bytes.end());
            require(metadata_disk.find("node-secret-vote")==std::string::npos,
                    "Raft metadata encryption must not expose votedFor in plaintext");
            struct stat metadata_stat{};
            require(::stat(encrypted_metadata_path.c_str(),&metadata_stat)==0&&
                    (metadata_stat.st_mode&0077)==0,
                    "encrypted Raft metadata must be restricted to owner-only permissions");
            {
                shardkv::replication::RaftMetadataStore recovered(encrypted_metadata_path);
                const auto state=recovered.state();
                require(state.current_term==7&&state.voted_for==std::string("node-secret-vote"),
                        "encrypted Raft term/vote metadata must survive restart");
            }

            const auto tampered_metadata_path=root/"encrypted-raft-metadata-tampered.bin";
            std::filesystem::copy_file(encrypted_metadata_path,tampered_metadata_path);
            {
                std::fstream file(tampered_metadata_path,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(-1,std::ios::end);char byte{};file.get(byte);
                file.seekp(-1,std::ios::end);file.put(static_cast<char>(byte^0x01));
                require(static_cast<bool>(file),"fault injection must corrupt encrypted Raft metadata tag");
            }
            bool metadata_tamper_rejected=false;
            try { shardkv::replication::RaftMetadataStore invalid(tampered_metadata_path); }
            catch(const std::runtime_error&) { metadata_tamper_rejected=true; }
            require(metadata_tamper_rejected,
                    "encrypted Raft metadata authentication failure must stop recovery");

            const auto metadata_before_failure=encrypted_metadata_bytes;
            {
                shardkv::replication::RaftMetadataStore metadata(encrypted_metadata_path);
                shardkv::replication::test_hooks::fail_next(
                    shardkv::replication::test_hooks::FailurePoint::ShortWrite);
                bool short_write_rejected=false;
                try { metadata.persist(8,std::string("must-not-publish")); }
                catch(const std::system_error&) { short_write_rejected=true; }
                require(short_write_rejected,
                        "injected short write must abort encrypted Raft metadata publication");
            }
            {
                std::ifstream in(encrypted_metadata_path,std::ios::binary);
                const std::vector<unsigned char> after(
                    std::istreambuf_iterator<char>(in),{});
                require(after==metadata_before_failure,
                        "failed encrypted Raft metadata publication must preserve previous durable state");
                shardkv::replication::RaftMetadataStore recovered(encrypted_metadata_path);
                const auto state=recovered.state();
                require(state.current_term==7&&state.voted_for==std::string("node-secret-vote"),
                        "restart after failed encrypted metadata publication must recover old term and vote");
            }

            if(::setenv("SHARDKV_WAL_KEY_FILE",wrong_key.c_str(),1)<0)
                throw std::runtime_error("cannot switch Raft metadata test key");
            bool metadata_wrong_key_rejected=false;
            try { shardkv::replication::RaftMetadataStore invalid(encrypted_metadata_path); }
            catch(const std::runtime_error&) { metadata_wrong_key_rejected=true; }
            require(metadata_wrong_key_rejected,"encrypted Raft metadata must reject an incorrect key");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for missing-key Raft metadata test");
            bool metadata_missing_key_rejected=false;
            try { shardkv::replication::RaftMetadataStore invalid(encrypted_metadata_path); }
            catch(const std::runtime_error&) { metadata_missing_key_rejected=true; }
            require(metadata_missing_key_rejected,
                    "encrypted Raft metadata must never fall back without its key");

            const auto legacy_metadata_path=root/"legacy-raft-metadata"/"metadata.bin";
            {
                shardkv::replication::RaftMetadataStore legacy(legacy_metadata_path);
                legacy.persist(3,std::string("legacy-vote"));
            }
            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for legacy Raft metadata compatibility test");
            bool legacy_metadata_rejected=false;
            try { shardkv::replication::RaftMetadataStore invalid(legacy_metadata_path); }
            catch(const std::runtime_error&) { legacy_metadata_rejected=true; }
            require(legacy_metadata_rejected,
                    "encrypted mode must refuse plaintext Raft metadata until explicit offline migration");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for legacy Raft metadata compatibility test");
            {
                shardkv::replication::RaftMetadataStore legacy(legacy_metadata_path);
                const auto state=legacy.state();
                require(state.current_term==3&&state.voted_for==std::string("legacy-vote"),
                        "legacy plaintext Raft metadata must remain readable when encryption is disabled");
            }

            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for Raft commit-index encryption tests");
            const auto encrypted_commit_path=root/"encrypted-raft-commit"/"commit.bin";
            {
                shardkv::replication::RaftCommitIndexStore commit(encrypted_commit_path);
                commit.persist(11);
            }
            std::vector<unsigned char> encrypted_commit_bytes;
            {
                std::ifstream in(encrypted_commit_path,std::ios::binary);
                encrypted_commit_bytes.assign(std::istreambuf_iterator<char>(in),{});
            }
            const std::array<unsigned char,8> commit_magic{'S','K','V','R','I','D','X','2'};
            require(encrypted_commit_bytes.size()>60&&
                    std::equal(commit_magic.begin(),commit_magic.end(),encrypted_commit_bytes.begin()),
                    "Raft commit/applied index must use the authenticated encryption envelope");
            {
                shardkv::replication::RaftCommitIndexStore recovered(encrypted_commit_path);
                require(recovered.value()==11,
                        "encrypted Raft commit/applied index must survive restart");
            }
            const auto commit_before_failure=encrypted_commit_bytes;
            {
                shardkv::replication::RaftCommitIndexStore commit(encrypted_commit_path);
                shardkv::replication::test_hooks::fail_next(
                    shardkv::replication::test_hooks::FailurePoint::ShortWrite);
                bool short_write_rejected=false;
                try { commit.persist(12); }
                catch(const std::system_error&) { short_write_rejected=true; }
                require(short_write_rejected,
                        "injected short write must abort encrypted Raft commit-index publication");
            }
            {
                std::ifstream in(encrypted_commit_path,std::ios::binary);
                const std::vector<unsigned char> after(
                    std::istreambuf_iterator<char>(in),{});
                require(after==commit_before_failure,
                        "failed encrypted commit-index publication must preserve the previous durable file");
                shardkv::replication::RaftCommitIndexStore recovered(encrypted_commit_path);
                require(recovered.value()==11,
                        "restart after failed encrypted commit-index publication must recover old index");
            }
            const auto tampered_commit_path=root/"encrypted-raft-commit-tampered.bin";
            std::filesystem::copy_file(encrypted_commit_path,tampered_commit_path);
            {
                std::fstream file(tampered_commit_path,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(-1,std::ios::end);char byte{};file.get(byte);
                file.seekp(-1,std::ios::end);file.put(static_cast<char>(byte^0x01));
                require(static_cast<bool>(file),"fault injection must corrupt encrypted commit-index tag");
            }
            bool commit_tamper_rejected=false;
            try { shardkv::replication::RaftCommitIndexStore invalid(tampered_commit_path); }
            catch(const std::runtime_error&) { commit_tamper_rejected=true; }
            require(commit_tamper_rejected,"encrypted commit-index authentication failure must stop recovery");
            if(::setenv("SHARDKV_WAL_KEY_FILE",wrong_key.c_str(),1)<0)
                throw std::runtime_error("cannot switch commit-index test key");
            bool commit_wrong_key_rejected=false;
            try { shardkv::replication::RaftCommitIndexStore invalid(encrypted_commit_path); }
            catch(const std::runtime_error&) { commit_wrong_key_rejected=true; }
            require(commit_wrong_key_rejected,"encrypted commit index must reject an incorrect key");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for missing commit-index key test");
            bool commit_missing_key_rejected=false;
            try { shardkv::replication::RaftCommitIndexStore invalid(encrypted_commit_path); }
            catch(const std::runtime_error&) { commit_missing_key_rejected=true; }
            require(commit_missing_key_rejected,"encrypted commit index must never fall back without its key");
            const auto legacy_commit_path=root/"legacy-raft-commit"/"commit.bin";
            {
                shardkv::replication::RaftCommitIndexStore legacy(legacy_commit_path);
                legacy.persist(4);
            }
            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for legacy commit-index compatibility test");
            bool legacy_commit_rejected=false;
            try { shardkv::replication::RaftCommitIndexStore invalid(legacy_commit_path); }
            catch(const std::runtime_error&) { legacy_commit_rejected=true; }
            require(legacy_commit_rejected,
                    "encrypted mode must refuse plaintext commit indexes until explicit offline migration");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for legacy commit-index compatibility test");
            {
                shardkv::replication::RaftCommitIndexStore legacy(legacy_commit_path);
                require(legacy.value()==4,
                        "legacy plaintext commit indexes must remain readable when encryption is disabled");
            }

            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for Raft configuration encryption tests");
            const auto encrypted_config_path=root/"encrypted-raft-config"/"configuration.bin";
            {
                shardkv::replication::RaftConfigurationStore config_store(encrypted_config_path);
                shardkv::replication::RaftConfiguration config({"node-alpha","node-beta"});
                config.add_learner("learner-secret","127.0.0.1",8123);
                config_store.persist(config);
            }
            std::vector<unsigned char> encrypted_config_bytes;
            {
                std::ifstream in(encrypted_config_path,std::ios::binary);
                encrypted_config_bytes.assign(std::istreambuf_iterator<char>(in),{});
            }
            const std::array<unsigned char,8> config_magic{'S','K','V','R','C','F','G','2'};
            require(encrypted_config_bytes.size()>60&&
                    std::equal(config_magic.begin(),config_magic.end(),encrypted_config_bytes.begin()),
                    "Raft membership configuration must use the authenticated encryption envelope");
            const std::string config_disk(encrypted_config_bytes.begin(),encrypted_config_bytes.end());
            require(config_disk.find("node-alpha")==std::string::npos&&
                    config_disk.find("learner-secret")==std::string::npos,
                    "encrypted Raft configuration must not expose voter or learner identities");
            {
                shardkv::replication::RaftConfigurationStore recovered(encrypted_config_path);
                const auto config=recovered.configuration();
                require(config.members()==std::set<std::string>({"node-alpha","node-beta"})&&
                        config.learners().contains("learner-secret"),
                        "encrypted Raft configuration must preserve voters and learner endpoints after restart");
            }
            const auto tampered_config_path=root/"encrypted-raft-config-tampered.bin";
            std::filesystem::copy_file(encrypted_config_path,tampered_config_path);
            {
                std::fstream file(tampered_config_path,std::ios::binary|std::ios::in|std::ios::out);
                file.seekg(-1,std::ios::end);char byte{};file.get(byte);
                file.seekp(-1,std::ios::end);file.put(static_cast<char>(byte^0x01));
                require(static_cast<bool>(file),"fault injection must corrupt encrypted Raft config tag");
            }
            bool config_tamper_rejected=false;
            try { shardkv::replication::RaftConfigurationStore invalid(tampered_config_path); }
            catch(const std::runtime_error&) { config_tamper_rejected=true; }
            require(config_tamper_rejected,"encrypted Raft configuration authentication failure must stop recovery");
            if(::setenv("SHARDKV_WAL_KEY_FILE",wrong_key.c_str(),1)<0)
                throw std::runtime_error("cannot switch Raft configuration test key");
            bool config_wrong_key_rejected=false;
            try { shardkv::replication::RaftConfigurationStore invalid(encrypted_config_path); }
            catch(const std::runtime_error&) { config_wrong_key_rejected=true; }
            require(config_wrong_key_rejected,"encrypted Raft configuration must reject an incorrect key");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for missing Raft configuration key test");
            bool config_missing_key_rejected=false;
            try { shardkv::replication::RaftConfigurationStore invalid(encrypted_config_path); }
            catch(const std::runtime_error&) { config_missing_key_rejected=true; }
            require(config_missing_key_rejected,"encrypted Raft configuration must never fall back without its key");
            const auto legacy_config_path=root/"legacy-raft-config"/"configuration.bin";
            {
                shardkv::replication::RaftConfigurationStore legacy(legacy_config_path);
                legacy.persist(shardkv::replication::RaftConfiguration({"legacy-node"}));
            }
            if(::setenv("SHARDKV_WAL_KEY_FILE",key_path.c_str(),1)<0)
                throw std::runtime_error("cannot enable key for legacy Raft config compatibility test");
            bool legacy_config_rejected=false;
            try { shardkv::replication::RaftConfigurationStore invalid(legacy_config_path); }
            catch(const std::runtime_error&) { legacy_config_rejected=true; }
            require(legacy_config_rejected,
                    "encrypted mode must refuse plaintext Raft configurations until explicit offline migration");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("cannot disable key for legacy Raft config compatibility test");
            {
                shardkv::replication::RaftConfigurationStore legacy(legacy_config_path);
                require(legacy.configuration().members()==std::set<std::string>({"legacy-node"}),
                        "legacy plaintext Raft configurations must remain readable when encryption is disabled");
            }
        }

        {
            const auto exclusive_dir = root / "exclusive-storage";
            {
                shardkv::Engine owner(exclusive_dir);
                bool rejected = false;
                try {
                    shardkv::Engine duplicate(exclusive_dir);
                } catch (const std::runtime_error&) {
                    rejected = true;
                }
                require(rejected,
                        "opening one storage directory twice must fail instead of allowing concurrent writers");
                owner.put("lock-owner", "preserved");
            }
            {
                shardkv::Engine reopened(exclusive_dir);
                require(reopened.get("lock-owner") == "preserved",
                        "storage directory lock must be released when its owner closes");
            }
        }

        {
            const auto close_failure_dir=root/"wal-close-failure";
            {
                shardkv::Engine engine(close_failure_dir);
                if(::setenv("SHARDKV_TEST_ENGINE_WAL_CLOSE","1",1)<0)
                    throw std::runtime_error("cannot enable WAL close failure injection");
                bool close_failure_reported=false;
                try { engine.put("durable-before-reported-close-failure","value"); }
                catch(const std::system_error&) { close_failure_reported=true; }
                if(::unsetenv("SHARDKV_TEST_ENGINE_WAL_CLOSE")<0)
                    throw std::runtime_error("cannot disable WAL close failure injection");
                require(close_failure_reported,
                        "WAL close failure must be reported to the caller");
                bool restart_required=false;
                try { engine.put("must-not-append","value"); }
                catch(const std::runtime_error&) { restart_required=true; }
                require(restart_required,
                        "WAL close failure must force restart before subsequent writes");
                struct stat wal_stat{};
                require(::stat((close_failure_dir/"wal.log").c_str(),&wal_stat)==0&&
                        S_ISREG(wal_stat.st_mode)&&(wal_stat.st_mode&0077)==0,
                        "plaintext WAL must be a private regular file");
            }
            {
                shardkv::Engine recovered(close_failure_dir);
                require(recovered.get("durable-before-reported-close-failure")=="value",
                        "restart must recover the fsynced WAL record after an ambiguous close failure");
                require(!recovered.get("must-not-append").has_value(),
                        "writes after an ambiguous WAL close failure must not be appended");
            }
        }

        {
            shardkv::Engine engine(dir);
            engine.put("alpha", "one");
            engine.put("space", "two words");
            require(engine.get("alpha") == "one", "GET should return written value");
            engine.flush();
            engine.put("after-flush", "wal-replay");
        }
        {
            shardkv::Engine recovered(dir);
            require(recovered.get("alpha") == "one", "snapshot value should recover");
            require(recovered.get("space") == "two words", "values with spaces should recover");
            require(recovered.get("after-flush") == "wal-replay", "WAL tail should recover");
            recovered.flush();
            require(std::filesystem::file_size(dir/"wal.log")==0,
                    "second snapshot should truncate only its covered WAL prefix");
            recovered.erase("alpha");
        }

        {
            const auto legacy_dir=root/"legacy-snapshot";
            std::filesystem::create_directories(legacy_dir);
            {
                std::ofstream out(legacy_dir/"snapshot.sst",std::ios::binary);
                const auto write_u32=[&](std::uint32_t value) {
                    for(int shift=24;shift>=0;shift-=8)out.put(static_cast<char>((value>>shift)&0xffU));
                };
                const auto write_field=[&](const std::string& value) {
                    write_u32(static_cast<std::uint32_t>(value.size()));
                    out.write(value.data(),static_cast<std::streamsize>(value.size()));
                };
                write_field("legacy-key");write_field("legacy-value");
            }
            shardkv::Engine legacy(legacy_dir);
            require(legacy.get("legacy-key")=="legacy-value",
                    "new engine must continue reading the original snapshot format");
        }
        {
            const auto boundary_dir=root/"snapshot-boundary";
            std::filesystem::create_directories(boundary_dir);
            const auto append_u32=[](std::vector<std::uint8_t>& bytes,std::uint32_t value) {
                for(int shift=24;shift>=0;shift-=8)bytes.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
            };
            const auto append_u64=[](std::vector<std::uint8_t>& bytes,std::uint64_t value) {
                for(int shift=56;shift>=0;shift-=8)bytes.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
            };
            const auto append_field=[&](std::vector<std::uint8_t>& bytes,const std::string& value) {
                append_u32(bytes,static_cast<std::uint32_t>(value.size()));
                bytes.insert(bytes.end(),value.begin(),value.end());
            };
            const auto checksum=[](const std::vector<std::uint8_t>& bytes) {
                std::uint32_t crc=0xffffffffU;
                for(const auto byte:bytes) {
                    crc^=byte;
                    for(int bit=0;bit<8;++bit)
                        crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));
                }
                return ~crc;
            };
            const auto make_put=[&](const std::string& key,const std::string& value) {
                std::vector<std::uint8_t> record{1};
                append_field(record,key);append_field(record,value);
                return record;
            };
            const auto covered=make_put("snapshot-key","snapshot-value");
            const auto tail=make_put("tail-key","tail-value");
            std::vector<std::uint8_t> wal=covered;
            wal.insert(wal.end(),tail.begin(),tail.end());
            {
                std::ofstream out(boundary_dir/"wal.log",std::ios::binary);
                out.write(reinterpret_cast<const char*>(wal.data()),static_cast<std::streamsize>(wal.size()));
            }
            std::vector<std::uint8_t> snapshot{'S','K','S','1'};
            append_u64(snapshot,covered.size());
            append_field(snapshot,"snapshot-key");append_field(snapshot,"snapshot-value");
            append_u32(snapshot,checksum(snapshot));
            {
                std::ofstream out(boundary_dir/"snapshot.sst",std::ios::binary);
                out.write(reinterpret_cast<const char*>(snapshot.data()),static_cast<std::streamsize>(snapshot.size()));
            }
            {
                shardkv::Engine recovered(boundary_dir);
                require(recovered.get("snapshot-key")=="snapshot-value",
                        "snapshot boundary must skip WAL records already covered by snapshot");
                require(recovered.get("tail-key")=="tail-value",
                        "snapshot boundary must replay WAL records after the snapshot");
                recovered.put("post-recovery","still-recoverable");
            }
            {
                shardkv::Engine recovered(boundary_dir);
                require(recovered.get("tail-key")=="tail-value"&&
                        recovered.get("post-recovery")=="still-recoverable",
                        "new WAL writes after a pre-truncation crash must survive another restart");
            }
        }

        {
            const auto tail_dir=root/"torn-wal";
            {
                shardkv::Engine engine(tail_dir);
                engine.put("before-tail","preserved");
            }
            {
                std::ofstream tail(tail_dir/"wal.log",std::ios::binary|std::ios::app);
                tail.put(static_cast<char>(1));
            }
            {
                shardkv::Engine recovered(tail_dir);
                require(recovered.get("before-tail")=="preserved","valid WAL prefix should recover after a torn tail");
                recovered.put("after-tail","new-record");
            }
            {
                shardkv::Engine recovered(tail_dir);
                require(recovered.get("after-tail")=="new-record","new writes after a torn tail must remain recoverable");
            recovered.flush();
            require(std::filesystem::file_size(tail_dir/"wal.log")==0,
                    "snapshot after torn-tail repair should safely truncate the repaired WAL");
            }
        }
        {
            shardkv::Engine recovered(dir);
            require(!recovered.get("alpha"), "delete should recover");
            const auto parsed = shardkv::parse_command("SET greeting hello world");
            require(parsed.type == shardkv::Command::Type::Set, "SET parser should accept values with spaces");
            require(parsed.value == "hello world", "SET parser should preserve value");
            require(shardkv::execute_command(recovered, shardkv::parse_command("PING")) == "PONG",
                    "PING should return PONG");
            const auto engine_info=shardkv::execute_command(recovered,shardkv::parse_command("INFO"));
            require(engine_info.find("INFO replication=disabled")!=std::string::npos&&
                    engine_info.find(" keys=")!=std::string::npos&&
                    engine_info.find(" wal_bytes=")!=std::string::npos&&
                    engine_info.find(" storage_encryption=")!=std::string::npos,
                    "INFO should expose storage metrics when replication is disabled");
        }

        const auto replica_path = replica_dir / "replica.wal";
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            using shardkv::replication::ApplyResult;
            using shardkv::replication::Operation;
            require(replica.apply(1, Operation::Put, "replicated", "first") == ApplyResult::Applied,
                    "first replication record should apply");
            require(replica.apply(1, Operation::Put, "replicated", "first") == ApplyResult::Duplicate,
                    "identical duplicate sequence should be ignored");
            require(replica.apply(1, Operation::Put, "replicated", "conflicting") == ApplyResult::Conflict,
                    "reusing a sequence with different data must be rejected");
            require(replica.apply(3, Operation::Put, "gap", "rejected") == ApplyResult::Gap,
                    "out-of-order sequence should be rejected");
            require(replica.apply(2, Operation::Put, "replicated", "second") == ApplyResult::Applied,
                    "next contiguous record should apply");
            require(follower.get("replicated") == "second", "latest replicated value should be visible");
            require(replica.last_sequence() == 2, "replica sequence should advance contiguously");
        }
        {
            std::ofstream tail(replica_path, std::ios::binary | std::ios::app);
            tail.write("SK", 2);
        }
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            require(replica.last_sequence() == 2, "replica sequence should recover from its log");
            require(follower.get("replicated") == "second", "replica data should recover after restart");
            require(replica.apply(3, shardkv::replication::Operation::Delete, "replicated") ==
                        shardkv::replication::ApplyResult::Applied,
                    "next sequence should apply after restart");
        }
        {
            shardkv::Engine follower(root / "follower-data");
            shardkv::replication::ReplicaLog replica(replica_path, follower);
            require(!follower.get("replicated"), "replicated delete should survive restart");
            require(replica.last_sequence() == 3, "delete sequence should survive restart");
            require(replica.apply(3,shardkv::replication::Operation::Delete,"replicated")==
                    shardkv::replication::ApplyResult::Duplicate,
                    "identical duplicate must remain detectable after follower restart");
            require(replica.apply(3,shardkv::replication::Operation::Put,"replicated","wrong")==
                    shardkv::replication::ApplyResult::Conflict,
                    "conflicting duplicate must remain detectable after follower restart");
        }


        {
            const auto replica_key_path=root/"replica-log.key";
            {
                std::array<unsigned char,32> key{};
                for(std::size_t i=0;i<key.size();++i)key[i]=static_cast<unsigned char>(0x91+i);
                std::ofstream out(replica_key_path,std::ios::binary|std::ios::trunc);
                out.write(reinterpret_cast<const char*>(key.data()),static_cast<std::streamsize>(key.size()));out.close();
                if(!out||::chmod(replica_key_path.c_str(),S_IRUSR|S_IWUSR)<0)throw std::runtime_error("cannot create private ReplicaLog encryption key");
            }
            if(::setenv("SHARDKV_WAL_KEY_FILE",replica_key_path.c_str(),1)<0)throw std::runtime_error("cannot enable ReplicaLog encryption");
            const auto encrypted_log=root/"encrypted-replica"/"replica.wal";
            const auto encrypted_engine=root/"encrypted-replica"/"engine";
            {
                shardkv::Engine engine(encrypted_engine);shardkv::replication::ReplicaLog log(encrypted_log,engine);
                if(::setenv("SHARDKV_TEST_REPLICA_LOG_FAIL_AFTER_FSYNC","1",1)<0)throw std::runtime_error("enable ReplicaLog crash-window injection");
                bool interrupted=false;
                try{(void)log.apply(1,shardkv::replication::Operation::Put,"replica-encrypted-secret","replica-value-must-not-be-plaintext");}
                catch(const std::runtime_error&){interrupted=true;}
                if(::unsetenv("SHARDKV_TEST_REPLICA_LOG_FAIL_AFTER_FSYNC")<0)throw std::runtime_error("disable ReplicaLog crash-window injection");
                require(interrupted&&!engine.get("replica-encrypted-secret"),"fault injection should stop after durable log append and before Engine mutation");
            }
            std::vector<char> bytes;{std::ifstream in(encrypted_log,std::ios::binary);bytes.assign(std::istreambuf_iterator<char>(in),{});}
            const std::string disk(bytes.begin(),bytes.end());
            require(disk.find("replica-encrypted-secret")==std::string::npos&&disk.find("replica-value-must-not-be-plaintext")==std::string::npos,"encrypted ReplicaLog must not expose keys or values");
            require(bytes.size()>8&&disk.substr(0,4)=="SKR3","encrypted ReplicaLog must use authenticated SKR2 frames");
            {std::ofstream tail(encrypted_log,std::ios::binary|std::ios::app);tail.write("SKR",3);require(static_cast<bool>(tail),"append incomplete encrypted frame prefix");}
            {
                shardkv::Engine engine(encrypted_engine);shardkv::replication::ReplicaLog recovered(encrypted_log,engine);
                require(recovered.last_sequence()==1&&engine.get("replica-encrypted-secret")=="replica-value-must-not-be-plaintext","encrypted ReplicaLog should truncate a torn tail and replay after restart");
            }
            const auto tampered=root/"encrypted-replica-tampered.wal";std::filesystem::copy_file(encrypted_log,tampered,std::filesystem::copy_options::overwrite_existing);
            {std::fstream f(tampered,std::ios::binary|std::ios::in|std::ios::out);f.seekg(-1,std::ios::end);char b{};f.get(b);f.seekp(-1,std::ios::end);f.put(static_cast<char>(b^1));require(static_cast<bool>(f),"tamper encrypted ReplicaLog tag");}
            bool rejected=false;try{shardkv::Engine engine(root/"tampered-replica-engine");shardkv::replication::ReplicaLog invalid(tampered,engine);}catch(const std::runtime_error&){rejected=true;}
            require(rejected,"complete encrypted ReplicaLog records with invalid GCM tags must fail closed");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)throw std::runtime_error("cannot disable ReplicaLog encryption test key");
        }
        {
            // Build a legacy SKR2 frame exactly as the previous single-key format did.
            const auto old_key_path=root/"replica-key-old.bin";
            const auto new_key_path=root/"replica-key-new.bin";
            generate_backup_encryption_key(old_key_path,0x21);
            generate_backup_encryption_key(new_key_path,0x71);
            std::array<unsigned char,32> old_key{};
            {std::ifstream in(old_key_path,std::ios::binary);in.read(reinterpret_cast<char*>(old_key.data()),old_key.size());require(in.gcount()==static_cast<std::streamsize>(old_key.size()),"read old ReplicaLog key");}
            std::vector<std::uint8_t> body;
            auto put32=[](std::vector<std::uint8_t>& out,std::uint32_t v){for(int s=24;s>=0;s-=8)out.push_back(static_cast<std::uint8_t>(v>>s));};
            auto put64=[](std::vector<std::uint8_t>& out,std::uint64_t v){for(int s=56;s>=0;s-=8)out.push_back(static_cast<std::uint8_t>(v>>s));};
            put64(body,1);body.push_back(static_cast<std::uint8_t>(shardkv::replication::Operation::Put));put32(body,10);put32(body,12);
            const std::string old_record_key="legacy-key",old_record_value="legacy-value";
            body.insert(body.end(),old_record_key.begin(),old_record_key.end());body.insert(body.end(),old_record_value.begin(),old_record_value.end());
            const std::array<std::uint8_t,8> old_magic{'S','K','R','2','R','E','C',0};
            const auto encrypted=shardkv::replication::detail::encrypt_storage_file(old_key,old_magic,"ShardKV ReplicaLog record v2",body);
            std::vector<std::uint8_t> legacy_frame{'S','K','R','2'};put32(legacy_frame,static_cast<std::uint32_t>(encrypted.size()));legacy_frame.insert(legacy_frame.end(),encrypted.begin(),encrypted.end());
            const auto rotating_log=root/"replica-key-rotation"/"replica.wal";
            std::filesystem::create_directories(rotating_log.parent_path());
            if(::unsetenv("SHARDKV_WAL_ACTIVE_KEY_ID")<0)throw std::runtime_error("clear ReplicaLog active key override");
            if(::unsetenv("SHARDKV_WAL_KEYRING_FILE")<0)throw std::runtime_error("clear inherited ReplicaLog keyring");
            {std::ofstream out(rotating_log,std::ios::binary|std::ios::trunc);out.write(reinterpret_cast<const char*>(legacy_frame.data()),static_cast<std::streamsize>(legacy_frame.size()));out.close();require(static_cast<bool>(out)&&::chmod(rotating_log.c_str(),S_IRUSR|S_IWUSR)==0,"write private legacy SKR2 fixture");}
            if(::setenv("SHARDKV_WAL_KEY_FILE",old_key_path.c_str(),1)<0)throw std::runtime_error("set legacy ReplicaLog key");
            {
                shardkv::Engine engine(root/"replica-key-rotation"/"engine");
                shardkv::replication::ReplicaLog recovered(rotating_log,engine);
                require(recovered.last_sequence()==1&&engine.get(old_record_key)==old_record_value,"single-key configuration must recover historical SKR2 records");
                require(recovered.apply(2,shardkv::replication::Operation::Put,"written-with-legacy-id","two")==shardkv::replication::ApplyResult::Applied,"single-key compatibility must append a key-ID frame");
            }
            auto hex=[](const std::filesystem::path& path){std::ifstream in(path,std::ios::binary);std::array<unsigned char,32> k{};in.read(reinterpret_cast<char*>(k.data()),k.size());if(in.gcount()!=static_cast<std::streamsize>(k.size()))throw std::runtime_error("read key for test keyring");std::ostringstream out;out<<std::hex<<std::setfill('0');for(auto b:k)out<<std::setw(2)<<static_cast<unsigned>(b);return out.str();};
            const auto keyring=root/"replica-keyring.txt";
            auto write_ring=[&](std::string_view active,bool include_legacy){std::ofstream out(keyring,std::ios::trunc);out<<"active="<<active<<"\n";if(include_legacy)out<<"legacy="<<hex(old_key_path)<<"\n";out<<"key-old="<<hex(old_key_path)<<"\n";out<<"key-new="<<hex(new_key_path)<<"\n";out.close();if(!out||::chmod(keyring.c_str(),S_IRUSR|S_IWUSR)<0)throw std::runtime_error("write private ReplicaLog keyring");};
            write_ring("key-new",true);
            if(::setenv("SHARDKV_WAL_KEYRING_FILE",keyring.c_str(),1)<0)throw std::runtime_error("set ReplicaLog keyring");
            {
                shardkv::Engine engine(root/"replica-key-rotation"/"engine");
                shardkv::replication::ReplicaLog rotated(rotating_log,engine);
                require(rotated.last_sequence()==2&&engine.get("written-with-legacy-id")=="two","keyring must automatically select the historical legacy key ID");
                require(rotated.apply(3,shardkv::replication::Operation::Put,"written-with-new-id","three")==shardkv::replication::ApplyResult::Applied,"active key should encrypt new records after rotation");
            }
            std::vector<char> rotated_bytes;{std::ifstream in(rotating_log,std::ios::binary);rotated_bytes.assign(std::istreambuf_iterator<char>(in),{});}
            const std::string rotated_disk(rotated_bytes.begin(),rotated_bytes.end());
            require(rotated_disk.find("legacy")!=std::string::npos&&rotated_disk.find("key-new")!=std::string::npos,"SKR3 frames must persist their key IDs");
            const auto id_tampered=root/"replica-key-id-tampered.wal";
            std::filesystem::copy_file(rotating_log,id_tampered,std::filesystem::copy_options::overwrite_existing);
            const auto key_id_offset=rotated_disk.rfind("key-new");
            require(key_id_offset!=std::string::npos,"find active key ID in latest SKR3 frame");
            {std::fstream f(id_tampered,std::ios::binary|std::ios::in|std::ios::out);f.seekp(static_cast<std::streamoff>(key_id_offset));f.write("key-old",7);require(static_cast<bool>(f),"tamper SKR3 key ID");}
            bool key_id_auth_rejected=false;
            try{shardkv::Engine engine(root/"replica-key-id-tampered-engine");shardkv::replication::ReplicaLog invalid(id_tampered,engine);}
            catch(const std::runtime_error&){key_id_auth_rejected=true;}
            require(key_id_auth_rejected,"changing a durable key ID to another configured key must fail GCM authentication");
            {
                shardkv::Engine engine(root/"replica-key-rotation"/"engine");
                shardkv::replication::ReplicaLog recovered(rotating_log,engine);
                require(recovered.last_sequence()==3&&engine.get("legacy-key")=="legacy-value"&&engine.get("written-with-new-id")=="three","rotated keyring must recover records encrypted under both keys");
            }
            write_ring("key-new",false);
            bool missing_old_key_rejected=false;
            try{shardkv::Engine engine(root/"replica-key-rotation-missing-key");shardkv::replication::ReplicaLog invalid(rotating_log,engine);}
            catch(const std::runtime_error&){missing_old_key_rejected=true;}
            require(missing_old_key_rejected,"recovery must fail closed when a historical key ID is unavailable");
            auto write_new_only_ring=[&](){std::ofstream out(keyring,std::ios::trunc);out<<"active=key-new\nkey-new="<<hex(new_key_path)<<"\n";out.close();if(!out||::chmod(keyring.c_str(),S_IRUSR|S_IWUSR)<0)throw std::runtime_error("write active-only ReplicaLog keyring");};
            // Re-encryption produces a new authenticated generation with no historical key references.
            write_ring("key-new",true);
            {
                shardkv::Engine engine(root/"replica-key-rotation"/"engine");
                shardkv::replication::ReplicaLog log(rotating_log,engine);
                require(log.compact()==3&&log.generation()==1,"ReplicaLog compaction must rewrite all retained records into generation one");
            }
            std::vector<char> compacted_bytes;
            {std::ifstream in(rotating_log,std::ios::binary);compacted_bytes.assign(std::istreambuf_iterator<char>(in),{});}
            const std::string compacted_disk(compacted_bytes.begin(),compacted_bytes.end());
            require(compacted_disk.substr(0,4)=="SKG1"&&compacted_disk.find("key-new")!=std::string::npos&&
                    compacted_disk.find("key-old")==std::string::npos&&compacted_disk.find("legacy")==std::string::npos,
                    "compacted generation must carry its generation header and remove historical key references");
            write_new_only_ring();
            {
                shardkv::Engine engine(root/"replica-key-rotation"/"engine");
                shardkv::replication::ReplicaLog recovered(rotating_log,engine);
                require(recovered.generation()==1&&recovered.last_sequence()==3&&
                        engine.get("legacy-key")=="legacy-value"&&engine.get("written-with-new-id")=="three",
                        "new generation must recover with only the active key after historical key retirement");
            }
            // Simulate a process stop after the temporary generation is durable but before rename.
            std::filesystem::create_directories((root/"replica-compact-before").parent_path());
            const auto mixed_path=root/"replica-compact-before-mixed.wal";
            std::filesystem::copy_file(id_tampered,mixed_path,std::filesystem::copy_options::overwrite_existing);
            {std::fstream f(mixed_path,std::ios::binary|std::ios::in|std::ios::out);f.seekp(static_cast<std::streamoff>(key_id_offset));f.write("key-new",7);require(static_cast<bool>(f),"restore active key ID in interrupted-rotation fixture");}
            ::chmod(mixed_path.c_str(),S_IRUSR|S_IWUSR);
            write_ring("key-new",true);
            {
                shardkv::Engine engine(root/"replica-compact-before"/"engine");
                shardkv::replication::ReplicaLog log(mixed_path,engine);
                if(::setenv("SHARDKV_TEST_REPLICA_COMPACT_FAIL_AFTER_TEMP_FSYNC","1",1)<0)throw std::runtime_error("enable pre-publication compaction fault");
                bool interrupted=false;try{(void)log.compact();}catch(const std::runtime_error&){interrupted=true;}
                if(::unsetenv("SHARDKV_TEST_REPLICA_COMPACT_FAIL_AFTER_TEMP_FSYNC")<0)throw std::runtime_error("disable pre-publication compaction fault");
                require(interrupted,"fault injection must interrupt before generation publication");
            }
            require(std::filesystem::exists(mixed_path.string()+".compact.tmp"),"pre-publication interruption must leave a recoverable orphan generation");
            {
                shardkv::Engine engine(root/"replica-compact-before"/"engine");
                shardkv::replication::ReplicaLog recovered(mixed_path,engine);
                require(recovered.generation()==0&&recovered.last_sequence()==3&&
                        !std::filesystem::exists(mixed_path.string()+".compact.tmp"),
                        "restart must recover the old generation and clean the orphan temporary generation");
            }
            // Simulate interruption after rename but before the directory entry is fsynced.
            // At this boundary either name may survive a power loss, so historical keys
            // must remain available until a later compaction has completed and restarted.
            const auto after_path=root/"replica-compact-after"/"replica.wal";
            std::filesystem::create_directories(after_path.parent_path());
            std::filesystem::copy_file(mixed_path,after_path,std::filesystem::copy_options::overwrite_existing);
            ::chmod(after_path.c_str(),S_IRUSR|S_IWUSR);
            {
                shardkv::Engine engine(root/"replica-compact-after"/"engine");
                shardkv::replication::ReplicaLog log(after_path,engine);
                if(::setenv("SHARDKV_TEST_REPLICA_COMPACT_FAIL_AFTER_RENAME","1",1)<0)throw std::runtime_error("enable post-publication compaction fault");
                bool interrupted=false;try{(void)log.compact();}catch(const std::runtime_error&){interrupted=true;}
                if(::unsetenv("SHARDKV_TEST_REPLICA_COMPACT_FAIL_AFTER_RENAME")<0)throw std::runtime_error("disable post-publication compaction fault");
                require(interrupted,"fault injection must interrupt after generation publication");
                bool writes_blocked=false;
                try{(void)log.apply(4,shardkv::replication::Operation::Put,"must-not-append","stale-fd");}
                catch(const std::runtime_error&){writes_blocked=true;}
                require(writes_blocked,"writes must be blocked after an interrupted generation publication");
            }
            // Keep both keys: a crash before directory fsync may recover either generation.
            write_ring("key-new",true);
            {
                shardkv::Engine engine(root/"replica-compact-after"/"engine");
                shardkv::replication::ReplicaLog recovered(after_path,engine);
                require((recovered.generation()==0||recovered.generation()==1)&&recovered.last_sequence()==3,
                        "restart at the rename/fsync boundary must recover a complete old or new generation");
                if(recovered.generation()==0)
                    require(recovered.compact()==3&&recovered.generation()==1,
                            "recovery of the old generation must permit a fresh durable compaction");
            }
            // Retirement is permitted only after a successful publication and restart
            // with the active key alone, not merely after rename returned.
            write_new_only_ring();
            {
                shardkv::Engine engine(root/"replica-compact-after"/"engine");
                shardkv::replication::ReplicaLog recovered(after_path,engine);
                require(recovered.generation()==1&&recovered.last_sequence()==3,
                        "historical key retirement must succeed only after a durable active-key generation is recovered");
            }
            {
                namespace enc=shardkv::replication::detail;
                std::array<unsigned char,32> old_master{},new_master{};
                if(::setenv("SHARDKV_WAL_KEY_FILE",old_key_path.c_str(),1)<0||
                   !enc::load_storage_key(old_master))throw std::runtime_error("load old storage test key");
                if(::setenv("SHARDKV_WAL_KEY_FILE",new_key_path.c_str(),1)<0||
                   !enc::load_storage_key(new_master))throw std::runtime_error("load new storage test key");
                enc::StorageKeyring both;
                both.keys.emplace("key-old",old_master);
                both.keys.emplace("key-new",new_master);
                both.active_id="key-new";both.enabled=true;
                const std::array<std::uint8_t,8> old_magic{'T','E','S','T','S','T','O','1'};
                const std::array<std::uint8_t,8> new_magic{'T','E','S','T','S','T','O','2'};
                const std::string secret="rotation-secret-never-on-disk";
                const std::vector<std::uint8_t> plain(secret.begin(),secret.end());
                const auto rotation_path=root/"storage-generation-rotation.bin";
                auto old_envelope=enc::encrypt_storage_file_keyed(old_master,"key-old",4,new_magic,
                    "ShardKV test generation rotation",plain);
                {std::ofstream out(rotation_path,std::ios::binary|std::ios::trunc);out.write(
                    reinterpret_cast<const char*>(old_envelope.data()),static_cast<std::streamsize>(old_envelope.size()));}
                const auto opened=enc::decrypt_and_rotate_storage_file(rotation_path,both,old_magic,new_magic,
                    "ShardKV test generation rotation",old_envelope,1024);
                require(opened.plaintext==plain&&opened.key_id=="key-new"&&opened.generation==5,
                    "storage recovery must re-encrypt historical key IDs into a new active generation");
                std::vector<std::uint8_t> rotated;{std::ifstream in(rotation_path,std::ios::binary);rotated.assign(std::istreambuf_iterator<char>(in),{});}
                require(rotated.size()>20&&std::string(rotated.begin()+10,rotated.begin()+17)=="key-new"&&
                    std::string(rotated.begin(),rotated.end()).find(secret)==std::string::npos,
                    "rotated generation must persist its key ID and keep plaintext secret out of storage");
                enc::StorageKeyring active_only;
                active_only.keys.emplace("key-new",new_master);active_only.active_id="key-new";active_only.enabled=true;
                const auto active_recovered=enc::decrypt_and_rotate_storage_file(rotation_path,active_only,
                    old_magic,new_magic,"ShardKV test generation rotation",rotated,1024);
                require(active_recovered.plaintext==plain&&active_recovered.generation==5,
                    "new generation must recover with only the active key after successful rotation");

                const auto interrupted_path=root/"storage-generation-interrupted.bin";
                auto old_again=enc::encrypt_storage_file_keyed(old_master,"key-old",9,new_magic,
                    "ShardKV test generation rotation",plain);
                {std::ofstream out(interrupted_path,std::ios::binary|std::ios::trunc);out.write(
                    reinterpret_cast<const char*>(old_again.data()),static_cast<std::streamsize>(old_again.size()));}
                if(::setenv("SHARDKV_TEST_STORAGE_ROTATION_FAIL_AFTER_RENAME","1",1)<0)
                    throw std::runtime_error("enable storage rotation crash hook");
                bool interrupted=false;
                try{(void)enc::decrypt_and_rotate_storage_file(interrupted_path,both,old_magic,new_magic,
                    "ShardKV test generation rotation",old_again,1024);}
                catch(const std::runtime_error&){interrupted=true;}
                if(::unsetenv("SHARDKV_TEST_STORAGE_ROTATION_FAIL_AFTER_RENAME")<0)
                    throw std::runtime_error("disable storage rotation crash hook");
                require(interrupted,"fault injection must interrupt rotation after atomic generation rename");
                std::vector<std::uint8_t> after_interruption;
                {std::ifstream in(interrupted_path,std::ios::binary);after_interruption.assign(
                    std::istreambuf_iterator<char>(in),{});}
                const auto restarted=enc::decrypt_and_rotate_storage_file(interrupted_path,both,old_magic,new_magic,
                    "ShardKV test generation rotation",after_interruption,1024);
                require(restarted.plaintext==plain&&restarted.key_id=="key-new"&&restarted.generation==10,
                    "restart after interrupted rotation must recover the complete published generation");
                OPENSSL_cleanse(old_master.data(),old_master.size());
                OPENSSL_cleanse(new_master.data(),new_master.size());
            }
            if(::unsetenv("SHARDKV_WAL_KEYRING_FILE")<0)throw std::runtime_error("unset ReplicaLog keyring");
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)throw std::runtime_error("unset legacy Engine encryption key");
        }

        {
            using shardkv::routing::Node;
            shardkv::routing::Partitioner old_ring({
                Node{"node-a","127.0.0.1",7101}, Node{"node-b","127.0.0.1",7102},
                Node{"node-c","127.0.0.1",7103}
            });
            shardkv::routing::Partitioner expanded_ring({
                Node{"node-a","127.0.0.1",7101}, Node{"node-b","127.0.0.1",7102},
                Node{"node-c","127.0.0.1",7103}, Node{"node-d","127.0.0.1",7104}
            });
            require(old_ring.size()==3 && expanded_ring.size()==4,"ring should retain configured nodes");
            std::size_t unchanged=0;
            for(int i=0;i<1000;++i) {
                const auto key="customer-"+std::to_string(i);
                if(old_ring.owner(key).id==expanded_ring.owner(key).id) ++unchanged;
            }
            require(unchanged>650,"adding one node should preserve most existing key owners");
            shardkv::routing::Partitioner same_ring({
                Node{"node-a","127.0.0.1",7101}, Node{"node-b","127.0.0.1",7102},
                Node{"node-c","127.0.0.1",7103}
            });
            require(old_ring.owner("customer-42").id==same_ring.owner("customer-42").id,
                    "consistent hashing must be deterministic across instances");
            bool rejected=false;
            try { shardkv::routing::Partitioner invalid({}); } catch(const std::invalid_argument&) { rejected=true; }
            require(rejected,"empty node list must be rejected");
            rejected=false;
            try { shardkv::routing::Partitioner invalid({Node{"same","127.0.0.1",7101},Node{"same","127.0.0.1",7102}}); }
            catch(const std::invalid_argument&) { rejected=true; }
            require(rejected,"duplicate node ids must be rejected");
        }


        {
            using shardkv::routing::Node;
            using shardkv::routing::StorageNode;
            const std::vector<StorageNode> old_nodes{
                {Node{"old-a","127.0.0.1",7201},root/"rebalance-a"},
                {Node{"old-b","127.0.0.1",7202},root/"rebalance-b"},
                {Node{"old-c","127.0.0.1",7203},root/"rebalance-c"}
            };
            const std::vector<StorageNode> new_nodes{
                old_nodes[0],old_nodes[1],old_nodes[2],
                {Node{"new-d","127.0.0.1",7204},root/"rebalance-d"}
            };
            shardkv::routing::Partitioner old_ring({old_nodes[0].node,old_nodes[1].node,old_nodes[2].node});
            shardkv::routing::Partitioner new_ring({new_nodes[0].node,new_nodes[1].node,
                                                    new_nodes[2].node,new_nodes[3].node});
            {
                std::vector<std::unique_ptr<shardkv::Engine>> stores;
                for(const auto& node:old_nodes)
                    stores.push_back(std::make_unique<shardkv::Engine>(node.data_directory));
                for(int i=0;i<500;++i) {
                    const auto key="rebalance-key-"+std::to_string(i);
                    const auto value="value-"+std::to_string(i);
                    const auto& owner=old_ring.owner(key);
                    for(std::size_t n=0;n<old_nodes.size();++n)
                        if(old_nodes[n].node.id==owner.id)stores[n]->put(key,value);
                }
            }
            const auto moved=shardkv::routing::rebalance_offline(old_nodes,new_nodes);
            require(moved>0,"adding a node should move at least some keys");
            require(shardkv::routing::rebalance_offline(old_nodes,new_nodes)==0,
                    "re-running offline rebalancing should be idempotent");
            std::map<std::string,int> copies;
            for(const auto& node:new_nodes) {
                shardkv::Engine store(node.data_directory);
                for(const auto& [key,value]:store.scan()) {
                    require(new_ring.owner(key).id==node.node.id,
                            "every migrated key must reside on its new ring owner");
                    require(value.starts_with("value-"),"migration must preserve values");
                    ++copies[key];
                }
            }
            require(copies.size()==500,"rebalancing must preserve every key");
            for(const auto& [key,count]:copies)
                require(count==1,"rebalancing must leave exactly one copy per key");
        }

        const auto port=unused_port();
        replica_pid=::fork();
        if(replica_pid<0) throw std::runtime_error("fork failed for replica integration test");
        if(replica_pid==0){
            try { shardkv::replication::run_replica_server(port,(root/"tcp-node").string()); }
            catch(const std::exception& error) { std::cerr << "replica test server: " << error.what() << '\n'; }
            _exit(0);
        }
        bool connected=false;
        shardkv::replication::TransportReply network_reply{};
        for(int attempt=0;attempt<15&&!connected;++attempt){
            try {
                network_reply=shardkv::replication::send_record({"127.0.0.1",port},1,
                    shardkv::replication::Operation::Put,"over-tcp","network-value",1);
                connected=true;
            } catch(...) { std::this_thread::sleep_for(std::chrono::milliseconds(100)); }
        }
        require(connected,"replica TCP node should accept a framed request");
        require(network_reply.result==shardkv::replication::ApplyResult::Applied,
                "TCP request should be applied on follower");
        const auto duplicate=shardkv::replication::send_record({"127.0.0.1",port},1,
            shardkv::replication::Operation::Put,"over-tcp","network-value",1);
        require(duplicate.result==shardkv::replication::ApplyResult::Duplicate,
                "retry after reconnect should be idempotent");
        const auto conflict=shardkv::replication::send_record({"127.0.0.1",port},1,
            shardkv::replication::Operation::Put,"over-tcp","different-value",1);
        require(conflict.result==shardkv::replication::ApplyResult::Conflict,
                "TCP follower must reject a conflicting duplicate sequence");
        const auto gap=shardkv::replication::send_record({"127.0.0.1",port},3,
            shardkv::replication::Operation::Put,"gap","value",1);
        require(gap.result==shardkv::replication::ApplyResult::Gap,
                "TCP follower should reject sequence gaps");

        const auto outbox_path=root/"leader-outbox.wal";
        {
            shardkv::replication::LeaderOutbox outbox(outbox_path);
            require(outbox.append(shardkv::replication::Operation::Put,"over-tcp","network-value")==1,
                    "outbox should assign the first sequence");
            require(outbox.append(shardkv::replication::Operation::Put,"backfilled","second-record")==2,
                    "outbox should assign contiguous sequences");
            require(outbox.pending_count()==2,"new outbox records should be pending");
            require(outbox.replicate_pending({"127.0.0.1",port},1)==2,
                    "outbox should retry the duplicate and backfill the missing record");
            require(outbox.pending_count()==0 && outbox.acknowledged_sequence()==2,
                    "outbox should persist its acknowledgement checkpoint");
        }
        {
            shardkv::replication::LeaderOutbox recovered(outbox_path);
            require(recovered.last_sequence()==2 && recovered.acknowledged_sequence()==2,
                    "outbox sequence and acknowledgement should survive restart");
            require(recovered.pending_count()==0,"recovered outbox should have no pending records");
        }
        {
            shardkv::replication::LeaderOutbox compacted(outbox_path);
            require(compacted.compact()==2,
                    "compaction should remove exactly the acknowledged outbox prefix");
            require(compacted.records().empty() && compacted.last_sequence()==2 &&
                    compacted.acknowledged_sequence()==2 && compacted.pending_count()==0,
                    "compaction should retain sequence state while removing acknowledged records");
            require(compacted.append(shardkv::replication::Operation::Put,"after-compact","three")==3,
                    "appending after compaction should continue the original sequence");
        }
        {
            shardkv::replication::LeaderOutbox recovered_compacted(outbox_path);
            require(recovered_compacted.last_sequence()==3 &&
                    recovered_compacted.acknowledged_sequence()==2 &&
                    recovered_compacted.pending_count()==1 &&
                    recovered_compacted.records().size()==1 &&
                    recovered_compacted.records().front().sequence==3,
                    "compacted outbox should recover its base and retained sequence suffix");
        }
        const auto valid_ack_source = root / "valid-outbox.ack";
        std::filesystem::copy_file(outbox_path.string() + ".ack", valid_ack_source,
                                   std::filesystem::copy_options::overwrite_existing);
        {
            const auto compacted_log = root / "compacted-stale-ack.wal";
            std::filesystem::copy_file(outbox_path, compacted_log,
                                       std::filesystem::copy_options::overwrite_existing);
            const auto stale_ack = std::filesystem::path(compacted_log.string() + ".ack");
            std::filesystem::copy_file(valid_ack_source, stale_ack,
                                       std::filesystem::copy_options::overwrite_existing);
            // Lower the checkpoint to sequence one and recompute its CRC.
            std::array<std::uint8_t,8> sequence_bytes{0,0,0,0,0,0,0,1};
            std::uint32_t crc=0xffffffffU;
            for(const auto byte:sequence_bytes) {
                crc^=byte;
                for(int bit=0;bit<8;++bit)
                    crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));
            }
            crc=~crc;
            std::fstream checkpoint(stale_ack,std::ios::binary|std::ios::in|std::ios::out);
            checkpoint.seekp(4);
            checkpoint.write(reinterpret_cast<const char*>(sequence_bytes.data()),8);
            for(int shift=24;shift>=0;shift-=8)
                checkpoint.put(static_cast<char>((crc>>shift)&0xffU));
            checkpoint.close();
            bool rejected_stale_ack=false;
            try { shardkv::replication::LeaderOutbox invalid(compacted_log); }
            catch(const std::runtime_error&) { rejected_stale_ack=true; }
            require(rejected_stale_ack,
                    "compacted outbox recovery must reject an acknowledgement behind its base");
        }
        {
            std::ofstream corrupt_ack(outbox_path.string()+".ack",std::ios::binary|std::ios::app);
            corrupt_ack.put('x');
            require(static_cast<bool>(corrupt_ack),"test should append malformed checkpoint data");
        }
        bool rejected_trailing_ack=false;
        try { shardkv::replication::LeaderOutbox invalid(outbox_path); }
        catch(const std::runtime_error&) { rejected_trailing_ack=true; }
        require(rejected_trailing_ack,
                "outbox recovery must reject acknowledgement checkpoints with trailing bytes");

        const auto verify_bad_ack = [&](const std::string& suffix, const auto& corrupt) {
            const auto bad_log = root / ("bad-ack-" + suffix + ".wal");
            std::filesystem::copy_file(outbox_path, bad_log,
                                       std::filesystem::copy_options::overwrite_existing);
            const auto bad_ack = std::filesystem::path(bad_log.string() + ".ack");
            std::filesystem::copy_file(valid_ack_source, bad_ack,
                                       std::filesystem::copy_options::overwrite_existing);
            corrupt(bad_ack);
            bool rejected = false;
            try { shardkv::replication::LeaderOutbox invalid(bad_log); }
            catch (const std::runtime_error&) { rejected = true; }
            require(rejected, "outbox recovery must reject malformed acknowledgement checkpoints");
        };
        verify_bad_ack("truncated", [](const std::filesystem::path& path) {
            std::filesystem::resize_file(path, 15);
        });
        verify_bad_ack("magic", [](const std::filesystem::path& path) {
            std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
            file.put('X');
            require(static_cast<bool>(file), "test should corrupt acknowledgement magic");
        });
        verify_bad_ack("checksum", [](const std::filesystem::path& path) {
            std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
            file.seekp(12);
            char byte{};
            file.seekg(12);
            file.get(byte);
            file.seekp(12);
            file.put(static_cast<char>(byte ^ 0x01));
            require(static_cast<bool>(file), "test should corrupt acknowledgement checksum");
        });
        {
            const auto ahead_ack = root / "outbox-ack-ahead.ack";
            std::filesystem::copy_file(valid_ack_source, ahead_ack,
                                       std::filesystem::copy_options::overwrite_existing);
            std::array<std::uint8_t, 8> sequence_bytes{0,0,0,0,0,0,0,4};
            std::uint32_t crc = 0xffffffffU;
            for (const auto byte : sequence_bytes) {
                crc ^= byte;
                for (int bit = 0; bit < 8; ++bit)
                    crc = (crc >> 1U) ^ (0xedb88320U & (0U - (crc & 1U)));
            }
            crc = ~crc;
            std::fstream checkpoint(ahead_ack, std::ios::binary | std::ios::in | std::ios::out);
            checkpoint.seekp(4);
            checkpoint.write(reinterpret_cast<const char*>(sequence_bytes.data()), 8);
            for (int shift = 24; shift >= 0; shift -= 8)
                checkpoint.put(static_cast<char>((crc >> shift) & 0xffU));
            checkpoint.close();
            const auto ahead_log = root / "outbox-ack-ahead.wal";
            std::filesystem::copy_file(outbox_path, ahead_log,
                                       std::filesystem::copy_options::overwrite_existing);
            std::filesystem::copy_file(ahead_ack, ahead_log.string() + ".ack",
                                       std::filesystem::copy_options::overwrite_existing);
            bool rejected_ahead_ack = false;
            try { shardkv::replication::LeaderOutbox invalid(ahead_log); }
            catch (const std::runtime_error&) { rejected_ahead_ack = true; }
            require(rejected_ahead_ack,
                    "outbox recovery must reject an acknowledgement ahead of its log");
        }

        // A CA-trusted server certificate is still rejected when its node identity differs.
        require(::setenv("SHARDKV_REPLICA_PEER_ID","spoofed-peer",1)==0,
                "configure mismatched replica peer identity");
        bool wrong_peer_rejected=false;
        try {
            (void)shardkv::replication::send_record({"127.0.0.1",port},2,
                shardkv::replication::Operation::Put,"must-not-apply","spoofed",0);
        } catch(const std::runtime_error&) { wrong_peer_rejected=true; }
        require(::setenv("SHARDKV_REPLICA_PEER_ID","test-replica",1)==0,
                "restore expected replica peer identity");
        require(wrong_peer_rejected,"replica client must reject a CA-trusted certificate with the wrong node identity");

        // A plaintext SKN1 client must never receive a plaintext SKA1 response.
        {
            sockaddr_in address{}; address.sin_family=AF_INET;
            address.sin_addr.s_addr=htonl(INADDR_LOOPBACK); address.sin_port=htons(port);
            int raw=-1;
            for(int attempt=0;attempt<20;++attempt) {
                raw=::socket(AF_INET,SOCK_STREAM,0);
                require(raw>=0,"plaintext downgrade test socket should be created");
                if(::connect(raw,reinterpret_cast<sockaddr*>(&address),sizeof(address))==0) break;
                ::close(raw); raw=-1;
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            require(raw>=0,"replica TLS listener should accept TCP connections for downgrade test");
            const std::array<char,8> plaintext{'S','K','N','1',0,0,0,17};
            (void)::send(raw,plaintext.data(),plaintext.size(),MSG_NOSIGNAL);
            timeval timeout{2,0}; (void)::setsockopt(raw,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
            std::array<char,16> response{};
            const auto received=::recv(raw,response.data(),response.size(),0);
            require(received<=0 || received<4 || std::memcmp(response.data(),"SKA1",4)!=0,
                    "plaintext replication request must not receive a plaintext protocol response");
            ::close(raw);
        }
        const int stalled_replica_client=connect_idle(port);
        ::kill(replica_pid,SIGTERM);
        int status=0; (void)::waitpid(replica_pid,&status,0); replica_pid=-1;
        require(WIFEXITED(status) && WEXITSTATUS(status)==0,
                "replica server should exit cleanly after SIGTERM with an idle client");
        ::close(stalled_replica_client);
        {
            shardkv::Engine follower(root/"tcp-node"/"data");
            require(follower.get("over-tcp")=="network-value","TCP replicated value must persist on disk");
            require(follower.get("backfilled")=="second-record","outbox backfill must reach follower");
        }

        const auto managed_port=unused_port();
        const auto managed_dir=root/"managed-leader";
        const auto managed_follower_dir=root/"managed-follower";
        {
            shardkv::replication::LeaderOutbox crash_window(managed_dir/"leader.outbox");
            (void)crash_window.append(shardkv::replication::Operation::Put,"recovered-local","from-outbox");
        }
        {
            shardkv::replication::LeaderNode leader(managed_dir,{"127.0.0.1",managed_port},
                                                     std::chrono::milliseconds(50));
            require(leader.get("recovered-local")=="from-outbox",
                    "leader should repair local engine from outbox after a crash window");
            leader.put("normal-write","replicated-automatically");
            require(leader.get("normal-write")=="replicated-automatically",
                    "managed leader should serve its local write");
            leader.erase("recovered-local");
            const auto info=shardkv::execute_command(leader,shardkv::parse_command("INFO"));
            require(info.find("last_sequence=3")!=std::string::npos&&
                    info.find("pending=3")!=std::string::npos,
                    "INFO should expose the managed leader replication backlog");
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
            require(leader.pending_replication()>0,
                    "writes should remain queued while the follower is unavailable");

            managed_replica_pid=::fork();
            if(managed_replica_pid<0) throw std::runtime_error("fork failed for managed replication test");
            if(managed_replica_pid==0) {
                try { shardkv::replication::run_replica_server(managed_port,managed_follower_dir.string()); }
                catch(...) {}
                _exit(0);
            }
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
            while(leader.pending_replication()!=0&&std::chrono::steady_clock::now()<deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            require(leader.pending_replication()==0,
                    "background worker should reconnect and deliver queued writes after follower recovery");
        }
        ::kill(managed_replica_pid,SIGTERM);
        { int status=0; (void)::waitpid(managed_replica_pid,&status,0);
          require(WIFEXITED(status) && WEXITSTATUS(status)==0,
                  "managed replica should exit cleanly after SIGTERM"); }
        managed_replica_pid=-1;
        {
            shardkv::Engine follower(managed_follower_dir/"data");
            require(follower.get("normal-write")=="replicated-automatically",
                    "ordinary leader writes should reach the follower");
            require(!follower.get("recovered-local"),
                    "leader deletes should reach the follower");
        }

        {
            const auto outbox_key_path=root/"outbox-encryption.key";
            std::array<unsigned char,32> outbox_key{};
            for(std::size_t i=0;i<outbox_key.size();++i)outbox_key[i]=static_cast<unsigned char>(i*7U+3U);
            {std::ofstream key(outbox_key_path,std::ios::binary|std::ios::trunc);
             key.write(reinterpret_cast<const char*>(outbox_key.data()),static_cast<std::streamsize>(outbox_key.size()));}
            if(::chmod(outbox_key_path.c_str(),S_IRUSR|S_IWUSR)<0||
               ::setenv("SHARDKV_WAL_KEY_FILE",outbox_key_path.c_str(),1)<0)
                throw std::runtime_error("configure encrypted outbox test key");
            const auto encrypted_port=unused_port();
            const auto encrypted_follower=root/"encrypted-outbox-follower";
            const pid_t encrypted_server=::fork();
            if(encrypted_server<0)throw std::runtime_error("fork encrypted outbox follower");
            if(encrypted_server==0){try{shardkv::replication::run_replica_server(encrypted_port,encrypted_follower.string());}catch(...){} _exit(0);}
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
            const auto encrypted_outbox_path=root/"encrypted-leader-outbox.wal";
            {
                shardkv::replication::LeaderOutbox outbox(encrypted_outbox_path);
                require(outbox.append(shardkv::replication::Operation::Put,"outbox-private-key","outbox-private-value")==1,
                    "encrypted outbox should append first record");
                require(outbox.replicate_pending({"127.0.0.1",encrypted_port},3)==1,
                    "encrypted outbox should persist an authenticated acknowledgement");
                require(outbox.append(shardkv::replication::Operation::Put,"second-private-key","second-private-value")==2,
                    "encrypted outbox should append second record");
                if(::setenv("SHARDKV_TEST_STORAGE_ROTATION_FAIL_AFTER_RENAME","1",1)<0)
                    throw std::runtime_error("enable encrypted acknowledgement interruption");
                bool ack_interrupted=false;
                try{(void)outbox.replicate_pending({"127.0.0.1",encrypted_port},3);}
                catch(const std::runtime_error&){ack_interrupted=true;}
                if(::unsetenv("SHARDKV_TEST_STORAGE_ROTATION_FAIL_AFTER_RENAME")<0)
                    throw std::runtime_error("disable encrypted acknowledgement interruption");
                require(ack_interrupted,"acknowledgement fault injection must interrupt after atomic rename");
            }
            {
                shardkv::replication::LeaderOutbox recovered(encrypted_outbox_path);
                require(recovered.last_sequence()==2&&recovered.acknowledged_sequence()==2&&
                        recovered.pending_count()==0,
                    "restart must recover the encrypted outbox and acknowledgement after interrupted publication");
            }
            std::vector<std::uint8_t> encrypted_log_bytes,encrypted_ack_bytes;
            {std::ifstream in(encrypted_outbox_path,std::ios::binary);encrypted_log_bytes.assign(std::istreambuf_iterator<char>(in),{});}
            {std::ifstream in(encrypted_outbox_path.string()+".ack",std::ios::binary);encrypted_ack_bytes.assign(std::istreambuf_iterator<char>(in),{});}
            const std::string log_disk(encrypted_log_bytes.begin(),encrypted_log_bytes.end());
            const std::string ack_disk(encrypted_ack_bytes.begin(),encrypted_ack_bytes.end());
            require(encrypted_log_bytes.size()>40&&std::string(encrypted_log_bytes.begin(),encrypted_log_bytes.begin()+8)=="SKVOUTB2"&&
                    log_disk.find("outbox-private-value")==std::string::npos&&
                    log_disk.find("second-private-value")==std::string::npos,
                "leader outbox records must be encrypted and authenticated at rest");
            require(encrypted_ack_bytes.size()>40&&std::string(encrypted_ack_bytes.begin(),encrypted_ack_bytes.begin()+8)=="SKVACK02"&&
                    ack_disk.find("SKA1")==std::string::npos,
                "acknowledgement checkpoint must be encrypted and authenticated at rest");
            ::kill(encrypted_server,SIGTERM);
            int encrypted_server_status=0;(void)::waitpid(encrypted_server,&encrypted_server_status,0);
            require(WIFEXITED(encrypted_server_status)&&WEXITSTATUS(encrypted_server_status)==0,
                "encrypted outbox follower should exit cleanly");
            OPENSSL_cleanse(outbox_key.data(),outbox_key.size());
            if(::unsetenv("SHARDKV_WAL_KEY_FILE")<0)
                throw std::runtime_error("disable encrypted outbox test key");
        }
        const auto backend_tls_dir=root/"gateway-backend-pki";
        std::filesystem::create_directories(backend_tls_dir);
        const auto backend_ca_key=backend_tls_dir/"ca.key";
        const auto backend_ca_cert=backend_tls_dir/"ca.crt";
        const auto gateway_client_key=backend_tls_dir/"gateway.key";
        const auto gateway_client_csr=backend_tls_dir/"gateway.csr";
        const auto gateway_client_cert=backend_tls_dir/"gateway.crt";
        const auto gateway_client_ext=backend_tls_dir/"gateway.ext";
        const auto backend_a_key=backend_tls_dir/"node-a.key";
        const auto backend_a_csr=backend_tls_dir/"node-a.csr";
        const auto backend_a_cert=backend_tls_dir/"node-a.crt";
        const auto backend_a_ext=backend_tls_dir/"node-a.ext";
        const auto backend_b_key=backend_tls_dir/"node-b.key";
        const auto backend_b_csr=backend_tls_dir/"node-b.csr";
        const auto backend_b_cert=backend_tls_dir/"node-b.crt";
        const auto backend_b_ext=backend_tls_dir/"node-b.ext";
        auto run_tls_command=[](const std::string& command) {
            if(std::system(command.c_str())!=0) throw std::runtime_error("gateway integration TLS certificate generation failed");
        };
        run_tls_command("openssl req -x509 -newkey rsa:2048 -nodes -keyout "+backend_ca_key.string()+
            " -out "+backend_ca_cert.string()+" -days 2 -subj /CN=ShardKV-Gateway-Integration-CA >/dev/null 2>&1");
        auto issue_gateway_certificate=[&](const std::filesystem::path& key,const std::filesystem::path& csr,
                const std::filesystem::path& cert,const std::filesystem::path& ext,const std::string& name,
                const std::string& uri,const std::string& usage) {
            run_tls_command("openssl req -newkey rsa:2048 -nodes -keyout "+key.string()+" -out "+csr.string()+
                " -subj /CN="+name+" >/dev/null 2>&1");
            {std::ofstream output(ext);output<<"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="
                <<usage<<"\nsubjectAltName=URI:"<<uri<<"\n";}
            run_tls_command("openssl x509 -req -in "+csr.string()+" -CA "+backend_ca_cert.string()+
                " -CAkey "+backend_ca_key.string()+" -CAcreateserial -out "+cert.string()+
                " -days 2 -sha256 -extfile "+ext.string()+" >/dev/null 2>&1");
        };
        issue_gateway_certificate(gateway_client_key,gateway_client_csr,gateway_client_cert,gateway_client_ext,
            "gateway","spiffe://shardkv/client/admin/gateway","clientAuth");
        issue_gateway_certificate(backend_a_key,backend_a_csr,backend_a_cert,backend_a_ext,
            "node-a","spiffe://shardkv/backend/node-a","serverAuth");
        issue_gateway_certificate(backend_b_key,backend_b_csr,backend_b_cert,backend_b_ext,
            "node-b","spiffe://shardkv/backend/node-b","serverAuth");
        run_tls_command("chmod 600 "+gateway_client_key.string()+" "+backend_a_key.string()+" "+backend_b_key.string());
        const auto node_a_port=unused_port();
        const auto node_b_port=unused_port();
        const auto gateway_port=unused_port();
        const auto node_a_dir=(root/"gateway-node-a").string();
        const auto node_b_dir=(root/"gateway-node-b").string();
        const auto node_config=root/"nodes.csv";
        {
            std::ofstream config(node_config);
            config<<"node-a,127.0.0.1,"<<node_a_port<<"\n";
            config<<"node-b,127.0.0.1,"<<node_b_port<<"\n";
        }
        const auto launch_server=[&](const std::string& directory,std::uint16_t port,
                                     const std::filesystem::path& certificate,const std::filesystem::path& private_key) {
            const auto port_text=std::to_string(port);
            const pid_t child=::fork();
            if(child<0) throw std::runtime_error("fork failed for storage node");
            if(child==0) {
                (void)::setenv("SHARDKV_CLIENT_TLS_CA",backend_ca_cert.c_str(),1);
                (void)::setenv("SHARDKV_CLIENT_TLS_CERT",certificate.c_str(),1);
                (void)::setenv("SHARDKV_CLIENT_TLS_KEY",private_key.c_str(),1);
                (void)::setenv("SHARDKV_CLIENT_REQUIRE_MTLS","1",1);
                ::execl("./shardkv-server","shardkv-server",directory.c_str(),port_text.c_str(),static_cast<char*>(nullptr));
                _exit(127);
            }
            gateway_children.push_back(child);
            bool ready=false;
            for(int attempt=0;attempt<30&&!ready;++attempt) {
                try { const int fd=connect_idle(port);::close(fd);ready=true; }
                catch(...) { std::this_thread::sleep_for(std::chrono::milliseconds(100)); }
            }
            require(ready,"mTLS storage node should become ready");
        };
        launch_server(node_a_dir,node_a_port,backend_a_cert,backend_a_key);
        launch_server(node_b_dir,node_b_port,backend_b_cert,backend_b_key);
        (void)::unsetenv("SHARDKV_CLIENT_TLS_CA");
        (void)::unsetenv("SHARDKV_CLIENT_TLS_CERT");
        (void)::unsetenv("SHARDKV_CLIENT_TLS_KEY");
        (void)::unsetenv("SHARDKV_CLIENT_REQUIRE_MTLS");
        (void)::setenv("SHARDKV_GATEWAY_BACKEND_TLS_CA",backend_ca_cert.c_str(),1);
        (void)::setenv("SHARDKV_GATEWAY_BACKEND_TLS_CERT",gateway_client_cert.c_str(),1);
        (void)::setenv("SHARDKV_GATEWAY_BACKEND_TLS_KEY",gateway_client_key.c_str(),1);
        const auto config_text=node_config.string();
        const auto gateway_port_text=std::to_string(gateway_port);
        const pid_t gateway_pid=::fork();
        if(gateway_pid<0) throw std::runtime_error("fork failed for gateway");
        if(gateway_pid==0) {
            ::execl("./shardkv-gateway","shardkv-gateway",config_text.c_str(),
                    gateway_port_text.c_str(),static_cast<char*>(nullptr));
            _exit(127);
        }
        gateway_children.push_back(gateway_pid);
        bool gateway_ready=false;
        for(int attempt=0;attempt<30&&!gateway_ready;++attempt) {
            try { gateway_ready=request(gateway_port,"PING")=="PONG"; }
            catch(...) { std::this_thread::sleep_for(std::chrono::milliseconds(100)); }
        }
        require(gateway_ready,"gateway should become ready");
        require(request(gateway_port,"SET customer-77 gateway-value")=="OK",
                "gateway should route SET to the key owner");
        require(request(gateway_port,"GET customer-77")=="VALUE gateway-value",
                "gateway should route GET to the same key owner");
        require(request(gateway_port,"DELETE customer-77")=="OK",
                "gateway should route DELETE to the same key owner");
        require(request(gateway_port,"GET customer-77")=="NOT_FOUND",
                "gateway should observe the delete on the owner node");
        // Probe each backend TLS listener, then close before shutdown; an idle
        // unauthenticated TCP peer intentionally remains in the TLS handshake.
        { const int fd=connect_idle(node_a_port);::close(fd); }
        { const int fd=connect_idle(node_b_port);::close(fd); }
        for(const auto child:gateway_children) {
            (void)::kill(child,SIGTERM);
            int child_status=0;(void)::waitpid(child,&child_status,0);
            if(!WIFEXITED(child_status)||WEXITSTATUS(child_status)!=0) {
                std::string detail="gateway/storage child "+std::to_string(child)+" did not exit cleanly";
                if(WIFSIGNALED(child_status)) detail+="; signal="+std::to_string(WTERMSIG(child_status));
                else if(WIFEXITED(child_status)) detail+="; exit="+std::to_string(WEXITSTATUS(child_status));
                throw std::runtime_error(detail);
            }
        }
        gateway_children.clear();
        (void)::unsetenv("SHARDKV_GATEWAY_BACKEND_TLS_CA");
        (void)::unsetenv("SHARDKV_GATEWAY_BACKEND_TLS_CERT");
        (void)::unsetenv("SHARDKV_GATEWAY_BACKEND_TLS_KEY");

        bool unavailable=false;
        try {
            (void)shardkv::replication::send_record({"127.0.0.1",port},3,
                shardkv::replication::Operation::Put,"offline","value",1);
        } catch(const std::runtime_error&) { unavailable=true; }
        require(unavailable,"sender should report unavailable node after retries");

        std::filesystem::remove_all(root);
        std::cout << "All ShardKV tests passed\n";
        return 0;
    } catch (const std::exception& ex) {
        if(replica_pid>0){::kill(replica_pid,SIGTERM);int status=0;(void)::waitpid(replica_pid,&status,0);}
        if(managed_replica_pid>0){::kill(managed_replica_pid,SIGTERM);int status=0;(void)::waitpid(managed_replica_pid,&status,0);}
        for(const auto child:gateway_children){::kill(child,SIGTERM);int status=0;(void)::waitpid(child,&status,0);}
        std::cerr << "Test failure: " << ex.what() << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
