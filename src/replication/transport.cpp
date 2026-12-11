#include "shardkv/replication/transport.hpp"
#include "shardkv/replication/raft_tls.hpp"
#include "shardkv/network/server_runtime.hpp"
#include "shardkv/network/production_guard.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <atomic>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <netdb.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace shardkv::replication {
namespace {
constexpr std::uint32_t kMaxFrame = 2U * ReplicaLog::max_field_size + 17U;
// Replica credentials are intentionally isolated from SHARDKV_RAFT_TLS_* so
// enabling async replication cannot silently alter Raft cluster identities.
std::optional<RaftTlsConfig> replica_tls_config(const std::string& node_id) {
    const char* ca=std::getenv("SHARDKV_REPLICA_TLS_CA");
    const char* cert=std::getenv("SHARDKV_REPLICA_TLS_CERT");
    const char* key=std::getenv("SHARDKV_REPLICA_TLS_KEY");
    if(!ca&&!cert&&!key) return std::nullopt;
    if(!ca||!*ca||!cert||!*cert||!key||!*key)
        throw std::invalid_argument("replica mTLS requires SHARDKV_REPLICA_TLS_CA, SHARDKV_REPLICA_TLS_CERT, and SHARDKV_REPLICA_TLS_KEY together");
    RaftTlsConfig config;
    config.node_id=node_id;
    config.ca_file=ca;
    config.certificate_file=cert;
    config.private_key_file=key;
    config.validate();
    return config;
}
void put32(std::vector<std::uint8_t>& b, std::uint32_t v) {
    for (int s=24;s>=0;s-=8) b.push_back(static_cast<std::uint8_t>((v>>s)&255U));
}
void put64(std::vector<std::uint8_t>& b, std::uint64_t v) {
    for (int s=56;s>=0;s-=8) b.push_back(static_cast<std::uint8_t>((v>>s)&255U));
}
std::uint32_t get32(const std::uint8_t* p) {
    return (std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[2])<<8U)|p[3];
}
std::uint64_t get64(const std::uint8_t* p) {
    std::uint64_t v=0; for(int i=0;i<8;++i) v=(v<<8U)|p[i]; return v;
}
std::uint32_t crc32(const std::uint8_t* p,std::size_t n) {
    std::uint32_t c=0xffffffffU;
    for(std::size_t i=0;i<n;++i){ c^=p[i]; for(int j=0;j<8;++j)c=(c>>1U)^(0xedb88320U&(0U-(c&1U))); }
    return ~c;
}
bool receive_all(RaftTlsSession& tls, void* data, std::size_t size) {
    auto* p=static_cast<char*>(data); std::size_t done=0;
    while(done<size){ const auto n=tls.read(p+done,static_cast<int>(std::min<std::size_t>(size-done,INT_MAX))); if(n<=0)return false; done+=static_cast<std::size_t>(n); }
    return true;
}
bool send_all(RaftTlsSession& tls,const void* data,std::size_t size) {
    const auto* p=static_cast<const char*>(data); std::size_t done=0;
    while(done<size){ const auto n=tls.write(p+done,static_cast<int>(std::min<std::size_t>(size-done,INT_MAX))); if(n<=0)return false; done+=static_cast<std::size_t>(n); }
    return true;
}
void reply(RaftTlsSession& tls, ApplyResult result, std::uint64_t sequence) {
    std::array<std::uint8_t,13> b{'S','K','A','1',static_cast<std::uint8_t>(result)};
    for(int i=0;i<8;++i)b[5+i]=static_cast<std::uint8_t>((sequence>>(56-8*i))&255U);
    (void)send_all(tls,b.data(),b.size());
}
void handle_client(int fd, ReplicaLog& log, SSL_CTX* tls_context, const std::filesystem::path& ca_file, const std::string& expected_peer) {
    try {
        // TcpWorkerPool owns and closes fd after the handler returns. Give the
        // TLS session a duplicate so SSL_free cannot double-close a reused fd.
        const int tls_fd=::dup(fd);
        if(tls_fd<0) throw std::runtime_error("cannot duplicate replica TLS socket");
        timeval handshake_timeout{5,0};
        (void)::setsockopt(tls_fd,SOL_SOCKET,SO_RCVTIMEO,&handshake_timeout,sizeof(handshake_timeout));
        RaftTlsSession tls(tls_context,tls_fd);
        tls.handshake(true);
        timeval io_timeout{60,0};
        (void)::setsockopt(tls_fd,SOL_SOCKET,SO_RCVTIMEO,&io_timeout,sizeof(io_timeout));
        std::unique_ptr<X509,decltype(&X509_free)> peer(tls.peer_certificate(),X509_free);
        verify_raft_certificate_chain(peer.get(),ca_file);
        verify_raft_certificate_identity(peer.get(),expected_peer);
        std::array<std::uint8_t,8> header{};
        if(!receive_all(tls,header.data(),header.size()) || std::memcmp(header.data(),"SKN1",4)!=0)return;
        const auto length=get32(header.data()+4);
        if(length<17 || length>kMaxFrame){reply(tls,ApplyResult::Gap,log.last_sequence());return;}
        std::vector<std::uint8_t> body(length+4);
        if(!receive_all(tls,body.data(),body.size()))return;
        const auto expected=get32(body.data()+length);
        if(crc32(body.data(),length)!=expected){reply(tls,ApplyResult::Gap,log.last_sequence());return;}
        const auto seq=get64(body.data());
        const auto op=static_cast<Operation>(body[8]);
        const auto key_len=get32(body.data()+9), value_len=get32(body.data()+13);
        if(key_len==0 || key_len>ReplicaLog::max_field_size || value_len>ReplicaLog::max_field_size ||
           static_cast<std::uint64_t>(17)+key_len+value_len!=length){reply(tls,ApplyResult::Gap,log.last_sequence());return;}
        const auto* p=reinterpret_cast<const char*>(body.data()+17);
        try { const auto result=log.apply(seq,op,std::string_view(p,key_len),std::string_view(p+key_len,value_len)); reply(tls,result,log.last_sequence()); }
        catch (...) { reply(tls,ApplyResult::Gap,log.last_sequence()); }
    } catch (const std::exception& error) { std::fprintf(stderr,"replica TLS connection rejected: %s\n",error.what()); }
}
std::vector<std::uint8_t> make_frame(std::uint64_t seq,Operation op,std::string_view key,std::string_view value) {
    if(key.empty() || key.size()>ReplicaLog::max_field_size || value.size()>ReplicaLog::max_field_size)
        throw std::length_error("replication key/value exceeds 1 MiB or key is empty");
    std::vector<std::uint8_t> body; body.reserve(17+key.size()+value.size());
    put64(body,seq); body.push_back(static_cast<std::uint8_t>(op));
    put32(body,static_cast<std::uint32_t>(key.size())); put32(body,static_cast<std::uint32_t>(value.size()));
    body.insert(body.end(),key.begin(),key.end()); body.insert(body.end(),value.begin(),value.end());
    std::vector<std::uint8_t> frame{'S','K','N','1'}; put32(frame,static_cast<std::uint32_t>(body.size()));
    frame.insert(frame.end(),body.begin(),body.end()); put32(frame,crc32(body.data(),body.size()));
    return frame;
}
}

TransportReply send_record(const Endpoint& endpoint,std::uint64_t sequence,Operation operation,
                           std::string_view key,std::string_view value,unsigned retries) {
    if (shardkv::network::production_mode_enabled()) {
        const char* keyring=std::getenv("SHARDKV_WAL_KEYRING_FILE");
        if(!keyring||!*keyring)
            throw std::runtime_error("production replica transport requires SHARDKV_WAL_KEYRING_FILE for encrypted ReplicaLog storage");
    }
    const char* local_id=std::getenv("SHARDKV_REPLICA_NODE_ID");
    const char* peer_id=std::getenv("SHARDKV_REPLICA_PEER_ID");
    if(!local_id||!*local_id||!peer_id||!*peer_id) throw std::runtime_error("replica mTLS requires SHARDKV_REPLICA_NODE_ID and SHARDKV_REPLICA_PEER_ID");
    auto tls_config=replica_tls_config(local_id);
    if(!tls_config) throw std::runtime_error("replica mTLS is mandatory; configure SHARDKV_REPLICA_TLS_CA/CERT/KEY");
    RaftTlsContext tls_context(*tls_config,RaftTlsRole::Client);
    const auto frame=make_frame(sequence,operation,key,value);
    addrinfo hints{}; hints.ai_family=AF_UNSPEC; hints.ai_socktype=SOCK_STREAM;
    addrinfo* addresses=nullptr;
    const auto service=std::to_string(endpoint.port);
    const int lookup=::getaddrinfo(endpoint.host.c_str(),service.c_str(),&hints,&addresses);
    if(lookup!=0) throw std::runtime_error(std::string("host lookup failed: ")+gai_strerror(lookup));
    struct Free { addrinfo* p; ~Free(){if(p)freeaddrinfo(p);} } cleanup{addresses};
    std::string last_error="connection failed";
    for(unsigned attempt=0;attempt<=retries;++attempt){
        for(auto* a=addresses;a;a=a->ai_next){
            const int fd=::socket(a->ai_family,a->ai_socktype,a->ai_protocol); if(fd<0)continue;
            timeval timeout{2,0};
            (void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
            (void)::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
            if(::connect(fd,a->ai_addr,a->ai_addrlen)==0){
                try {
                    RaftTlsSession tls(tls_context.native_handle(),fd);
                    tls.handshake(false);
                    std::unique_ptr<X509,decltype(&X509_free)> peer(tls.peer_certificate(),X509_free);
                    verify_raft_certificate_chain(peer.get(),tls_config->ca_file);
                    verify_raft_certificate_identity(peer.get(),peer_id);
                    if(send_all(tls,frame.data(),frame.size())) {
                        std::array<std::uint8_t,13> response{};
                        if(receive_all(tls,response.data(),response.size()) && std::memcmp(response.data(),"SKA1",4)==0){
                            const auto code=response[4]; if(code>3) throw std::runtime_error("invalid replica response");
                            return {static_cast<ApplyResult>(code),get64(response.data()+5)};
                        }
                        last_error="TLS replica response was incomplete or malformed";
                    } else last_error="TLS replica request could not be written";
                } catch (const std::exception& error) { last_error=error.what(); }
            } else ::close(fd);
        }
        if(attempt<retries) std::this_thread::sleep_for(std::chrono::milliseconds(100U*(attempt+1)));
    }
    throw std::runtime_error("replica node unavailable after reconnect attempts: "+last_error);
}

void run_replica_server(std::uint16_t port,const std::string& data_directory) {
    (void)::signal(SIGPIPE,SIG_IGN);
    if (shardkv::network::production_mode_enabled()) {
        const char* keyring=std::getenv("SHARDKV_WAL_KEYRING_FILE");
        if(!keyring||!*keyring)
            throw std::runtime_error("production replica transport requires SHARDKV_WAL_KEYRING_FILE for encrypted ReplicaLog storage");
    }
    const char* local_id=std::getenv("SHARDKV_REPLICA_NODE_ID");
    const char* peer_id=std::getenv("SHARDKV_REPLICA_PEER_ID");
    if(!local_id||!*local_id||!peer_id||!*peer_id) throw std::runtime_error("replica mTLS requires SHARDKV_REPLICA_NODE_ID and SHARDKV_REPLICA_PEER_ID");
    auto tls_config=replica_tls_config(local_id);
    if(!tls_config) throw std::runtime_error("replica mTLS is mandatory; configure SHARDKV_REPLICA_TLS_CA/CERT/KEY");
    RaftTlsContext tls_context(*tls_config,RaftTlsRole::Server);
    Engine engine(data_directory+"/data");
    ReplicaLog log(data_directory+"/replica.wal",engine);
    const int listener=::socket(AF_INET,SOCK_STREAM,0);
    if(listener<0) throw std::runtime_error("replica socket creation failed");
    int reuse=1; (void)::setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_addr.s_addr=htonl(INADDR_ANY); addr.sin_port=htons(port);
    if(::bind(listener,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))<0 || ::listen(listener,64)<0){
        const auto error=errno; ::close(listener);
        throw std::runtime_error(std::string("replica bind/listen failed: ")+std::strerror(error));
    }
    shardkv::network::install_shutdown_handlers();
    shardkv::network::TcpWorkerPool workers(8,120,[&log,&tls_context,&tls_config,peer=std::string(peer_id)](int fd){handle_client(fd,log,tls_context.native_handle(),tls_config->ca_file,peer);});
    while(!shardkv::network::shutdown_requested) {
        pollfd ready{listener,POLLIN,0};
        const int result=::poll(&ready,1,200);
        if(result<0){if(errno==EINTR)continue;const auto error=errno;::close(listener);
            throw std::runtime_error(std::string("replica poll failed: ")+std::strerror(error));}
        if(result==0)continue;
        if(!(ready.revents&POLLIN)){if(ready.revents&(POLLERR|POLLHUP|POLLNVAL))break;continue;}
        const int client=::accept(listener,nullptr,nullptr);
        if(client<0){if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)continue;
            const auto error=errno;::close(listener);
            throw std::runtime_error(std::string("replica accept failed: ")+std::strerror(error));}
        if(!workers.submit(client))::close(client);
    }
    ::close(listener);
    workers.stop();
}
} // namespace shardkv::replication
