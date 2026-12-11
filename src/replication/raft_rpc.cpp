#include "shardkv/replication/raft_rpc.hpp"
#include "shardkv/replication/raft_tls.hpp"
#include <climits>
#include <optional>
#include <filesystem>
#include <mutex>
#include "shardkv/network/server_runtime.hpp"
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdexcept>
#include <string_view>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <utility>

namespace shardkv::replication {
namespace {
constexpr std::uint32_t kMaxRpcFrame=272U*1024U*1024U;
constexpr std::uint32_t kMaxString=1024U*1024U;
void put32(std::vector<std::uint8_t>& b,std::uint32_t v){for(int s=24;s>=0;s-=8)b.push_back(static_cast<std::uint8_t>(v>>s));}
void put64(std::vector<std::uint8_t>& b,std::uint64_t v){for(int s=56;s>=0;s-=8)b.push_back(static_cast<std::uint8_t>(v>>s));}
std::uint32_t get32(const std::uint8_t*p){return(std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[2])<<8U)|p[3];}
std::uint64_t get64(const std::uint8_t*p){std::uint64_t v=0;for(int i=0;i<8;++i)v=(v<<8U)|p[i];return v;}
std::uint32_t crc32(const std::uint8_t*p,std::size_t n){std::uint32_t c=0xffffffffU;for(std::size_t i=0;i<n;++i){c^=p[i];for(int j=0;j<8;++j)c=(c>>1U)^(0xedb88320U&(0U-(c&1U)));}return ~c;}
void put_string(std::vector<std::uint8_t>&b,const std::string&s){if(s.size()>kMaxString)throw std::length_error("Raft RPC string too large");put32(b,static_cast<std::uint32_t>(s.size()));b.insert(b.end(),s.begin(),s.end());}
struct Reader{
 const std::vector<std::uint8_t>&b;std::size_t p{0};
 void need(std::size_t n){if(n>b.size()-p)throw std::runtime_error("truncated Raft RPC payload");}
 std::uint8_t byte(){need(1);return b[p++];}
 std::uint32_t u32(){need(4);auto v=get32(b.data()+p);p+=4;return v;}
 std::uint64_t u64(){need(8);auto v=get64(b.data()+p);p+=8;return v;}
 std::string str(){auto n=u32();if(n>kMaxString)throw std::runtime_error("Raft RPC string exceeds limit");need(n);std::string s(reinterpret_cast<const char*>(b.data()+p),n);p+=n;return s;}
 void finish(){if(p!=b.size())throw std::runtime_error("trailing bytes in Raft RPC payload");}
};
class RpcStream {
public:
 RpcStream(int fd,const RaftRpcTlsClientConfig* c):fd_(fd),owns_fd_(true){if(c){SSL_CTX* context=c->context_owner?c->context_owner.get():c->context;if(!context||c->ca_file.empty()||c->expected_peer_id.empty())throw std::invalid_argument("incomplete outbound mTLS config");tls_=std::make_unique<RaftTlsSession>(context,fd_);fd_=-1;owns_fd_=false;tls_->handshake(false);verify_peer(c->expected_peer_id,c->ca_file);}}
 RpcStream(int fd,const RaftRpcTlsServerConfig* c):fd_(fd){if(c){SSL_CTX* context=c->context_owner?c->context_owner.get():c->context;if(!context||c->ca_file.empty())throw std::invalid_argument("incomplete inbound mTLS config");int copy=::dup(fd);if(copy<0)throw std::runtime_error("cannot duplicate Raft TLS socket");tls_=std::make_unique<RaftTlsSession>(context,copy);tls_->handshake(true);}}
 ~RpcStream(){if(owns_fd_&&fd_>=0)::close(fd_);} RpcStream(const RpcStream&)=delete;RpcStream& operator=(const RpcStream&)=delete;
 bool read(void* data,std::size_t n){auto*p=static_cast<char*>(data);std::size_t d=0;while(d<n){int r=0;if(tls_)r=tls_->read(p+d,static_cast<int>(std::min<std::size_t>(n-d,INT_MAX)));else{auto x=::recv(fd_,p+d,n-d,0);if(x<=0)return false;r=static_cast<int>(x);}if(r<=0)return false;d+=static_cast<std::size_t>(r);}return true;}
 bool write(const void* data,std::size_t n){auto*p=static_cast<const char*>(data);std::size_t d=0;while(d<n){int r=0;if(tls_)r=tls_->write(p+d,static_cast<int>(std::min<std::size_t>(n-d,INT_MAX)));else{auto x=::send(fd_,p+d,n-d,MSG_NOSIGNAL);if(x<=0)return false;r=static_cast<int>(x);}if(r<=0)return false;d+=static_cast<std::size_t>(r);}return true;}
 void verify_peer(const std::string&id,const std::filesystem::path&ca){if(!tls_)return;std::unique_ptr<X509,decltype(&X509_free)>cert(tls_->peer_certificate(),X509_free);verify_raft_certificate_chain(cert.get(),ca);verify_raft_certificate_identity(cert.get(),id);}
 int fd()const noexcept{return fd_;}
private:int fd_{-1};bool owns_fd_{false};std::unique_ptr<RaftTlsSession>tls_;
};
bool read_all(RpcStream&s,void*d,std::size_t n){return s.read(d,n);}
bool write_all(RpcStream&s,const void*d,std::size_t n){return s.write(d,n);}
std::vector<std::uint8_t> envelope(const char magic[4],const std::vector<std::uint8_t>&body){
 if(body.empty()||body.size()>kMaxRpcFrame)throw std::length_error("Raft RPC frame size outside bounds");
 std::vector<std::uint8_t> f(magic,magic+4);put32(f,static_cast<std::uint32_t>(body.size()));
 f.insert(f.end(),body.begin(),body.end());put32(f,crc32(body.data(),body.size()));return f;
}
bool recv_frame(RpcStream& stream,const char magic[4],std::vector<std::uint8_t>&body,bool server_side=false){
 std::array<std::uint8_t,8>h{};if(!read_all(stream,h.data(),h.size()))return false;
 if(std::memcmp(h.data(),magic,4)!=0)return false;
 const auto n=get32(h.data()+4);if(n==0||n>kMaxRpcFrame)return false;
 std::vector<std::uint8_t> all(n+4);
 if(!read_all(stream,all.data(),1))return false;
  if(server_side && stream.fd()>=0) {
  timeval tv{all[0]==3?60:3,0};
  (void)::setsockopt(stream.fd(),SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
  (void)::setsockopt(stream.fd(),SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
 }
 if(n+3>0&&!read_all(stream,all.data()+1,n+3))return false;
 if(crc32(all.data(),n)!=get32(all.data()+n))return false;
 body.assign(all.begin(),all.begin()+n);return true;
}
std::vector<std::uint8_t> encode_vote(const RequestVoteRequest&r){std::vector<std::uint8_t>b{1};put64(b,r.term);put_string(b,r.candidate_id);put64(b,r.last_log_index);put64(b,r.last_log_term);return b;}
std::vector<std::uint8_t> encode_append(const AppendEntriesRequest&r){
 if(r.entries.size()>1024)throw std::length_error("AppendEntries batch exceeds 1024 entries");
 std::vector<std::uint8_t>b{2};put64(b,r.term);put_string(b,r.leader_id);put64(b,r.prev_log_index);put64(b,r.prev_log_term);put64(b,r.leader_commit);put32(b,static_cast<std::uint32_t>(r.entries.size()));
 for(const auto&e:r.entries){put64(b,e.term);put_string(b,e.command);}return b;
}
std::vector<std::uint8_t> encode_install_snapshot(const InstallSnapshotRequest&r){
 if(r.snapshot.state.size()>256ULL*1024ULL*1024ULL)throw std::length_error("snapshot RPC payload exceeds 256 MiB");
 std::vector<std::uint8_t>b{3};put64(b,r.term);put_string(b,r.leader_id);
 put64(b,r.snapshot.last_included_index);put64(b,r.snapshot.last_included_term);
 put64(b,static_cast<std::uint64_t>(r.snapshot.state.size()));
 b.insert(b.end(),r.snapshot.state.begin(),r.snapshot.state.end());return b;
}
std::vector<std::uint8_t> encode_vote_response(const RequestVoteResponse&r){std::vector<std::uint8_t>b{0x81};put64(b,r.term);b.push_back(r.vote_granted?1:0);return b;}
std::vector<std::uint8_t> encode_install_response(const InstallSnapshotResponse&r){
 std::vector<std::uint8_t>b{0x83};put64(b,r.term);b.push_back(r.success?1:0);put64(b,r.last_included_index);return b;
}
std::vector<std::uint8_t> encode_append_response(const AppendEntriesResponse&r){std::vector<std::uint8_t>b{0x82};put64(b,r.term);b.push_back(r.success?1:0);put64(b,r.match_index);return b;}
int connect_endpoint(const RaftEndpoint&e,double timeout_seconds,int connect_timeout_ms=750){
 if(e.host.empty()||e.port==0)throw std::invalid_argument("Raft RPC endpoint is required");
 addrinfo hints{};hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_STREAM;addrinfo*list=nullptr;
 auto service=std::to_string(e.port);const int rc=::getaddrinfo(e.host.c_str(),service.c_str(),&hints,&list);
 if(rc)throw std::runtime_error(std::string("Raft RPC DNS failure: ")+gai_strerror(rc));
 struct Guard{addrinfo*p;~Guard(){if(p)freeaddrinfo(p);}}guard{list};
 for(auto*a=list;a;a=a->ai_next){
  int fd=::socket(a->ai_family,a->ai_socktype,a->ai_protocol);if(fd<0)continue;
  const char* bind_address=std::getenv("SHARDKV_RAFT_BIND_ADDRESS");
  if(bind_address&&*bind_address&&a->ai_family==AF_INET) {
   sockaddr_in local{};local.sin_family=AF_INET;
   if(::inet_pton(AF_INET,bind_address,&local.sin_addr)!=1||::bind(fd,reinterpret_cast<sockaddr*>(&local),sizeof(local))<0){::close(fd);continue;}
  }
  const int original_flags=::fcntl(fd,F_GETFL,0);
  if(original_flags<0||::fcntl(fd,F_SETFL,original_flags|O_NONBLOCK)<0){::close(fd);continue;}
  int connected=::connect(fd,a->ai_addr,a->ai_addrlen)==0;
  if(!connected&&errno==EINPROGRESS){
   pollfd ready{fd,POLLOUT,0};
   const int wait=::poll(&ready,1,connect_timeout_ms);
   if(wait>0&&(ready.revents&POLLOUT)){
    int socket_error=0;socklen_t error_size=sizeof(socket_error);
    if(::getsockopt(fd,SOL_SOCKET,SO_ERROR,&socket_error,&error_size)==0&&socket_error==0)connected=true;
   }
  }
  if(connected&&::fcntl(fd,F_SETFL,original_flags)==0){
   const auto whole_seconds=static_cast<time_t>(timeout_seconds);
   const auto microseconds=static_cast<suseconds_t>((timeout_seconds-static_cast<double>(whole_seconds))*1000000.0);
   timeval tv{whole_seconds,microseconds};(void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));(void)::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
   return fd;
  }
  ::close(fd);
 }
 throw std::runtime_error("Raft RPC peer unavailable");
}
std::vector<std::uint8_t> call(const RaftEndpoint&e,const std::vector<std::uint8_t>&body,
                               double timeout_seconds=1.0,int connect_timeout_ms=750,const RaftRpcTlsClientConfig* tls=nullptr){
 int fd=connect_endpoint(e,timeout_seconds,connect_timeout_ms);RpcStream stream(fd,tls);auto frame=envelope("SKR1",body);
 const bool sent=write_all(stream,frame.data(),frame.size());std::vector<std::uint8_t>response;
 const bool got=sent&&recv_frame(stream,"SKS1",response);
 if(!got)throw std::runtime_error("invalid or missing Raft RPC response");
 return response;
}
void serve_one(int fd,RaftNode&node,RaftSnapshotStore&snapshots,RaftSnapshotTransferStore*transfers,const RaftRpcTlsServerConfig* tls){
 timeval tv{3,0};(void)::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));(void)::setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
 std::unique_ptr<RpcStream> stream;try{stream=std::make_unique<RpcStream>(fd,tls);}catch(...){return;}
 std::vector<std::uint8_t>body;
 if(!recv_frame(*stream,"SKR1",body,true))return;
 std::vector<std::uint8_t>response;
 try{
  Reader r{body};const auto type=r.byte();
  if(type==1){RequestVoteRequest q;q.term=r.u64();q.candidate_id=r.str();stream->verify_peer(q.candidate_id,tls?tls->ca_file:std::filesystem::path{});q.last_log_index=r.u64();q.last_log_term=r.u64();r.finish();response=encode_vote_response(node.handle_request_vote(q));}
  else if(type==2){AppendEntriesRequest q;q.term=r.u64();q.leader_id=r.str();stream->verify_peer(q.leader_id,tls?tls->ca_file:std::filesystem::path{});q.prev_log_index=r.u64();q.prev_log_term=r.u64();q.leader_commit=r.u64();const auto n=r.u32();if(n>1024)throw std::length_error("AppendEntries batch exceeds limit");q.entries.reserve(n);for(std::uint32_t i=0;i<n;++i)q.entries.push_back({r.u64(),r.str()});r.finish();response=encode_append_response(node.handle_append_entries(q));}
  else if(type==3){
   InstallSnapshotRequest q;q.term=r.u64();q.leader_id=r.str();stream->verify_peer(q.leader_id,tls?tls->ca_file:std::filesystem::path{});
   q.snapshot.last_included_index=r.u64();q.snapshot.last_included_term=r.u64();
   const auto n=r.u64();if(n>256ULL*1024ULL*1024ULL||n>body.size())throw std::length_error("snapshot RPC payload exceeds limit");
   r.need(static_cast<std::size_t>(n));
   q.snapshot.state.assign(body.begin()+static_cast<std::ptrdiff_t>(r.p),body.begin()+static_cast<std::ptrdiff_t>(r.p+n));
   r.p+=static_cast<std::size_t>(n);r.finish();
   response=encode_install_response(node.handle_install_snapshot(q,snapshots));
  } else if(type==4){
   const auto term=r.u64();const auto leader=r.str();stream->verify_peer(leader,tls?tls->ca_file:std::filesystem::path{});auto id=r.str();const auto index=r.u64();const auto snapshot_term=r.u64();const auto total=r.u64();const auto checksum=r.u32();r.finish();
   if(!transfers)throw std::runtime_error("chunked snapshot transfer is disabled");
   const bool accepted=node.observe_leader_contact(leader,term);SnapshotTransferStatus status{};
   if(accepted)status=transfers->begin(std::move(id),index,snapshot_term,total,checksum);
   response={0x84};put64(response,node.current_term());response.push_back(accepted?1:0);put64(response,accepted?status.durable_offset:0);
  } else if(type==5){
   const auto term=r.u64();const auto leader=r.str();stream->verify_peer(leader,tls?tls->ca_file:std::filesystem::path{});const auto id=r.str();const auto offset=r.u64();const auto n=r.u32();
   if(n==0||n>RaftSnapshotTransferStore::max_chunk_bytes)throw std::length_error("snapshot chunk exceeds 1 MiB");
   r.need(n);std::vector<std::uint8_t>bytes(body.begin()+static_cast<std::ptrdiff_t>(r.p),body.begin()+static_cast<std::ptrdiff_t>(r.p+n));r.p+=n;r.finish();
   if(!transfers)throw std::runtime_error("chunked snapshot transfer is disabled");
   const bool accepted=node.observe_leader_contact(leader,term);SnapshotTransferStatus status{};
   if(accepted)status=transfers->append(id,offset,bytes);
   response={0x85};put64(response,node.current_term());response.push_back(accepted?1:0);put64(response,accepted?status.durable_offset:0);
  } else if(type==6){
   const auto term=r.u64();const auto leader=r.str();stream->verify_peer(leader,tls?tls->ca_file:std::filesystem::path{});const auto id=r.str();r.finish();
   if(!transfers)throw std::runtime_error("chunked snapshot transfer is disabled");
   const bool accepted=node.observe_leader_contact(leader,term);RaftSnapshot snapshot{};InstallSnapshotResponse installed{};
   if(accepted){snapshot=transfers->finish_unpublished(id);installed=node.handle_install_snapshot({term,leader,snapshot},snapshots);}
   response={0x86};put64(response,node.current_term());response.push_back(accepted&&installed.success?1:0);put64(response,accepted?snapshot.last_included_index:0);
  } else throw std::runtime_error("unknown Raft RPC method");
 }catch(const std::exception&e){response={0xff};put_string(response,e.what());}
 auto frame=envelope("SKS1",response);(void)write_all(*stream,frame.data(),frame.size());
}
}
RequestVoteResponse send_request_vote(const RaftEndpoint&e,const RequestVoteRequest&q,const RaftRpcTlsClientConfig* tls){
 auto b=call(e,encode_vote(q),0.25,100,tls);Reader r{b};if(r.byte()!=0x81)throw std::runtime_error("unexpected Raft vote response");RequestVoteResponse x; x.term=r.u64();const auto v=r.byte();if(v>1)throw std::runtime_error("invalid vote response boolean");x.vote_granted=v!=0;r.finish();return x;
}
AppendEntriesResponse send_append_entries(const RaftEndpoint&e,const AppendEntriesRequest&q,std::chrono::milliseconds timeout,const RaftRpcTlsClientConfig* tls){
 if(timeout<=std::chrono::milliseconds::zero())throw std::invalid_argument("Raft AppendEntries timeout must be positive");
 auto b=call(e,encode_append(q),std::chrono::duration<double>(timeout).count(),100,tls);Reader r{b};if(r.byte()!=0x82)throw std::runtime_error("unexpected Raft append response");AppendEntriesResponse x;x.term=r.u64();const auto v=r.byte();if(v>1)throw std::runtime_error("invalid append response boolean");x.success=v!=0;x.match_index=r.u64();r.finish();return x;
}
InstallSnapshotResponse send_install_snapshot(const RaftEndpoint&e,const InstallSnapshotRequest&q,const RaftRpcTlsClientConfig* tls){
 auto b=call(e,encode_install_snapshot(q),60.0,750,tls);Reader r{b};if(r.byte()!=0x83)throw std::runtime_error("unexpected InstallSnapshot response");
 InstallSnapshotResponse x;x.term=r.u64();const auto v=r.byte();if(v>1)throw std::runtime_error("invalid InstallSnapshot response boolean");
 x.success=v!=0;x.last_included_index=r.u64();r.finish();return x;
}
SnapshotTransferBeginResponse send_begin_snapshot(const RaftEndpoint&e,std::uint64_t term,const std::string&leader,const SnapshotTransferStatus&d,const RaftRpcTlsClientConfig* tls){
 std::vector<std::uint8_t>body{4};put64(body,term);put_string(body,leader);put_string(body,d.transfer_id);put64(body,d.last_included_index);put64(body,d.last_included_term);put64(body,d.total_bytes);put32(body,d.checksum);
 auto b=call(e,body,1.0,750,tls);Reader r{b};if(r.byte()!=0x84)throw std::runtime_error("unexpected snapshot begin response");
 SnapshotTransferBeginResponse x;x.term=r.u64();const auto v=r.byte();if(v>1)throw std::runtime_error("invalid snapshot begin response boolean");x.success=v!=0;x.durable_offset=r.u64();r.finish();return x;
}
SnapshotTransferChunkResponse send_snapshot_chunk(const RaftEndpoint&e,std::uint64_t term,const std::string&leader,const std::string&id,std::uint64_t offset,std::span<const std::uint8_t>bytes,const RaftRpcTlsClientConfig* tls){
 if(bytes.empty()||bytes.size()>RaftSnapshotTransferStore::max_chunk_bytes)throw std::length_error("snapshot chunk exceeds 1 MiB");
 std::vector<std::uint8_t>body{5};put64(body,term);put_string(body,leader);put_string(body,id);put64(body,offset);put32(body,static_cast<std::uint32_t>(bytes.size()));body.insert(body.end(),bytes.begin(),bytes.end());
 auto b=call(e,body,10,750,tls);Reader r{b};if(r.byte()!=0x85)throw std::runtime_error("unexpected snapshot chunk response");
 SnapshotTransferChunkResponse x;x.term=r.u64();const auto v=r.byte();if(v>1)throw std::runtime_error("invalid snapshot chunk response boolean");x.success=v!=0;x.durable_offset=r.u64();r.finish();return x;
}
SnapshotTransferFinishResponse send_finish_snapshot(const RaftEndpoint&e,std::uint64_t term,const std::string&leader,const std::string&id,const RaftRpcTlsClientConfig* tls){
 std::vector<std::uint8_t>body{6};put64(body,term);put_string(body,leader);put_string(body,id);auto b=call(e,body,60,750,tls);Reader r{b};if(r.byte()!=0x86)throw std::runtime_error("unexpected snapshot finish response");
 SnapshotTransferFinishResponse x;x.term=r.u64();const auto v=r.byte();if(v>1)throw std::runtime_error("invalid snapshot finish response boolean");x.success=v!=0;x.last_included_index=r.u64();r.finish();return x;
}
struct RaftRpcServer::Impl{
 std::uint16_t requested_port;std::uint16_t bound_port{0};RaftNode&node;RaftSnapshotStore&snapshots;RaftSnapshotTransferStore*transfers;std::size_t worker_count,queue_limit;std::optional<RaftRpcTlsServerConfig> tls;std::mutex tls_mutex;
 std::atomic<bool>stopping{false};int listener{-1};std::thread accept_thread;
 std::unique_ptr<shardkv::network::TcpWorkerPool>pool;
 Impl(std::uint16_t p,RaftNode&n,RaftSnapshotStore&s,RaftSnapshotTransferStore*t,std::size_t w,std::size_t q,const RaftRpcTlsServerConfig* config):requested_port(p),node(n),snapshots(s),transfers(t),worker_count(w),queue_limit(q){if(config)tls=*config;}
};
RaftRpcServer::RaftRpcServer(std::uint16_t p,RaftNode&n,RaftSnapshotStore&s,RaftSnapshotTransferStore*t,std::size_t w,std::size_t q,const RaftRpcTlsServerConfig* tls):impl_(std::make_unique<Impl>(p,n,s,t,w,q,tls)){
 if(!w||!q)throw std::invalid_argument("Raft RPC worker and queue limits must be positive");
}
RaftRpcServer::~RaftRpcServer(){stop();}
void RaftRpcServer::start(){
 auto&i=*impl_;if(i.listener>=0)throw std::logic_error("Raft RPC server already started");
 i.listener=::socket(AF_INET,SOCK_STREAM,0);if(i.listener<0)throw std::runtime_error("Raft RPC socket creation failed");
 int reuse=1;(void)::setsockopt(i.listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
 sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_ANY);a.sin_port=htons(i.requested_port);
 if(const char* bind_address=std::getenv("SHARDKV_RAFT_BIND_ADDRESS");bind_address&&*bind_address) {
  if(::inet_pton(AF_INET,bind_address,&a.sin_addr)!=1)
   throw std::invalid_argument("SHARDKV_RAFT_BIND_ADDRESS must be an IPv4 address");
 }
 if(::bind(i.listener,reinterpret_cast<sockaddr*>(&a),sizeof(a))<0||::listen(i.listener,128)<0){auto e=errno;::close(i.listener);i.listener=-1;throw std::runtime_error(std::string("Raft RPC bind/listen failed: ")+std::strerror(e));}
 socklen_t n=sizeof(a);if(::getsockname(i.listener,reinterpret_cast<sockaddr*>(&a),&n)<0){auto e=errno;::close(i.listener);i.listener=-1;throw std::runtime_error(std::string("Raft RPC getsockname failed: ")+std::strerror(e));}
 i.bound_port=ntohs(a.sin_port);
 i.pool=std::make_unique<shardkv::network::TcpWorkerPool>(i.worker_count,i.queue_limit,[&i](int fd){std::optional<RaftRpcTlsServerConfig> tls_snapshot;{std::lock_guard lock(i.tls_mutex);tls_snapshot=i.tls;}serve_one(fd,i.node,i.snapshots,i.transfers,tls_snapshot?&*tls_snapshot:nullptr);});
 i.stopping=false;
 const int listen_fd=i.listener;
 i.accept_thread=std::thread([&i,listen_fd]{
  while(!i.stopping){
   pollfd p{listen_fd,POLLIN,0};const int rc=::poll(&p,1,200);
   if(rc<0){if(errno==EINTR)continue;break;}if(rc==0)continue;
   if(!(p.revents&POLLIN)){if(p.revents&(POLLERR|POLLHUP|POLLNVAL))break;continue;}
   int fd=::accept(listen_fd,nullptr,nullptr);if(fd<0){if(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)continue;break;}
   if(!i.pool->submit(fd))::close(fd);
  }
 });
}
void RaftRpcServer::stop()noexcept{
 if(!impl_||impl_->listener<0)return;
 auto&i=*impl_;i.stopping=true;
 const int listener=i.listener;
 (void)::shutdown(listener,SHUT_RDWR);::close(listener);
 if(i.accept_thread.joinable())i.accept_thread.join();
 i.listener=-1;
 if(i.pool){i.pool->stop();i.pool.reset();}
 i.bound_port=0;
}
void RaftRpcServer::reload_tls_context(std::shared_ptr<SSL_CTX> context){
 if(!impl_||!context)throw std::invalid_argument("Raft RPC TLS reload requires a live server and context");
 auto&i=*impl_;std::lock_guard lock(i.tls_mutex);
 if(!i.tls)throw std::logic_error("Raft RPC server was started without peer TLS");
 i.tls->context_owner=std::move(context);i.tls->context=i.tls->context_owner.get();
}
std::uint16_t RaftRpcServer::port()const noexcept{return impl_?impl_->bound_port:0;}
} // namespace shardkv::replication
