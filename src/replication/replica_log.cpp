#include "shardkv/replication/replica_log.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"
#include "shardkv/replication/detail/unique_fd.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
namespace shardkv::replication {
namespace {
constexpr std::array<char,4> kLegacyMagic{'S','K','R','1'};
constexpr std::array<char,4> kEncryptedFrameMagic{'S','K','R','2'};
constexpr std::array<std::uint8_t,8> kEncryptedRecordMagic{'S','K','R','2','R','E','C',0};
constexpr std::uint32_t kMaxRecord=2U*ReplicaLog::max_field_size+32U;
constexpr std::size_t kEncryptedOverhead=detail::kEncryptedFileHeaderSize+detail::kEncryptedFileTagSize;
void append_u32(std::vector<std::uint8_t>& out,std::uint32_t v){for(int s=24;s>=0;s-=8)out.push_back(static_cast<std::uint8_t>((v>>s)&0xffU));}
void append_u64(std::vector<std::uint8_t>& out,std::uint64_t v){for(int s=56;s>=0;s-=8)out.push_back(static_cast<std::uint8_t>((v>>s)&0xffU));}
std::uint32_t read_u32(const std::uint8_t* p){return (std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[2])<<8U)|p[3];}
std::uint64_t read_u64(const std::uint8_t* p){std::uint64_t v=0;for(int i=0;i<8;++i)v=(v<<8U)|p[i];return v;}
std::uint32_t crc32(const std::uint8_t* p,std::size_t n){std::uint32_t c=0xffffffffU;for(std::size_t i=0;i<n;++i){c^=p[i];for(int b=0;b<8;++b)c=(c>>1U)^(0xedb88320U&(0U-(c&1U)));}return ~c;}
bool write_all(int fd,const std::uint8_t* p,std::size_t n){std::size_t o=0;while(o<n){const auto k=::write(fd,p+o,n-o);if(k<0&&errno==EINTR)continue;if(k<=0)return false;o+=static_cast<std::size_t>(k);}return true;}
bool read_exact(int fd,std::uint8_t* p,std::size_t n,std::size_t& got){got=0;while(got<n){const auto k=::read(fd,p+got,n-got);if(k<0&&errno==EINTR)continue;if(k<0)throw std::system_error(errno,std::generic_category(),"read replica log");if(k==0)return false;got+=static_cast<std::size_t>(k);}return true;}
void sync_directory(const std::filesystem::path& p){const auto d=p.parent_path().empty()?std::filesystem::path("."):p.parent_path();detail::UniqueFd fd(::open(d.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));if(fd.get()<0)throw std::system_error(errno,std::generic_category(),"open replica directory for fsync");if(::fsync(fd.get())<0)throw std::system_error(errno,std::generic_category(),"fsync replica directory");}
std::vector<std::uint8_t> encode_record(std::uint64_t seq,Operation op,std::string_view key,std::string_view value){std::vector<std::uint8_t>b;b.reserve(17+key.size()+value.size());append_u64(b,seq);b.push_back(static_cast<std::uint8_t>(op));append_u32(b,static_cast<std::uint32_t>(key.size()));append_u32(b,static_cast<std::uint32_t>(value.size()));b.insert(b.end(),key.begin(),key.end());b.insert(b.end(),value.begin(),value.end());return b;}
void truncate_tail(int fd,off_t start){if(::ftruncate(fd,start)<0)throw std::system_error(errno,std::generic_category(),"truncate torn replica log tail");if(::fsync(fd)<0)throw std::system_error(errno,std::generic_category(),"fsync repaired replica log");}
}
ReplicaLog::ReplicaLog(std::filesystem::path p,Engine& e):path_(std::move(p)),engine_(e){
 if(!path_.parent_path().empty())std::filesystem::create_directories(path_.parent_path());
 const auto lp=std::filesystem::path(path_.string()+".lock");
 detail::UniqueFd lock(::open(lp.c_str(),O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600));
 if(lock.get()<0)throw std::system_error(errno,std::generic_category(),"open replica log lock");
 struct stat ls{};if(::fstat(lock.get(),&ls)<0)throw std::system_error(errno,std::generic_category(),"stat replica log lock");
 if(!S_ISREG(ls.st_mode)||ls.st_uid!=::geteuid()||(ls.st_mode&0077)!=0||ls.st_nlink!=1)throw std::runtime_error("replica log lock must be a private regular file owned by this user");
 lock_fd_=::dup(lock.get());if(lock_fd_<0)throw std::system_error(errno,std::generic_category(),"duplicate replica log lock descriptor");
 if(::flock(lock_fd_,LOCK_EX|LOCK_NB)<0){const int saved=errno;::close(lock_fd_);lock_fd_=-1;throw std::system_error(saved,std::generic_category(),"replica log is already open by another process");}
 log_fd_=::open(path_.c_str(),O_RDWR|O_CREAT|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
 if(log_fd_<0){const int saved=errno;::flock(lock_fd_,LOCK_UN);::close(lock_fd_);lock_fd_=-1;throw std::system_error(saved,std::generic_category(),"open replica log");}
 try{
  struct stat st{};
  if(::fstat(log_fd_,&st)<0)throw std::system_error(errno,std::generic_category(),"stat replica log");
  if(!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0||st.st_nlink!=1)
   throw std::runtime_error("replica log must be a private regular file owned by this user");
  if(st.st_size==0)sync_directory(path_);
  encryption_enabled_=detail::load_storage_key(storage_key_);
  recover();
 }catch(...){
  if(log_fd_>=0){::close(log_fd_);log_fd_=-1;}
  if(lock_fd_>=0){(void)::flock(lock_fd_,LOCK_UN);::close(lock_fd_);lock_fd_=-1;}
  throw;
 }
}
ReplicaLog::~ReplicaLog(){if(log_fd_>=0)::close(log_fd_);if(lock_fd_>=0){(void)::flock(lock_fd_,LOCK_UN);(void)::close(lock_fd_);}}
ApplyResult ReplicaLog::apply(std::uint64_t seq,Operation op,std::string_view key,std::string_view value){
 std::lock_guard guard(mutex_);
 if(append_failed_)throw std::runtime_error("replica log requires restart after an append failure");
 if(key.empty()||key.size()>max_field_size||value.size()>max_field_size)throw std::length_error("replication field is empty or exceeds 1 MiB");
 if(op!=Operation::Put&&op!=Operation::Delete)throw std::invalid_argument("unknown replication operation");
 if(op==Operation::Delete&&!value.empty())throw std::invalid_argument("DELETE replication record cannot contain a value");
 if(seq==0)return ApplyResult::Gap;
 const auto body=encode_record(seq,op,key,value);const auto checksum=crc32(body.data(),body.size());
 if(seq<=last_sequence_){if(seq<=record_checksums_.size()&&record_checksums_[static_cast<std::size_t>(seq-1)]==checksum)return ApplyResult::Duplicate;return ApplyResult::Conflict;}
 if(last_sequence_==std::numeric_limits<std::uint64_t>::max()||seq!=last_sequence_+1)return ApplyResult::Gap;
 try{
  std::vector<std::uint8_t> frame;
  if(encryption_enabled_){const auto enc=detail::encrypt_storage_file(storage_key_,kEncryptedRecordMagic,"ShardKV ReplicaLog record v2",body);if(enc.size()>std::numeric_limits<std::uint32_t>::max())throw std::length_error("encrypted replica record exceeds frame limit");frame.insert(frame.end(),kEncryptedFrameMagic.begin(),kEncryptedFrameMagic.end());append_u32(frame,static_cast<std::uint32_t>(enc.size()));frame.insert(frame.end(),enc.begin(),enc.end());}
  else{if(body.size()>kMaxRecord)throw std::length_error("replica record exceeds frame limit");frame.insert(frame.end(),kLegacyMagic.begin(),kLegacyMagic.end());append_u32(frame,static_cast<std::uint32_t>(body.size()));frame.insert(frame.end(),body.begin(),body.end());append_u32(frame,checksum);}
  if(!write_all(log_fd_,frame.data(),frame.size()))throw std::system_error(errno?errno:EIO,std::generic_category(),"append replica log");
  if(::fsync(log_fd_)<0)throw std::system_error(errno,std::generic_category(),"fsync replica log");
#ifdef SHARDKV_ENABLE_TEST_HOOKS
  if(const char* fail=std::getenv("SHARDKV_TEST_REPLICA_LOG_FAIL_AFTER_FSYNC");fail&&*fail=='1')
   throw std::runtime_error("injected crash window after durable ReplicaLog append");
#endif
  // Durable log first: recovery replays this operation if the process dies before Engine applies it.
  if(op==Operation::Put)engine_.put(std::string(key),std::string(value));else(void)engine_.erase(std::string(key));
 }catch(...){append_failed_=true;throw;}
 last_sequence_=seq;record_checksums_.push_back(checksum);return ApplyResult::Applied;
}
std::uint64_t ReplicaLog::last_sequence()const{std::lock_guard guard(mutex_);return last_sequence_;}
void ReplicaLog::recover(){
 if(::lseek(log_fd_,0,SEEK_SET)<0)throw std::system_error(errno,std::generic_category(),"seek replica log");
 struct stat st{};if(::fstat(log_fd_,&st)<0)throw std::system_error(errno,std::generic_category(),"stat replica log");
 off_t offset=0;
 while(offset<st.st_size){
  const off_t start=offset;std::array<std::uint8_t,8> prefix{};std::size_t got=0;
  if(!read_exact(log_fd_,prefix.data(),4,got)){truncate_tail(log_fd_,start);break;}offset+=4;
  const bool enc=std::equal(kEncryptedFrameMagic.begin(),kEncryptedFrameMagic.end(),prefix.begin());
  const bool legacy=std::equal(kLegacyMagic.begin(),kLegacyMagic.end(),prefix.begin());
  if(!enc&&!legacy)throw std::runtime_error("invalid replica log magic");
  if(enc&&!encryption_enabled_)throw std::runtime_error("encrypted ReplicaLog requires SHARDKV_WAL_KEY_FILE");
  if(legacy&&encryption_enabled_)throw std::runtime_error("plaintext SKR1 ReplicaLog refused while encryption is enabled; use explicit offline migration");
  if(!read_exact(log_fd_,prefix.data()+4,4,got)){truncate_tail(log_fd_,start);break;}offset+=4;
  const auto length=read_u32(prefix.data()+4);const auto max=enc?kMaxRecord+kEncryptedOverhead:kMaxRecord;
  if(length<(enc?kEncryptedOverhead:17U)||length>max)throw std::runtime_error("invalid replica record length");
  std::vector<std::uint8_t> payload(length);
  if(!read_exact(log_fd_,payload.data(),payload.size(),got)){truncate_tail(log_fd_,start);break;}offset+=static_cast<off_t>(payload.size());
  std::vector<std::uint8_t> body;std::uint32_t checksum=0;
  if(enc){body=detail::decrypt_storage_file(storage_key_,kEncryptedRecordMagic,"ShardKV ReplicaLog record v2",payload,kMaxRecord);if(body.size()<17)throw std::runtime_error("invalid decrypted replica record");checksum=crc32(body.data(),body.size());}
  else{std::array<std::uint8_t,4> crc{};if(!read_exact(log_fd_,crc.data(),4,got)){truncate_tail(log_fd_,start);break;}offset+=4;body=std::move(payload);checksum=crc32(body.data(),body.size());if(checksum!=read_u32(crc.data()))throw std::runtime_error("replica record checksum mismatch");}
  const auto seq=read_u64(body.data());const auto op=static_cast<Operation>(body[8]);const auto ks=read_u32(body.data()+9);const auto vs=read_u32(body.data()+13);
  if(ks==0||ks>max_field_size||vs>max_field_size||static_cast<std::uint64_t>(17)+ks+vs!=body.size())throw std::runtime_error("invalid replica record fields");
  if(seq!=last_sequence_+1)throw std::runtime_error("replica log sequence is not contiguous");
  const auto* p=reinterpret_cast<const char*>(body.data()+17);const std::string key(p,ks),value(p+ks,vs);
  if(op==Operation::Put)engine_.put(key,value);else if(op==Operation::Delete&&value.empty())(void)engine_.erase(key);else throw std::runtime_error("invalid replica operation");
  last_sequence_=seq;record_checksums_.push_back(checksum);
 }
}
} // namespace shardkv::replication
