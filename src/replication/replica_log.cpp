#include "shardkv/replication/replica_log.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"
#include "shardkv/replication/detail/unique_fd.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <limits>
#include <map>
#include <fstream>
#include <sstream>
#include <cctype>
#include <cstdlib>
#include <openssl/crypto.h>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
namespace shardkv::replication {
namespace {
constexpr std::array<char,4> kLegacyMagic{'S','K','R','1'};
constexpr std::array<char,4> kEncryptedFrameMagicV2{'S','K','R','2'};
constexpr std::array<char,4> kEncryptedFrameMagicV3{'S','K','R','3'};
constexpr std::array<char,4> kGenerationMagic{'S','K','G','1'};
constexpr std::size_t kGenerationHeaderSize=16;
constexpr std::array<std::uint8_t,8> kEncryptedRecordMagicV2{'S','K','R','2','R','E','C',0};
constexpr std::array<std::uint8_t,8> kEncryptedRecordMagicV3{'S','K','R','3','R','E','C',0};
constexpr std::uint32_t kMaxRecord=2U*ReplicaLog::max_field_size+32U;
constexpr std::size_t kEncryptedOverhead=detail::kEncryptedFileHeaderSize+detail::kEncryptedFileTagSize;
void append_u16(std::vector<std::uint8_t>& out,std::uint16_t v){out.push_back(static_cast<std::uint8_t>(v>>8U));out.push_back(static_cast<std::uint8_t>(v));}
std::uint16_t read_u16(const std::uint8_t* p){return static_cast<std::uint16_t>((std::uint16_t(p[0])<<8U)|p[1]);}
void append_u32(std::vector<std::uint8_t>& out,std::uint32_t v){for(int s=24;s>=0;s-=8)out.push_back(static_cast<std::uint8_t>((v>>s)&0xffU));}
void append_u64(std::vector<std::uint8_t>& out,std::uint64_t v){for(int s=56;s>=0;s-=8)out.push_back(static_cast<std::uint8_t>((v>>s)&0xffU));}
std::uint32_t read_u32(const std::uint8_t* p){return (std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[2])<<8U)|p[3];}
std::uint64_t read_u64(const std::uint8_t* p){std::uint64_t v=0;for(int i=0;i<8;++i)v=(v<<8U)|p[i];return v;}
std::uint32_t crc32(const std::uint8_t* p,std::size_t n){std::uint32_t c=0xffffffffU;for(std::size_t i=0;i<n;++i){c^=p[i];for(int b=0;b<8;++b)c=(c>>1U)^(0xedb88320U&(0U-(c&1U)));}return ~c;}
bool write_all(int fd,const std::uint8_t* p,std::size_t n){std::size_t o=0;while(o<n){const auto k=::write(fd,p+o,n-o);if(k<0&&errno==EINTR)continue;if(k<=0)return false;o+=static_cast<std::size_t>(k);}return true;}
bool read_exact(int fd,std::uint8_t* p,std::size_t n,std::size_t& got){got=0;while(got<n){const auto k=::read(fd,p+got,n-got);if(k<0&&errno==EINTR)continue;if(k<0)throw std::system_error(errno,std::generic_category(),"read replica log");if(k==0)return false;got+=static_cast<std::size_t>(k);}return true;}
void sync_directory(const std::filesystem::path& p){const auto d=p.parent_path().empty()?std::filesystem::path("."):p.parent_path();detail::UniqueFd fd(::open(d.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));if(fd.get()<0)throw std::system_error(errno,std::generic_category(),"open replica directory for fsync");if(::fsync(fd.get())<0)throw std::system_error(errno,std::generic_category(),"fsync replica directory");}
bool valid_key_id(std::string_view id){
 if(id.empty()||id.size()>64)return false;
 return std::all_of(id.begin(),id.end(),[](unsigned char c){return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.';});
}
std::array<unsigned char,32> decode_key_hex(std::string_view hex){
 if(hex.size()!=64)throw std::runtime_error("ReplicaLog keyring values must contain exactly 64 hexadecimal characters");
 std::array<unsigned char,32> key{};
 auto nibble=[](char c)->unsigned char{if(c>='0'&&c<='9')return static_cast<unsigned char>(c-'0');if(c>='a'&&c<='f')return static_cast<unsigned char>(c-'a'+10);if(c>='A'&&c<='F')return static_cast<unsigned char>(c-'A'+10);throw std::runtime_error("invalid hexadecimal ReplicaLog key");};
 for(std::size_t i=0;i<key.size();++i)key[i]=static_cast<unsigned char>((nibble(hex[2*i])<<4U)|nibble(hex[2*i+1]));
 return key;
}
std::string read_private_keyring(const char* path){
 detail::UniqueFd fd(::open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
 if(fd.get()<0)throw std::system_error(errno,std::generic_category(),"open ReplicaLog keyring");
 struct stat st{};if(::fstat(fd.get(),&st)<0)throw std::system_error(errno,std::generic_category(),"stat ReplicaLog keyring");
 if(!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0||st.st_nlink!=1||st.st_size<=0||st.st_size>65536)
  throw std::runtime_error("ReplicaLog keyring must be a private regular file, owned by this user, mode 0600 or stricter, and at most 64 KiB");
 std::string data(static_cast<std::size_t>(st.st_size),'\0');std::size_t offset=0;
 while(offset<data.size()){const auto n=::read(fd.get(),data.data()+offset,data.size()-offset);if(n<0&&errno==EINTR)continue;if(n<=0)throw std::runtime_error("cannot read complete ReplicaLog keyring");offset+=static_cast<std::size_t>(n);}
 return data;
}
bool load_replica_keyring(std::map<std::string,std::array<unsigned char,32>>& keys,std::string& active){
 const char* ring_path=std::getenv("SHARDKV_WAL_KEYRING_FILE");
 if(ring_path&&*ring_path){
  std::istringstream input(read_private_keyring(ring_path));std::string line,declared_active;
  while(std::getline(input,line)){
   if(!line.empty()&&line.back()=='\r') line.pop_back();
   if(line.empty()) continue;
   const auto eq=line.find('=');if(eq==std::string::npos)throw std::runtime_error("invalid ReplicaLog keyring line");
   const auto name=line.substr(0,eq),value=line.substr(eq+1);
   if(name=="active"){if(!declared_active.empty()||!valid_key_id(value))throw std::runtime_error("invalid or duplicate active key ID in ReplicaLog keyring");declared_active=value;continue;}
   if(!valid_key_id(name))throw std::runtime_error("invalid key ID in ReplicaLog keyring");
   auto decoded=decode_key_hex(value);
   const bool inserted=keys.emplace(name,decoded).second;
   OPENSSL_cleanse(decoded.data(),decoded.size());
   if(!inserted)throw std::runtime_error("duplicate key ID in ReplicaLog keyring");
   if(keys.size()>32)throw std::runtime_error("ReplicaLog keyring supports at most 32 keys");
  }
  const char* override_id=std::getenv("SHARDKV_WAL_ACTIVE_KEY_ID");
  active=(override_id&&*override_id)?override_id:declared_active;
  if(keys.empty()||!valid_key_id(active)||!keys.contains(active))throw std::runtime_error("ReplicaLog active key ID must identify a key in SHARDKV_WAL_KEYRING_FILE");
  return true;
 }
 std::array<unsigned char,32> legacy{};
 if(!detail::load_storage_key(legacy))return false;
 active="legacy";
 keys.emplace(active,legacy);OPENSSL_cleanse(legacy.data(),legacy.size());return true;
}
std::string record_context(std::string_view key_id){return "ShardKV ReplicaLog record v3 key="+std::string(key_id);}
std::vector<std::uint8_t> encode_record(std::uint64_t seq,Operation op,std::string_view key,std::string_view value){std::vector<std::uint8_t>b;b.reserve(17+key.size()+value.size());append_u64(b,seq);b.push_back(static_cast<std::uint8_t>(op));append_u32(b,static_cast<std::uint32_t>(key.size()));append_u32(b,static_cast<std::uint32_t>(value.size()));b.insert(b.end(),key.begin(),key.end());b.insert(b.end(),value.begin(),value.end());return b;}
void truncate_tail(int fd,off_t start){if(::ftruncate(fd,start)<0)throw std::system_error(errno,std::generic_category(),"truncate torn replica log tail");if(::fsync(fd)<0)throw std::system_error(errno,std::generic_category(),"fsync repaired replica log");}
void cleanup_compaction_temp(const std::filesystem::path& path){
 const auto temp=std::filesystem::path(path.string()+".compact.tmp");struct stat st{};
 if(::lstat(temp.c_str(),&st)<0){if(errno==ENOENT)return;throw std::system_error(errno,std::generic_category(),"inspect stale ReplicaLog compaction file");}
 if(!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0||st.st_nlink!=1)
  throw std::runtime_error("stale ReplicaLog compaction file has unsafe ownership or permissions");
 if(::unlink(temp.c_str())<0)throw std::system_error(errno,std::generic_category(),"remove stale ReplicaLog compaction file");
 sync_directory(path);
}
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
  encryption_enabled_=load_replica_keyring(storage_keys_,active_key_id_);
  recover();
  cleanup_compaction_temp(path_);
 }catch(...){
  if(log_fd_>=0){::close(log_fd_);log_fd_=-1;}
  if(lock_fd_>=0){(void)::flock(lock_fd_,LOCK_UN);::close(lock_fd_);lock_fd_=-1;}
  throw;
 }
}
ReplicaLog::~ReplicaLog(){
 if(log_fd_>=0)::close(log_fd_);
 if(lock_fd_>=0){(void)::flock(lock_fd_,LOCK_UN);(void)::close(lock_fd_);}
 for(auto& entry:storage_keys_)OPENSSL_cleanse(entry.second.data(),entry.second.size());
}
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
  if(encryption_enabled_){const auto& key=storage_keys_.at(active_key_id_);const auto enc=detail::encrypt_storage_file(key,kEncryptedRecordMagicV3,record_context(active_key_id_),body);if(enc.size()>std::numeric_limits<std::uint32_t>::max())throw std::length_error("encrypted replica record exceeds frame limit");frame.insert(frame.end(),kEncryptedFrameMagicV3.begin(),kEncryptedFrameMagicV3.end());append_u16(frame,static_cast<std::uint16_t>(active_key_id_.size()));frame.insert(frame.end(),active_key_id_.begin(),active_key_id_.end());append_u32(frame,static_cast<std::uint32_t>(enc.size()));frame.insert(frame.end(),enc.begin(),enc.end());}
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
 last_sequence_=seq;record_checksums_.push_back(checksum);records_.push_back(Record{seq,op,std::string(key),std::string(value),checksum});return ApplyResult::Applied;
}
std::uint64_t ReplicaLog::last_sequence()const{std::lock_guard guard(mutex_);return last_sequence_;}
std::uint64_t ReplicaLog::generation()const{std::lock_guard guard(mutex_);return generation_;}
std::size_t ReplicaLog::compact(){
 std::lock_guard guard(mutex_);
 if(!encryption_enabled_)throw std::runtime_error("ReplicaLog re-encryption compaction requires encryption to be enabled");
 if(append_failed_)throw std::runtime_error("ReplicaLog requires restart after a previous write/compaction failure");
 if(generation_==std::numeric_limits<std::uint64_t>::max())throw std::overflow_error("ReplicaLog generation exhausted");
 const auto temp=std::filesystem::path(path_.string()+".compact.tmp");
 int fd=::open(temp.c_str(),O_RDWR|O_CREAT|O_EXCL|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
 if(fd<0)throw std::system_error(errno,std::generic_category(),"create ReplicaLog compaction generation");
 try{
  struct stat st{};if(::fstat(fd,&st)<0)throw std::system_error(errno,std::generic_category(),"stat ReplicaLog compaction generation");
  if(!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0||st.st_nlink!=1)
   throw std::runtime_error("ReplicaLog compaction generation has unsafe permissions");
  std::vector<std::uint8_t> header(kGenerationMagic.begin(),kGenerationMagic.end());
  append_u64(header,generation_+1);append_u32(header,crc32(header.data()+4,8));
  if(!write_all(fd,header.data(),header.size()))throw std::system_error(errno?errno:EIO,std::generic_category(),"write ReplicaLog generation header");
  const auto& key=storage_keys_.at(active_key_id_);
  for(const auto& record:records_){
   const auto body=encode_record(record.sequence,record.operation,record.key,record.value);
   const auto encrypted=detail::encrypt_storage_file(key,kEncryptedRecordMagicV3,record_context(active_key_id_),body);
   std::vector<std::uint8_t> frame;frame.insert(frame.end(),kEncryptedFrameMagicV3.begin(),kEncryptedFrameMagicV3.end());
   append_u16(frame,static_cast<std::uint16_t>(active_key_id_.size()));
   frame.insert(frame.end(),active_key_id_.begin(),active_key_id_.end());
   if(encrypted.size()>std::numeric_limits<std::uint32_t>::max())throw std::length_error("encrypted ReplicaLog frame exceeds limit");
   append_u32(frame,static_cast<std::uint32_t>(encrypted.size()));frame.insert(frame.end(),encrypted.begin(),encrypted.end());
   if(!write_all(fd,frame.data(),frame.size()))throw std::system_error(errno?errno:EIO,std::generic_category(),"write compacted ReplicaLog record");
  }
  if(::fsync(fd)<0)throw std::system_error(errno,std::generic_category(),"fsync compacted ReplicaLog generation");
#ifdef SHARDKV_ENABLE_TEST_HOOKS
  if(const char* fail=std::getenv("SHARDKV_TEST_REPLICA_COMPACT_FAIL_AFTER_TEMP_FSYNC");fail&&*fail=='1')
   throw std::runtime_error("injected interruption after compacted ReplicaLog generation fsync");
#endif
  if(::rename(temp.c_str(),path_.c_str())<0)throw std::system_error(errno,std::generic_category(),"publish compacted ReplicaLog generation");
#ifdef SHARDKV_ENABLE_TEST_HOOKS
  if(const char* fail=std::getenv("SHARDKV_TEST_REPLICA_COMPACT_FAIL_AFTER_RENAME");fail&&*fail=='1')
   throw std::runtime_error("injected interruption after compacted ReplicaLog generation rename");
#endif
  sync_directory(path_);
  if(log_fd_>=0&&::close(log_fd_)<0){log_fd_=-1;throw std::system_error(errno,std::generic_category(),"close previous ReplicaLog generation");}
  log_fd_=fd;fd=-1;generation_++;
  return records_.size();
 }catch(...){
  append_failed_=true;
  if(fd>=0)(void)::close(fd);
  // Leave an unpublished temp file behind. Startup validates and removes it;
  // a real process crash at this point has the same on-disk state.
  throw;
 }
}
void ReplicaLog::recover(){
 if(::lseek(log_fd_,0,SEEK_SET)<0)throw std::system_error(errno,std::generic_category(),"seek replica log");
 struct stat st{};if(::fstat(log_fd_,&st)<0)throw std::system_error(errno,std::generic_category(),"stat replica log");
 off_t offset=0;
 if(st.st_size>=4){
  std::array<std::uint8_t,4> prefix{};std::size_t got=0;
  if(!read_exact(log_fd_,prefix.data(),prefix.size(),got))throw std::runtime_error("truncated ReplicaLog generation header");
  if(std::equal(kGenerationMagic.begin(),kGenerationMagic.end(),prefix.begin())){
   std::array<std::uint8_t,12> rest{};if(!read_exact(log_fd_,rest.data(),rest.size(),got))throw std::runtime_error("truncated ReplicaLog generation header");
   if(crc32(rest.data(),8)!=read_u32(rest.data()+8))throw std::runtime_error("ReplicaLog generation header checksum mismatch");
   generation_=read_u64(rest.data());if(generation_==0)throw std::runtime_error("invalid zero ReplicaLog generation");
   offset=static_cast<off_t>(kGenerationHeaderSize);
  }else if(::lseek(log_fd_,0,SEEK_SET)<0)throw std::system_error(errno,std::generic_category(),"rewind legacy ReplicaLog");
 }
 while(offset<st.st_size){
  const off_t start=offset;std::array<std::uint8_t,4> magic{};std::size_t got=0;
  if(!read_exact(log_fd_,magic.data(),magic.size(),got)){truncate_tail(log_fd_,start);break;}offset+=4;
  const bool encrypted_v2=std::equal(kEncryptedFrameMagicV2.begin(),kEncryptedFrameMagicV2.end(),magic.begin());
  const bool encrypted_v3=std::equal(kEncryptedFrameMagicV3.begin(),kEncryptedFrameMagicV3.end(),magic.begin());
  const bool legacy=std::equal(kLegacyMagic.begin(),kLegacyMagic.end(),magic.begin());
  if(!encrypted_v2&&!encrypted_v3&&!legacy)throw std::runtime_error("invalid replica log magic");
  if((encrypted_v2||encrypted_v3)&&!encryption_enabled_)throw std::runtime_error("encrypted ReplicaLog requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE");
  if(legacy&&encryption_enabled_)throw std::runtime_error("plaintext SKR1 ReplicaLog refused while encryption is enabled; use explicit offline migration");
  std::string key_id;std::uint32_t length=0;
  if(encrypted_v3){
   std::array<std::uint8_t,2> id_size{};if(!read_exact(log_fd_,id_size.data(),id_size.size(),got)){truncate_tail(log_fd_,start);break;}offset+=2;
   const auto n=read_u16(id_size.data());if(n==0||n>64)throw std::runtime_error("invalid ReplicaLog key ID length");
   std::vector<std::uint8_t> id(n);if(!read_exact(log_fd_,id.data(),id.size(),got)){truncate_tail(log_fd_,start);break;}offset+=static_cast<off_t>(id.size());
   key_id.assign(reinterpret_cast<const char*>(id.data()),id.size());if(!valid_key_id(key_id))throw std::runtime_error("invalid ReplicaLog key ID");
   std::array<std::uint8_t,4> size{};if(!read_exact(log_fd_,size.data(),size.size(),got)){truncate_tail(log_fd_,start);break;}offset+=4;length=read_u32(size.data());
  }else{
   std::array<std::uint8_t,4> size{};if(!read_exact(log_fd_,size.data(),size.size(),got)){truncate_tail(log_fd_,start);break;}offset+=4;length=read_u32(size.data());
  }
  const auto max=encrypted_v2||encrypted_v3?kMaxRecord+kEncryptedOverhead:kMaxRecord;
  if(length<(encrypted_v2||encrypted_v3?kEncryptedOverhead:17U)||length>max)throw std::runtime_error("invalid replica record length");
  std::vector<std::uint8_t> payload(length);if(!read_exact(log_fd_,payload.data(),payload.size(),got)){truncate_tail(log_fd_,start);break;}offset+=static_cast<off_t>(payload.size());
  std::vector<std::uint8_t> body;std::uint32_t checksum=0;
  if(encrypted_v3){
   const auto it=storage_keys_.find(key_id);if(it==storage_keys_.end())throw std::runtime_error("ReplicaLog references unavailable key ID: "+key_id);
   body=detail::decrypt_storage_file(it->second,kEncryptedRecordMagicV3,record_context(key_id),payload,kMaxRecord);
   if(body.size()<17) throw std::runtime_error("invalid decrypted ReplicaLog record");
   checksum=crc32(body.data(),body.size());
  }else if(encrypted_v2){
   bool decrypted=false;
   for(const auto& entry:storage_keys_){
    try{body=detail::decrypt_storage_file(entry.second,kEncryptedRecordMagicV2,"ShardKV ReplicaLog record v2",payload,kMaxRecord);decrypted=true;break;}
    catch(const std::runtime_error&){ }
   }
   if(!decrypted)throw std::runtime_error("legacy SKR2 ReplicaLog authentication failed with every configured key");
   if(body.size()<17) throw std::runtime_error("invalid decrypted legacy ReplicaLog record");
   checksum=crc32(body.data(),body.size());
  }else{
   std::array<std::uint8_t,4> crc{};if(!read_exact(log_fd_,crc.data(),4,got)){truncate_tail(log_fd_,start);break;}offset+=4;
   body=std::move(payload);checksum=crc32(body.data(),body.size());if(checksum!=read_u32(crc.data()))throw std::runtime_error("replica record checksum mismatch");
  }
  if(body.size()<17)throw std::runtime_error("replica record body is truncated");
  const auto seq=read_u64(body.data());const auto op=static_cast<Operation>(body[8]);const auto ks=read_u32(body.data()+9);const auto vs=read_u32(body.data()+13);
  if(ks==0||ks>max_field_size||vs>max_field_size||static_cast<std::uint64_t>(17)+ks+vs!=body.size())throw std::runtime_error("invalid replica record fields");
  if(last_sequence_==std::numeric_limits<std::uint64_t>::max()||seq!=last_sequence_+1)throw std::runtime_error("replica log sequence is not contiguous");
  const auto* p=reinterpret_cast<const char*>(body.data()+17);const std::string key(p,ks),value(p+ks,vs);
  if(op==Operation::Put)engine_.put(key,value);else if(op==Operation::Delete&&value.empty())(void)engine_.erase(key);else throw std::runtime_error("invalid replica operation");
  last_sequence_=seq;record_checksums_.push_back(checksum);records_.push_back(Record{seq,op,key,value,checksum});
 }
}
} // namespace shardkv::replication
