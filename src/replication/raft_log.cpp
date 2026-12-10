#include "shardkv/replication/raft_log.hpp"
#include "shardkv/replication/detail/unique_fd.hpp"
#ifdef SHARDKV_ENABLE_TEST_HOOKS
#include "shardkv/replication/raft_test_hooks.hpp"
#endif
#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <unistd.h>
#include <vector>
#include <cstdlib>
#include <climits>
#include <sys/stat.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t,4> kMagicV1{'S','K','L','1'};
constexpr std::array<std::uint8_t,4> kMagicV2{'S','K','L','2'};
constexpr std::array<std::uint8_t,8> kEncryptedMagic{'S','K','V','R','L','O','G','1'};
constexpr std::size_t kSaltSize=16;
constexpr std::size_t kNonceSize=12;
constexpr std::size_t kTagSize=16;
constexpr std::size_t kEncryptedHeaderSize=8+kSaltSize+kNonceSize+8;
constexpr std::uint32_t kMaxCommand=1024U*1024U;
void put32(std::vector<std::uint8_t>&out,std::uint32_t v){for(int s=24;s>=0;s-=8)out.push_back(static_cast<std::uint8_t>((v>>s)&0xffU));}
void put64(std::vector<std::uint8_t>&out,std::uint64_t v){for(int s=56;s>=0;s-=8)out.push_back(static_cast<std::uint8_t>((v>>s)&0xffU));}
std::uint32_t get32(const std::uint8_t*p){return(std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[2])<<8U)|p[3];}
std::uint64_t get64(const std::uint8_t*p){std::uint64_t v=0;for(int i=0;i<8;++i)v=(v<<8U)|p[i];return v;}
std::uint32_t crc32(const std::uint8_t*p,std::size_t n){std::uint32_t c=0xffffffffU;for(std::size_t i=0;i<n;++i){c^=p[i];for(int j=0;j<8;++j)c=(c>>1U)^(0xedb88320U&(0U-(c&1U)));}return ~c;}

bool load_raft_log_key(std::array<unsigned char,32>& key) {
 const char* configured=std::getenv("SHARDKV_WAL_KEY_FILE");
 if(!configured||!*configured)return false;
 const int fd=::open(configured,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)throw std::system_error(errno,std::generic_category(),"open Raft log encryption key");
 struct Guard{int fd;~Guard(){if(fd>=0)::close(fd);}}guard{fd};
 struct stat st{};
 if(::fstat(fd,&st)<0)throw std::system_error(errno,std::generic_category(),"stat Raft log encryption key");
 if(!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0||st.st_nlink!=1||st.st_size!=32)
  throw std::runtime_error("Raft log key must be a 32-byte regular file owned by this user with mode 0600 or stricter");
 std::size_t offset=0;
 while(offset<key.size()){
  const auto count=::read(fd,key.data()+offset,key.size()-offset);
  if(count<0&&errno==EINTR)continue;
  if(count<=0)throw std::runtime_error("cannot read complete Raft log encryption key");
  offset+=static_cast<std::size_t>(count);
 }
 return true;
}
std::array<unsigned char,32> derive_raft_log_key(
 const std::array<unsigned char,32>& master,const std::uint8_t* salt) {
 static constexpr char info[]="ShardKV Raft log file encryption v1";
 std::array<unsigned char,32> derived{};
 EVP_PKEY_CTX* raw=EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF,nullptr);
 if(!raw)throw std::runtime_error("Raft log HKDF context allocation failed");
 struct Guard{EVP_PKEY_CTX* p;~Guard(){EVP_PKEY_CTX_free(p);}}guard{raw};
 std::size_t length=derived.size();
 if(EVP_PKEY_derive_init(raw)<=0||EVP_PKEY_CTX_set_hkdf_md(raw,EVP_sha256())<=0||
    EVP_PKEY_CTX_set1_hkdf_salt(raw,salt,static_cast<int>(kSaltSize))<=0||
    EVP_PKEY_CTX_set1_hkdf_key(raw,master.data(),static_cast<int>(master.size()))<=0||
    EVP_PKEY_CTX_add1_hkdf_info(raw,reinterpret_cast<const unsigned char*>(info),sizeof(info)-1)<=0||
    EVP_PKEY_derive(raw,derived.data(),&length)<=0||length!=derived.size())
  throw std::runtime_error("Raft log encryption key derivation failed");
 return derived;
}
std::vector<std::uint8_t> encrypt_raft_log(
 const std::array<unsigned char,32>& master,const std::vector<std::uint8_t>& plain) {
 if(plain.size()>static_cast<std::size_t>(INT_MAX))throw std::length_error("Raft log exceeds encryption limit");
 std::array<std::uint8_t,kEncryptedHeaderSize> header{};
 std::copy(kEncryptedMagic.begin(),kEncryptedMagic.end(),header.begin());
 if(RAND_bytes(header.data()+8,static_cast<int>(kSaltSize))!=1||
    RAND_bytes(header.data()+8+kSaltSize,static_cast<int>(kNonceSize))!=1)
  throw std::runtime_error("secure Raft log salt/nonce generation failed");
 const auto length=static_cast<std::uint64_t>(plain.size());
 for(int i=0;i<8;++i)header[8+kSaltSize+kNonceSize+i]=static_cast<std::uint8_t>(length>>(56-8*i));
 auto derived=derive_raft_log_key(master,header.data()+8);
 EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
 if(!raw){OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("Raft log encryption context allocation failed");}
 struct Guard{EVP_CIPHER_CTX* p;~Guard(){EVP_CIPHER_CTX_free(p);}}guard{raw};
 std::vector<std::uint8_t> cipher(plain.size()+16);
 int produced=0,final_bytes=0;
 const bool ok=EVP_EncryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)==1&&
  EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kNonceSize),nullptr)==1&&
  EVP_EncryptInit_ex(raw,nullptr,nullptr,derived.data(),header.data()+8+kSaltSize)==1&&
  EVP_EncryptUpdate(raw,nullptr,&produced,header.data(),static_cast<int>(header.size()))==1&&
  EVP_EncryptUpdate(raw,cipher.data(),&produced,plain.data(),static_cast<int>(plain.size()))==1&&
  EVP_EncryptFinal_ex(raw,cipher.data()+produced,&final_bytes)==1;
 if(!ok){OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("Raft log encryption failed");}
 cipher.resize(static_cast<std::size_t>(produced+final_bytes));
 std::array<std::uint8_t,kTagSize> tag{};
 if(EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_GET_TAG,static_cast<int>(tag.size()),tag.data())!=1){
  OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("Raft log authentication tag generation failed");
 }
 OPENSSL_cleanse(derived.data(),derived.size());
 std::vector<std::uint8_t> output;
 output.reserve(header.size()+cipher.size()+tag.size());
 output.insert(output.end(),header.begin(),header.end());
 output.insert(output.end(),cipher.begin(),cipher.end());
 output.insert(output.end(),tag.begin(),tag.end());
 return output;
}
std::vector<std::uint8_t> decrypt_raft_log(
 const std::array<unsigned char,32>& master,const std::vector<std::uint8_t>& encrypted) {
 if(encrypted.size()<kEncryptedHeaderSize+kTagSize||
    !std::equal(kEncryptedMagic.begin(),kEncryptedMagic.end(),encrypted.begin()))
  throw std::runtime_error("invalid encrypted Raft log header");
 const auto length=get64(encrypted.data()+8+kSaltSize+kNonceSize);
 if(length>static_cast<std::uint64_t>(INT_MAX)||
    encrypted.size()!=kEncryptedHeaderSize+static_cast<std::size_t>(length)+kTagSize)
  throw std::runtime_error("invalid encrypted Raft log length");
 auto derived=derive_raft_log_key(master,encrypted.data()+8);
 EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
 if(!raw){OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("Raft log decryption context allocation failed");}
 struct Guard{EVP_CIPHER_CTX* p;~Guard(){EVP_CIPHER_CTX_free(p);}}guard{raw};
 std::vector<std::uint8_t> plain(static_cast<std::size_t>(length));
 int produced=0,final_bytes=0;
 const auto* ciphertext=encrypted.data()+kEncryptedHeaderSize;
 auto* tag=const_cast<std::uint8_t*>(encrypted.data()+kEncryptedHeaderSize+static_cast<std::size_t>(length));
 const bool initialized=EVP_DecryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)==1&&
  EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kNonceSize),nullptr)==1&&
  EVP_DecryptInit_ex(raw,nullptr,nullptr,derived.data(),encrypted.data()+8+kSaltSize)==1&&
  EVP_DecryptUpdate(raw,nullptr,&produced,encrypted.data(),static_cast<int>(kEncryptedHeaderSize))==1&&
  EVP_DecryptUpdate(raw,plain.data(),&produced,ciphertext,static_cast<int>(length))==1&&
  EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_TAG,static_cast<int>(kTagSize),tag)==1&&
  EVP_DecryptFinal_ex(raw,plain.data()+produced,&final_bytes)==1;
 OPENSSL_cleanse(derived.data(),derived.size());
 if(!initialized)throw std::runtime_error("encrypted Raft log authentication failed; key incorrect or file corrupted");
 plain.resize(static_cast<std::size_t>(produced+final_bytes));
 return plain;
}
void sync_path(const std::filesystem::path&path,bool directory=false){
 detail::UniqueFd fd(::open(path.c_str(),directory?(O_RDONLY|O_DIRECTORY):O_RDONLY));
 if(fd.get()<0)throw std::system_error(errno,std::generic_category(),"open Raft log for fsync");
#ifdef SHARDKV_ENABLE_TEST_HOOKS
 test_hooks::maybe_fail(directory?test_hooks::FailurePoint::DirectoryFsync:test_hooks::FailurePoint::Fsync,
                        "injected Raft log fsync failure");
#endif
 const int result=::fsync(fd.get()),saved=errno;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
 test_hooks::maybe_fail(test_hooks::FailurePoint::SyncClose,"injected Raft log fsync-descriptor close failure");
#endif
 const int close_result=fd.close(),close_error=errno;
 if(result<0)throw std::system_error(saved,std::generic_category(),"fsync Raft log");
 if(close_result<0)throw std::system_error(close_error,std::generic_category(),"close Raft log fsync descriptor");
}
std::vector<std::uint8_t> encode(std::uint64_t base_index,std::uint64_t base_term,const std::vector<RaftLogEntry>&entries){
 if((base_index==0)!=(base_term==0))throw std::invalid_argument("invalid Raft compacted log boundary");
 std::vector<std::uint8_t>bytes(kMagicV2.begin(),kMagicV2.end());put64(bytes,base_index);put64(bytes,base_term);
 std::uint64_t previous_term=base_term;
 for(const auto&entry:entries){
  if(entry.term==0||entry.term<previous_term)throw std::invalid_argument("Raft log entry terms must be positive and non-decreasing");
  previous_term=entry.term;if(entry.command.size()>kMaxCommand)throw std::length_error("Raft command exceeds 1 MiB");
  std::vector<std::uint8_t>body;body.reserve(12+entry.command.size());put64(body,entry.term);
  put32(body,static_cast<std::uint32_t>(entry.command.size()));body.insert(body.end(),entry.command.begin(),entry.command.end());
  put32(bytes,static_cast<std::uint32_t>(body.size()));bytes.insert(bytes.end(),body.begin(),body.end());
  put32(bytes,crc32(body.data(),body.size()));
 }
 return bytes;
}
}
RaftLog::RaftLog(std::filesystem::path path):path_(std::move(path)){
 encryption_enabled_=load_raft_log_key(encryption_key_);
 if(!path_.parent_path().empty())std::filesystem::create_directories(path_.parent_path());
 recover();
}
RaftLog::~RaftLog(){OPENSSL_cleanse(encryption_key_.data(),encryption_key_.size());}
std::uint64_t RaftLog::last_index()const{std::lock_guard lock(mutex_);return base_index_+entries_.size();}
std::uint64_t RaftLog::last_term()const{std::lock_guard lock(mutex_);return entries_.empty()?base_term_:entries_.back().term;}
std::uint64_t RaftLog::base_index()const{std::lock_guard lock(mutex_);return base_index_;}
std::uint64_t RaftLog::base_term()const{std::lock_guard lock(mutex_);return base_term_;}
std::uint64_t RaftLog::term_at(std::uint64_t index)const{
 std::lock_guard lock(mutex_);
 if(index==0)return 0;
 if(index==base_index_)return base_term_;
 if(index<base_index_||index>base_index_+entries_.size())return std::numeric_limits<std::uint64_t>::max();
 return entries_[static_cast<std::size_t>(index-base_index_-1)].term;
}
std::vector<RaftLogEntry> RaftLog::entries_from(std::uint64_t index)const{return entries_from(index,std::numeric_limits<std::size_t>::max());}
std::vector<RaftLogEntry> RaftLog::entries_from(std::uint64_t index,std::size_t limit)const{
 std::lock_guard lock(mutex_);
 if(index==0)throw std::invalid_argument("Raft log indices start at one");
 if(index<=base_index_)throw std::out_of_range("requested Raft log prefix has been compacted");
 if(index>base_index_+entries_.size()+1)throw std::out_of_range("Raft log start index is beyond the end");
 const auto begin=static_cast<std::size_t>(index-base_index_-1);
 const auto count=std::min(limit,entries_.size()-begin);
 return {entries_.begin()+static_cast<std::ptrdiff_t>(begin),entries_.begin()+static_cast<std::ptrdiff_t>(begin+count)};
}
std::vector<RaftLogEntry> RaftLog::entries()const{std::lock_guard lock(mutex_);return entries_;}
void RaftLog::replace_suffix(std::uint64_t first_index,const std::vector<RaftLogEntry>&replacement){
 std::lock_guard lock(mutex_);
 if(first_index<=base_index_||first_index>base_index_+entries_.size()+1)
  throw std::out_of_range("invalid Raft suffix index at or before compacted boundary");
 const auto keep=static_cast<std::size_t>(first_index-base_index_-1);
 std::vector<RaftLogEntry>next(entries_.begin(),entries_.begin()+static_cast<std::ptrdiff_t>(keep));
 next.insert(next.end(),replacement.begin(),replacement.end());
 (void)encode(base_index_,base_term_,next);publish(base_index_,base_term_,next);entries_=std::move(next);
 const auto parent=path_.parent_path().empty()?std::filesystem::path("."):path_.parent_path();sync_path(parent,true);
}
void RaftLog::compact_prefix(std::uint64_t index,std::uint64_t term){
 std::lock_guard lock(mutex_);
 if(index<base_index_||index>base_index_+entries_.size())
  throw std::out_of_range("Raft compaction boundary is outside the retained log");
 if(index==base_index_){if(term!=base_term_)throw std::invalid_argument("Raft compaction term conflicts with existing boundary");return;}
 const auto actual=entries_[static_cast<std::size_t>(index-base_index_-1)].term;
 if(term!=actual)throw std::invalid_argument("Raft compaction term does not match the log");
 const auto discard=static_cast<std::size_t>(index-base_index_);
 std::vector<RaftLogEntry>remaining(entries_.begin()+static_cast<std::ptrdiff_t>(discard),entries_.end());
 (void)encode(index,term,remaining);
 publish(index,term,remaining);base_index_=index;base_term_=term;entries_=std::move(remaining);
 const auto parent=path_.parent_path().empty()?std::filesystem::path("."):path_.parent_path();sync_path(parent,true);
}
void RaftLog::install_snapshot_boundary(std::uint64_t index,std::uint64_t term){
 std::lock_guard lock(mutex_);
 if((index==0)!=(term==0))throw std::invalid_argument("invalid Raft snapshot boundary");
 if(index<base_index_)throw std::invalid_argument("Raft snapshot boundary cannot move backwards");
 if(index==base_index_){
  if(term!=base_term_)throw std::invalid_argument("Raft snapshot conflicts with existing compacted boundary");
  return;
 }
 (void)encode(index,term,{});
 publish(index,term,{});
 base_index_=index;base_term_=term;entries_.clear();
 const auto parent=path_.parent_path().empty()?std::filesystem::path("."):path_.parent_path();sync_path(parent,true);
}
void RaftLog::publish(std::uint64_t base_index,std::uint64_t base_term,const std::vector<RaftLogEntry>&entries){
 const auto plain=encode(base_index,base_term,entries);
 const auto bytes=encryption_enabled_?encrypt_raft_log(encryption_key_,plain):plain;
 const auto temp=path_.string()+".tmp."+std::to_string(::getpid());
 detail::UniqueFd fd;
 try {
  fd=detail::UniqueFd(::open(temp.c_str(),O_WRONLY|O_CREAT|O_TRUNC,0600));
  if(fd.get()<0)throw std::system_error(errno,std::generic_category(),"create temporary Raft log");
  std::size_t offset=0;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
  // Write a real prefix before injecting the short-write error. Recovery must
  // continue to see the old published file, never this incomplete temporary.
  if(bytes.size()>1) {
   const auto prefix=std::max<std::size_t>(1,bytes.size()/2);
   const auto written=::write(fd.get(),bytes.data(),prefix);
   if(written<0)throw std::system_error(errno,std::generic_category(),"write temporary Raft log");
   offset=static_cast<std::size_t>(written);
   test_hooks::maybe_fail(test_hooks::FailurePoint::ShortWrite,"injected short Raft log write");
  }
#endif
  while(offset<bytes.size()) {
   const auto written=::write(fd.get(),bytes.data()+offset,bytes.size()-offset);
   if(written<0){if(errno==EINTR)continue;throw std::system_error(errno,std::generic_category(),"write temporary Raft log");}
   if(written==0)throw std::runtime_error("short write while publishing Raft log");
   offset+=static_cast<std::size_t>(written);
  }
#ifdef SHARDKV_ENABLE_TEST_HOOKS
  test_hooks::maybe_fail(test_hooks::FailurePoint::Close,"injected Raft log close failure");
#endif
  if(fd.close()<0)throw std::system_error(errno,std::generic_category(),"close temporary Raft log");
  sync_path(temp);
  std::error_code ec;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
  test_hooks::maybe_fail(test_hooks::FailurePoint::Rename,"injected Raft log rename failure");
#endif
  std::filesystem::rename(temp,path_,ec);
  if(ec)throw std::filesystem::filesystem_error("publish Raft log failed",temp,path_,ec);
 } catch(...) {
  (void)fd.close();
  std::error_code ignored;
  std::filesystem::remove(temp,ignored);
  throw;
 }
}

void RaftLog::recover(){
 if(!std::filesystem::exists(path_))return;
 std::ifstream in(path_,std::ios::binary);if(!in)throw std::runtime_error("cannot read Raft log");
 std::vector<std::uint8_t>bytes((std::istreambuf_iterator<char>(in)),{});
 const bool encrypted=bytes.size()>=kEncryptedMagic.size()&&
  std::equal(kEncryptedMagic.begin(),kEncryptedMagic.end(),bytes.begin());
 if(encrypted){
  if(!encryption_enabled_)throw std::runtime_error("encrypted Raft log requires SHARDKV_WAL_KEY_FILE");
  bytes=decrypt_raft_log(encryption_key_,bytes);
 }else if(encryption_enabled_&&bytes.size()<4){
  throw std::runtime_error("invalid legacy Raft log header; refusing encrypted migration");
 }
 if(bytes.size()<4)throw std::runtime_error("invalid Raft log header");
 const bool v1=std::equal(kMagicV1.begin(),kMagicV1.end(),bytes.begin());
 const bool v2=std::equal(kMagicV2.begin(),kMagicV2.end(),bytes.begin());
 if(!v1&&!v2)throw std::runtime_error("invalid Raft log header");
 std::size_t offset=4;
 if(v2){
  if(bytes.size()<20)throw std::runtime_error("truncated compacted Raft log header");
  base_index_=get64(bytes.data()+4);base_term_=get64(bytes.data()+12);offset=20;
  if((base_index_==0)!=(base_term_==0))throw std::runtime_error("invalid compacted Raft log boundary");
 }
 std::uint64_t previous_term=base_term_;
 while(offset<bytes.size()){
  if(bytes.size()-offset<4)throw std::runtime_error("truncated Raft log record length");
  const auto length=get32(bytes.data()+offset);offset+=4;
  if(length<12||length>12+kMaxCommand||bytes.size()-offset<static_cast<std::size_t>(length)+4)
   throw std::runtime_error("invalid or truncated Raft log record");
  const auto*body=bytes.data()+offset;
  if(crc32(body,length)!=get32(body+length))throw std::runtime_error("Raft log checksum mismatch");
  const auto term=get64(body);const auto command_size=get32(body+8);
  if(term==0||term<previous_term||command_size>kMaxCommand||command_size+12U!=length)
   throw std::runtime_error("invalid or non-monotonic Raft log entry");
  previous_term=term;entries_.push_back({term,std::string(reinterpret_cast<const char*>(body+12),command_size)});
  offset+=length+4;
 }
 if(encryption_enabled_&&!encrypted){
  // Migrate a fully validated legacy log by publishing a separate encrypted
  // replacement. The original remains intact until the encrypted file is fsynced.
  publish(base_index_,base_term_,entries_);
  const auto parent=path_.parent_path().empty()?std::filesystem::path("."):path_.parent_path();
  sync_path(parent,true);
 }
}
} // namespace shardkv::replication
