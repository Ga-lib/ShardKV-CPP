#include "shardkv/replication/raft_snapshot_transfer.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"
#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <unistd.h>
#include <sys/stat.h>

namespace shardkv::replication {
namespace {
constexpr std::uint64_t kMaxSnapshot = 256ULL * 1024ULL * 1024ULL;
constexpr std::array<std::uint8_t,4> kMetaMagic{'S','K','T','1'};
constexpr std::array<std::uint8_t,8> kEncryptedMetaMagic{'S','K','V','T','R','N','1',0};
constexpr std::string_view kTransferMetadataContext="ShardKV Raft snapshot transfer metadata v1";
void cleanse_keyring(detail::StorageKeyring& ring) {
 for(auto& entry:ring.keys) OPENSSL_cleanse(entry.second.data(),entry.second.size());
}
void put32(std::vector<std::uint8_t>& b,std::uint32_t v){for(int s=24;s>=0;s-=8)b.push_back(static_cast<std::uint8_t>(v>>s));}
void put64(std::vector<std::uint8_t>& b,std::uint64_t v){for(int s=56;s>=0;s-=8)b.push_back(static_cast<std::uint8_t>(v>>s));}
std::uint32_t get32(const std::uint8_t*p){return(std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[2])<<8U)|p[3];}
std::uint64_t get64(const std::uint8_t*p){std::uint64_t v=0;for(int i=0;i<8;++i)v=(v<<8U)|p[i];return v;}
std::uint32_t crc_update(std::uint32_t c,const std::uint8_t*p,std::size_t n){for(std::size_t i=0;i<n;++i){c^=p[i];for(int j=0;j<8;++j)c=(c>>1U)^(0xedb88320U&(0U-(c&1U)));}return c;}
std::uint32_t crc(const std::uint8_t*p,std::size_t n){return ~crc_update(0xffffffffU,p,n);}
void write_all_at(int fd,const std::uint8_t*p,std::size_t n,std::uint64_t offset){
 std::size_t done=0;while(done<n){const auto r=::pwrite(fd,p+done,n-done,static_cast<off_t>(offset+done));if(r<0&&errno==EINTR)continue;if(r<=0)throw std::system_error(errno,std::generic_category(),"write staged snapshot");done+=static_cast<std::size_t>(r);}
}
void read_all_at(int fd,std::uint8_t*p,std::size_t n,std::uint64_t offset){
 std::size_t done=0;while(done<n){const auto r=::pread(fd,p+done,n-done,static_cast<off_t>(offset+done));if(r<0&&errno==EINTR)continue;if(r<=0)throw std::runtime_error("staged snapshot is truncated");done+=static_cast<std::size_t>(r);}
}
void sync_directory(const std::filesystem::path&p){auto d=p.parent_path().empty()?std::filesystem::path("."):p.parent_path();int fd=::open(d.c_str(),O_RDONLY|O_DIRECTORY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open staging directory");int r=::fsync(fd);int e=errno;::close(fd);if(r<0)throw std::system_error(e,std::generic_category(),"fsync staging directory");}
void write_file(int fd,const std::vector<std::uint8_t>&b){std::size_t n=0;while(n<b.size()){auto r=::write(fd,b.data()+n,b.size()-n);if(r<0&&errno==EINTR)continue;if(r<=0)throw std::system_error(errno,std::generic_category(),"write transfer metadata");n+=static_cast<std::size_t>(r);}}
}
RaftSnapshotTransferStore::RaftSnapshotTransferStore(std::filesystem::path path)
 :snapshot_path_(std::move(path)),data_path_(snapshot_path_.string()+".incoming"),
  metadata_path_(snapshot_path_.string()+".incoming.meta"){
 if(!snapshot_path_.parent_path().empty())std::filesystem::create_directories(snapshot_path_.parent_path());
 recover();
}
SnapshotTransferStatus RaftSnapshotTransferStore::begin(std::string id,std::uint64_t index,
 std::uint64_t term,std::uint64_t total,std::uint32_t checksum){
 if(id.empty()||id.size()>128||index==0||term==0||total>kMaxSnapshot)
  throw std::invalid_argument("invalid snapshot transfer descriptor");
 std::lock_guard lock(mutex_);
 SnapshotTransferStatus requested{std::move(id),index,term,total,0,checksum};
 if(transfer_){
  const auto&x=*transfer_;
  if(x.transfer_id==requested.transfer_id&&x.last_included_index==index&&x.last_included_term==term&&x.total_bytes==total&&x.checksum==checksum)return x;
  // A valid, current-term leader may supersede a transfer left by an older
  // leader term. Only one staged transfer is retained to bound disk usage.
  remove_staging();
  transfer_.reset();
 }
 int fd=::open(data_path_.c_str(),O_WRONLY|O_CREAT|O_TRUNC,0600);
 if(fd<0)throw std::system_error(errno,std::generic_category(),"create snapshot staging file");
 if(::fsync(fd)<0){int e=errno;::close(fd);throw std::system_error(e,std::generic_category(),"fsync staging file");}
 ::close(fd);transfer_=std::move(requested);
 try{persist_metadata();}catch(...){transfer_.reset();std::error_code ec;std::filesystem::remove(data_path_,ec);throw;}
 return *transfer_;
}
SnapshotTransferStatus RaftSnapshotTransferStore::status()const{
 std::lock_guard lock(mutex_);if(!transfer_)throw std::runtime_error("no snapshot transfer is staged");return *transfer_;
}
SnapshotTransferStatus RaftSnapshotTransferStore::append(const std::string&id,std::uint64_t offset,
 std::span<const std::uint8_t> bytes){
 if(bytes.empty()||bytes.size()>max_chunk_bytes)throw std::invalid_argument("snapshot chunk must be between 1 byte and 1 MiB");
 std::lock_guard lock(mutex_);if(!transfer_||transfer_->transfer_id!=id)throw std::runtime_error("unknown snapshot transfer");
 auto&x=*transfer_;if(offset>x.total_bytes||bytes.size()>x.total_bytes-offset)throw std::out_of_range("snapshot chunk exceeds declared size");
 int fd=::open(data_path_.c_str(),O_RDWR);if(fd<0)throw std::system_error(errno,std::generic_category(),"open staged snapshot");
 try{
  if(offset<x.durable_offset){
   if(offset+bytes.size()>x.durable_offset)throw std::invalid_argument("duplicate chunk overlaps unacknowledged data");
   std::vector<std::uint8_t> existing(bytes.size());read_all_at(fd,existing.data(),existing.size(),offset);
   if(!std::equal(existing.begin(),existing.end(),bytes.begin()))throw std::invalid_argument("duplicate snapshot chunk differs from durable bytes");
   ::close(fd);return x;
  }
  if(offset!=x.durable_offset)throw std::invalid_argument("snapshot chunk offset is not contiguous");
  write_all_at(fd,bytes.data(),bytes.size(),offset);
  if(::fsync(fd)<0)throw std::system_error(errno,std::generic_category(),"fsync staged snapshot chunk");
  ::close(fd);fd=-1;
  const auto previous=x.durable_offset;x.durable_offset+=bytes.size();
  try{persist_metadata();}catch(...){x.durable_offset=previous;throw;}
  return x;
 }catch(...){if(fd>=0)::close(fd);throw;}
}
RaftSnapshot RaftSnapshotTransferStore::finish(const std::string&id,RaftSnapshotStore&snapshots){
 std::lock_guard lock(mutex_);if(!transfer_||transfer_->transfer_id!=id)throw std::runtime_error("unknown snapshot transfer");
 const auto x=*transfer_;if(x.durable_offset!=x.total_bytes)throw std::runtime_error("snapshot transfer is incomplete");
 std::vector<std::uint8_t> bytes(static_cast<std::size_t>(x.total_bytes));
 int fd=::open(data_path_.c_str(),O_RDONLY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open completed staged snapshot");
 try{if(!bytes.empty())read_all_at(fd,bytes.data(),bytes.size(),0);::close(fd);}catch(...){::close(fd);throw;}
 if(crc(bytes.data(),bytes.size())!=x.checksum)throw std::runtime_error("complete snapshot checksum mismatch");
 RaftSnapshot snapshot{x.last_included_index,x.last_included_term,std::move(bytes)};
 snapshots.persist(snapshot);remove_staging();transfer_.reset();return snapshot;
}
RaftSnapshot RaftSnapshotTransferStore::finish_unpublished(const std::string&id){
 std::lock_guard lock(mutex_);if(!transfer_||transfer_->transfer_id!=id)throw std::runtime_error("unknown snapshot transfer");
 const auto x=*transfer_;if(x.durable_offset!=x.total_bytes)throw std::runtime_error("snapshot transfer is incomplete");
 std::vector<std::uint8_t> bytes(static_cast<std::size_t>(x.total_bytes));
 int fd=::open(data_path_.c_str(),O_RDONLY);if(fd<0)throw std::system_error(errno,std::generic_category(),"open completed staged snapshot");
 try{if(!bytes.empty())read_all_at(fd,bytes.data(),bytes.size(),0);::close(fd);}catch(...){::close(fd);throw;}
 if(crc(bytes.data(),bytes.size())!=x.checksum)throw std::runtime_error("complete snapshot checksum mismatch");
 RaftSnapshot snapshot{x.last_included_index,x.last_included_term,std::move(bytes)};
 remove_staging();transfer_.reset();return snapshot;
}
void RaftSnapshotTransferStore::abort(const std::string&id){
 std::lock_guard lock(mutex_);if(!transfer_||transfer_->transfer_id!=id)throw std::runtime_error("unknown snapshot transfer");remove_staging();transfer_.reset();
}
void RaftSnapshotTransferStore::remove_staging(){
 std::error_code ec;std::filesystem::remove(metadata_path_,ec);if(ec)throw std::filesystem::filesystem_error("remove snapshot transfer metadata",metadata_path_,ec);
 sync_directory(metadata_path_);
 std::filesystem::remove(data_path_,ec);if(ec)throw std::filesystem::filesystem_error("remove staged snapshot",data_path_,ec);
 sync_directory(metadata_path_);
}
void RaftSnapshotTransferStore::persist_metadata(){
 const auto&x=*transfer_;std::vector<std::uint8_t>b(kMetaMagic.begin(),kMetaMagic.end());
 put32(b,static_cast<std::uint32_t>(x.transfer_id.size()));b.insert(b.end(),x.transfer_id.begin(),x.transfer_id.end());
 put64(b,x.last_included_index);put64(b,x.last_included_term);put64(b,x.total_bytes);put64(b,x.durable_offset);put32(b,x.checksum);put32(b,crc(b.data(),b.size()));
 auto keyring=detail::load_storage_keyring();
 if(keyring.enabled) {
  const auto active=keyring.keys.find(keyring.active_id);
  if(active==keyring.keys.end())throw std::runtime_error("active transfer-metadata encryption key is missing");
  b=detail::encrypt_storage_file_keyed(active->second,keyring.active_id,x.durable_offset,
       kEncryptedMetaMagic,kTransferMetadataContext,b);
  cleanse_keyring(keyring);
 }
 auto tmp=metadata_path_.string()+".tmp";int fd=::open(tmp.c_str(),O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0600);
 if(fd<0)throw std::system_error(errno,std::generic_category(),"create transfer metadata");
 try{write_file(fd,b);if(::fsync(fd)<0)throw std::system_error(errno,std::generic_category(),"fsync transfer metadata");if(::close(fd)<0)throw std::system_error(errno,std::generic_category(),"close transfer metadata");fd=-1;}
 catch(...){if(fd>=0)::close(fd);throw;}
 if(::rename(tmp.c_str(),metadata_path_.c_str())<0)throw std::system_error(errno,std::generic_category(),"publish transfer metadata");
 sync_directory(metadata_path_);
}
void RaftSnapshotTransferStore::recover(){
 if(!std::filesystem::exists(metadata_path_)){std::error_code ec;std::filesystem::remove(data_path_,ec);return;}
 int fd=::open(metadata_path_.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)throw std::system_error(errno,std::generic_category(),"open transfer metadata");
 struct stat st{};if(::fstat(fd,&st)<0){int e=errno;::close(fd);throw std::system_error(e,std::generic_category(),"stat transfer metadata");}
 if(!S_ISREG(st.st_mode)||st.st_size<0||st.st_size>1024){::close(fd);throw std::runtime_error("invalid snapshot transfer metadata size");}
 std::vector<std::uint8_t>b(static_cast<std::size_t>(st.st_size));
 try{if(!b.empty())read_all_at(fd,b.data(),b.size(),0);::close(fd);}catch(...){::close(fd);throw;}
 auto keyring=detail::load_storage_keyring();
 std::uint64_t encrypted_generation=std::numeric_limits<std::uint64_t>::max();
 const bool encrypted=b.size()>=kEncryptedMetaMagic.size()&&
     std::equal(kEncryptedMetaMagic.begin(),kEncryptedMetaMagic.end(),b.begin());
 if(keyring.enabled) {
  if(!encrypted){cleanse_keyring(keyring);throw std::runtime_error("plaintext snapshot transfer metadata refused while storage encryption is enabled");}
  auto opened=detail::decrypt_storage_file_keyring(keyring,kEncryptedMetaMagic,
       kTransferMetadataContext,b,512);
  encrypted_generation=opened.generation;
  cleanse_keyring(keyring);
  b=std::move(opened.plaintext);
 } else {
  cleanse_keyring(keyring);
  if(encrypted)throw std::runtime_error("encrypted snapshot transfer metadata requires the storage keyring");
 }
 if(b.size()<4||!std::equal(kMetaMagic.begin(),kMetaMagic.end(),b.begin()))throw std::runtime_error("invalid transfer metadata magic");
 const auto n=get32(b.data()+4);if(n==0||n>128||b.size()!=4+4+n+8*4+4+4)throw std::runtime_error("invalid transfer metadata fields");
 const auto stored=get32(b.data()+b.size()-4);if(crc(b.data(),b.size()-4)!=stored)throw std::runtime_error("transfer metadata checksum mismatch");
 SnapshotTransferStatus x; x.transfer_id.assign(reinterpret_cast<const char*>(b.data()+8),n);
 std::size_t p=8+n;x.last_included_index=get64(b.data()+p);p+=8;x.last_included_term=get64(b.data()+p);p+=8;
 x.total_bytes=get64(b.data()+p);p+=8;x.durable_offset=get64(b.data()+p);p+=8;x.checksum=get32(b.data()+p);
 if(x.last_included_index==0||x.last_included_term==0||x.total_bytes>kMaxSnapshot||x.durable_offset>x.total_bytes)
  throw std::runtime_error("invalid recovered transfer bounds");
 if(encrypted_generation!=std::numeric_limits<std::uint64_t>::max()&&encrypted_generation!=x.durable_offset)
  throw std::runtime_error("snapshot transfer metadata generation does not match durable offset");
 const auto actual=std::filesystem::file_size(data_path_);if(actual<x.durable_offset)throw std::runtime_error("staged snapshot is shorter than durable offset");
 int data=::open(data_path_.c_str(),O_RDWR);if(data<0)throw std::system_error(errno,std::generic_category(),"open recovered staging data");
 if(::ftruncate(data,static_cast<off_t>(x.durable_offset))<0){int e=errno;::close(data);throw std::system_error(e,std::generic_category(),"truncate uncommitted staging tail");}
 if(::fsync(data)<0){int e=errno;::close(data);throw std::system_error(e,std::generic_category(),"fsync recovered staging file");}
 if(::close(data)<0)throw std::system_error(errno,std::generic_category(),"close recovered staging file");
 transfer_=std::move(x);
}
} // namespace shardkv::replication
