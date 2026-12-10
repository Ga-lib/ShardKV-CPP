#include "shardkv/replication/outbox.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <sstream>
#include <sys/stat.h>
#include <openssl/crypto.h>
#include <stdexcept>
#include <system_error>
#include <unistd.h>

namespace shardkv::replication {
namespace {
constexpr std::array<char, 4> kMagic{'S','K','O','1'};
constexpr std::array<char, 4> kCompactedMagic{'S','K','O','2'};
constexpr std::array<std::uint8_t,8> kOutboxEncryptedMagic{'S','K','V','O','U','T','B','2'};
constexpr std::array<std::uint8_t,8> kAckEncryptedMagic{'S','K','V','A','C','K','0','2'};
constexpr std::uint64_t kMaxOutboxBytes=512ULL*1024ULL*1024ULL;
constexpr std::uint32_t kMaxField = 1024U * 1024U;
void put32(std::ostream& out, std::uint32_t value) {
    for (int shift=24; shift>=0; shift-=8) out.put(static_cast<char>((value >> shift) & 0xffU));
}
void put64(std::ostream& out, std::uint64_t value) {
    for (int shift=56; shift>=0; shift-=8) out.put(static_cast<char>((value >> shift) & 0xffU));
}
bool get32(std::istream& in, std::uint32_t& value) {
    value=0;
    for(int i=0;i<4;++i){const int c=in.get();if(c==EOF)return false;value=(value<<8U)|static_cast<unsigned char>(c);}
    return true;
}
std::uint32_t crc32(const std::uint8_t* data, std::size_t size) {
    std::uint32_t crc=0xffffffffU;
    for(std::size_t i=0;i<size;++i){crc^=data[i];for(int b=0;b<8;++b)crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));}
    return ~crc;
}
std::vector<std::uint8_t> body_for(const OutboxRecord& r) {
    std::vector<std::uint8_t> body;
    body.reserve(17+r.key.size()+r.value.size());
    for(int s=56;s>=0;s-=8) body.push_back(static_cast<std::uint8_t>((r.sequence>>s)&0xffU));
    body.push_back(static_cast<std::uint8_t>(r.operation));
    for(int s=24;s>=0;s-=8) body.push_back(static_cast<std::uint8_t>((r.key.size()>>s)&0xffU));
    for(int s=24;s>=0;s-=8) body.push_back(static_cast<std::uint8_t>((r.value.size()>>s)&0xffU));
    body.insert(body.end(),r.key.begin(),r.key.end());
    body.insert(body.end(),r.value.begin(),r.value.end());
    return body;
}
void sync_file(const std::filesystem::path& path) {
    const int fd=::open(path.c_str(),O_WRONLY);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"open file for fsync");
    const int result=::fsync(fd);const int saved=errno;::close(fd);
    if(result<0)throw std::system_error(saved,std::generic_category(),"fsync file");
}
void sync_directory(const std::filesystem::path& path) {
    const auto directory=path.parent_path().empty()?std::filesystem::path("."):path.parent_path();
    const int fd=::open(directory.c_str(),O_RDONLY|O_DIRECTORY);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"open directory for fsync");
    const int result=::fsync(fd);const int saved=errno;::close(fd);
    if(result<0)throw std::system_error(saved,std::generic_category(),"fsync directory");
}
std::uint64_t decode_u64(const std::array<unsigned char,8>& b) {
    std::uint64_t v=0;for(auto c:b)v=(v<<8U)|c;return v;
}
std::vector<std::uint8_t> read_bounded_file(const std::filesystem::path& path,std::uint64_t limit) {
    const int fd=::open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"open outbox storage");
    struct Guard{int fd;~Guard(){if(fd>=0)::close(fd);}}guard{fd};
    struct stat st{};
    if(::fstat(fd,&st)<0)throw std::system_error(errno,std::generic_category(),"stat outbox storage");
    if(!S_ISREG(st.st_mode)||st.st_size<0||static_cast<std::uint64_t>(st.st_size)>limit)
        throw std::length_error("outbox storage is not regular or exceeds its recovery size limit");
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(st.st_size));
    std::size_t offset=0;
    while(offset<bytes.size()){
        const auto n=::read(fd,bytes.data()+offset,bytes.size()-offset);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)throw std::system_error(n<0?errno:EIO,std::generic_category(),"read outbox storage");
        offset+=static_cast<std::size_t>(n);
    }
    return bytes;
}
void append_u32(std::vector<std::uint8_t>& out,std::uint32_t value){
    for(int shift=24;shift>=0;shift-=8)out.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
}
void append_u64(std::vector<std::uint8_t>& out,std::uint64_t value){
    for(int shift=56;shift>=0;shift-=8)out.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
}
std::vector<std::uint8_t> encode_outbox(std::uint64_t base,const std::vector<OutboxRecord>& records){
    std::vector<std::uint8_t> bytes;
    if(base>0){
        bytes.insert(bytes.end(),kCompactedMagic.begin(),kCompactedMagic.end());
        append_u64(bytes,base);
        std::array<std::uint8_t,8> encoded{};
        for(int i=0;i<8;++i)encoded[i]=static_cast<std::uint8_t>(base>>(56-8*i));
        append_u32(bytes,crc32(encoded.data(),encoded.size()));
    }
    for(const auto& record:records){
        const auto body=body_for(record);
        bytes.insert(bytes.end(),kMagic.begin(),kMagic.end());
        append_u32(bytes,static_cast<std::uint32_t>(body.size()));
        bytes.insert(bytes.end(),body.begin(),body.end());
        append_u32(bytes,crc32(body.data(),body.size()));
    }
    if(bytes.size()>kMaxOutboxBytes)throw std::length_error("leader outbox exceeds 512 MiB storage limit");
    return bytes;
}

}

LeaderOutbox::LeaderOutbox(std::filesystem::path path)
    : path_(std::move(path)), ack_path_(path_.string()+".ack") {
    if(!path_.parent_path().empty()) std::filesystem::create_directories(path_.parent_path());
    storage_keyring_=detail::load_storage_keyring();
    recover();
}
LeaderOutbox::~LeaderOutbox(){
    for(auto& entry:storage_keyring_.keys)OPENSSL_cleanse(entry.second.data(),entry.second.size());
}

std::uint64_t LeaderOutbox::append(Operation operation,std::string_view key,std::string_view value) {
    std::lock_guard lock(mutex_);
    if(append_failed_) throw std::runtime_error("leader outbox requires restart after an append failure");
    if(key.empty()||key.size()>kMaxField||value.size()>kMaxField)
        throw std::length_error("outbox key/value must be within 1 MiB and key cannot be empty");
    if(operation!=Operation::Put&&operation!=Operation::Delete)
        throw std::invalid_argument("unknown outbox operation");
    if(operation==Operation::Delete&&!value.empty())
        throw std::invalid_argument("DELETE outbox record cannot contain a value");
    if(last_sequence_==std::numeric_limits<std::uint64_t>::max())
        throw std::overflow_error("outbox sequence exhausted");
    OutboxRecord record{last_sequence_+1,operation,std::string(key),std::string(value)};
    records_.push_back(std::move(record));
    try { persist_log(); }
    catch(...) { records_.pop_back(); append_failed_=true; throw; }
    ++last_sequence_;
    return last_sequence_;
}

void LeaderOutbox::persist_ack(std::uint64_t sequence) {
    std::vector<std::uint8_t> plain{'S','K','A','1'};
    append_u64(plain,sequence);
    std::array<std::uint8_t,8> encoded{};
    for(int i=0;i<8;++i)encoded[i]=static_cast<std::uint8_t>(sequence>>(56-8*i));
    append_u32(plain,crc32(encoded.data(),encoded.size()));
    std::vector<std::uint8_t> stored=plain;
    if(storage_keyring_.enabled){
        if(ack_generation_==std::numeric_limits<std::uint64_t>::max())
            throw std::overflow_error("outbox acknowledgement generation exhausted");
        stored=detail::encrypt_storage_file_keyed(storage_keyring_.keys.at(storage_keyring_.active_id),
            storage_keyring_.active_id,ack_generation_+1,kAckEncryptedMagic,
            "ShardKV leader outbox acknowledgement encryption v1",plain);
    }
    detail::atomic_replace_storage_file(ack_path_,stored);
    if(storage_keyring_.enabled)++ack_generation_;
    acknowledged_sequence_=sequence;
}

std::size_t LeaderOutbox::compact() {
    std::lock_guard lock(mutex_);
    if(append_failed_)
        throw std::runtime_error("leader outbox requires restart after a previous write failure");
    if(acknowledged_sequence_<=base_sequence_)return 0;
    const auto new_base=acknowledged_sequence_;
    const auto first_retained=std::find_if(records_.begin(),records_.end(),
        [new_base](const OutboxRecord& record){return record.sequence>new_base;});
    const auto removed=static_cast<std::size_t>(std::distance(records_.begin(),first_retained));
    const auto old_records=records_;
    const auto old_base=base_sequence_;
    records_.erase(records_.begin(),first_retained);
    base_sequence_=new_base;
    try { persist_log(); }
    catch(...) { records_=old_records;base_sequence_=old_base;append_failed_=true;throw; }
    return removed;
}
void LeaderOutbox::persist_log() {
    auto plain=encode_outbox(base_sequence_,records_);
    std::vector<std::uint8_t> stored=plain;
    if(storage_keyring_.enabled){
        if(outbox_generation_==std::numeric_limits<std::uint64_t>::max())
            throw std::overflow_error("outbox encryption generation exhausted");
        stored=detail::encrypt_storage_file_keyed(storage_keyring_.keys.at(storage_keyring_.active_id),
            storage_keyring_.active_id,outbox_generation_+1,kOutboxEncryptedMagic,
            "ShardKV leader outbox encryption v1",plain);
    }
    detail::atomic_replace_storage_file(path_,stored);
    if(storage_keyring_.enabled)++outbox_generation_;
}

void LeaderOutbox::recover() {
    if(std::filesystem::exists(path_)) {
        auto bytes=read_bounded_file(path_,kMaxOutboxBytes+
            detail::kEncryptedFileHeaderSize+detail::kEncryptedFileTagSize+80);
        const bool encrypted=bytes.size()>=kOutboxEncryptedMagic.size()&&
            std::equal(kOutboxEncryptedMagic.begin(),kOutboxEncryptedMagic.end(),bytes.begin());
        if(encrypted){
            if(!storage_keyring_.enabled)
                throw std::runtime_error("encrypted leader outbox requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE");
            auto opened=detail::decrypt_and_rotate_storage_file(path_,storage_keyring_,
                kOutboxEncryptedMagic,kOutboxEncryptedMagic,
                "ShardKV leader outbox encryption v1",bytes,kMaxOutboxBytes);
            bytes=std::move(opened.plaintext);outbox_generation_=opened.generation;
        }else if(storage_keyring_.enabled){
            throw std::runtime_error("plaintext leader outbox refused while storage encryption is enabled; perform explicit offline migration");
        }
        std::string raw(bytes.begin(),bytes.end());
        std::istringstream in(raw,std::ios::binary);
        auto repair_tail=[&](std::streampos position){
            if(encrypted)throw std::runtime_error("authenticated outbox contains an incomplete record");
            const int fd=::open(path_.c_str(),O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
            if(fd<0)throw std::system_error(errno,std::generic_category(),"open plaintext outbox for torn-tail repair");
            if(::ftruncate(fd,static_cast<off_t>(position))<0){
                const int saved=errno;::close(fd);
                throw std::system_error(saved,std::generic_category(),"truncate plaintext outbox tail");
            }
            const int sync_result=::fsync(fd);const int sync_error=errno;
            const int close_result=::close(fd);const int close_error=errno;
            if(sync_result<0)throw std::system_error(sync_error,std::generic_category(),"fsync repaired plaintext outbox");
            if(close_result<0)throw std::system_error(close_error,std::generic_category(),"close repaired plaintext outbox");
            sync_directory(path_);
        };
        std::array<char,4> file_magic{};
        in.read(file_magic.data(),4);
        if(in.gcount()==4 && file_magic==kCompactedMagic) {
            std::array<unsigned char,8> base_bytes{};
            std::uint32_t base_checksum=0;
            in.read(reinterpret_cast<char*>(base_bytes.data()),8);
            if(!in||!get32(in,base_checksum)||
               crc32(base_bytes.data(),base_bytes.size())!=base_checksum)
                throw std::runtime_error("invalid compacted outbox header");
            base_sequence_=decode_u64(base_bytes);
            last_sequence_=base_sequence_;
        } else {
            in.clear();in.seekg(0);
            if(!in)throw std::runtime_error("cannot rewind leader outbox");
        }
        while(true) {
            const auto record_start=in.tellg();
            if(in.peek()==EOF)break;
            std::array<char,4> magic{};
            in.read(magic.data(),4);
            if(in.gcount()!=4){repair_tail(record_start);break;}
            if(magic!=kMagic)throw std::runtime_error("invalid leader outbox magic");
            std::uint32_t length=0;
            if(!get32(in,length)){repair_tail(record_start);break;}
            if(length<17||length>2U*kMaxField+17U)
                throw std::runtime_error("invalid leader outbox record length");
            std::vector<std::uint8_t> body(length);
            in.read(reinterpret_cast<char*>(body.data()),static_cast<std::streamsize>(body.size()));
            if(static_cast<std::size_t>(in.gcount())!=body.size()){repair_tail(record_start);break;}
            std::uint32_t checksum=0;
            if(!get32(in,checksum)){repair_tail(record_start);break;}
            if(crc32(body.data(),body.size())!=checksum)
                throw std::runtime_error("leader outbox checksum mismatch");
            std::uint64_t seq=0;for(int i=0;i<8;++i)seq=(seq<<8U)|body[i];
            const auto op=static_cast<Operation>(body[8]);
            std::uint32_t key_size=0,value_size=0;
            for(int i=9;i<13;++i)key_size=(key_size<<8U)|body[i];
            for(int i=13;i<17;++i)value_size=(value_size<<8U)|body[i];
            if(key_size==0||key_size>kMaxField||value_size>kMaxField||
               static_cast<std::uint64_t>(17)+key_size+value_size!=body.size()||
               (op!=Operation::Put&&op!=Operation::Delete)||(op==Operation::Delete&&value_size!=0)||
               seq!=last_sequence_+1)
                throw std::runtime_error("invalid or non-contiguous leader outbox record");
            const auto* p=reinterpret_cast<const char*>(body.data()+17);
            records_.push_back({seq,op,std::string(p,key_size),std::string(p+key_size,value_size)});
            last_sequence_=seq;
        }
    }
    if(std::filesystem::exists(ack_path_)) {
        auto bytes=read_bounded_file(ack_path_,4096+detail::kEncryptedFileHeaderSize+
            detail::kEncryptedFileTagSize+80);
        const bool encrypted=bytes.size()>=kAckEncryptedMagic.size()&&
            std::equal(kAckEncryptedMagic.begin(),kAckEncryptedMagic.end(),bytes.begin());
        if(encrypted){
            if(!storage_keyring_.enabled)
                throw std::runtime_error("encrypted outbox acknowledgement requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE");
            auto opened=detail::decrypt_and_rotate_storage_file(ack_path_,storage_keyring_,
                kAckEncryptedMagic,kAckEncryptedMagic,
                "ShardKV leader outbox acknowledgement encryption v1",bytes,64);
            bytes=std::move(opened.plaintext);ack_generation_=opened.generation;
        }else if(storage_keyring_.enabled){
            throw std::runtime_error("plaintext outbox acknowledgement refused while storage encryption is enabled; perform explicit offline migration");
        }
        std::string raw(bytes.begin(),bytes.end());
        std::istringstream in(raw,std::ios::binary);
        std::array<char,4> magic{};std::array<unsigned char,8> seq_bytes{};std::uint32_t checksum=0;
        in.read(magic.data(),4);
        in.read(reinterpret_cast<char*>(seq_bytes.data()),8);
        if(!in||magic!=std::array<char,4>{'S','K','A','1'}||!get32(in,checksum))
            throw std::runtime_error("invalid outbox acknowledgement checkpoint");
        if(in.peek()!=EOF)throw std::runtime_error("outbox acknowledgement checkpoint has trailing data");
        if(crc32(seq_bytes.data(),seq_bytes.size())!=checksum)
            throw std::runtime_error("outbox acknowledgement checksum mismatch");
        acknowledged_sequence_=decode_u64(seq_bytes);
        if(acknowledged_sequence_>last_sequence_)
            throw std::runtime_error("outbox acknowledgement is ahead of its log");
    }
    if(acknowledged_sequence_<base_sequence_)
        throw std::runtime_error("outbox acknowledgement is behind its compacted log base");
}

std::size_t LeaderOutbox::replicate_pending(const Endpoint& endpoint,unsigned retries) {
    std::lock_guard lock(mutex_);
    if(append_failed_) throw std::runtime_error("leader outbox requires restart after a previous write failure");
    std::size_t delivered=0;
    for(const auto& record:records_) {
        if(record.sequence<=acknowledged_sequence_) continue;
        const auto reply=send_record(endpoint,record.sequence,record.operation,record.key,record.value,retries);
        if(reply.result==ApplyResult::Gap)
            throw std::runtime_error("follower rejected a sequence gap; outbox delivery paused");
        if(reply.result==ApplyResult::Conflict)
            throw std::runtime_error("follower has conflicting data for an already-used sequence");
        if(reply.last_sequence<record.sequence)
            throw std::runtime_error("follower acknowledgement is behind the delivered record");
        persist_ack(record.sequence);
        ++delivered;
    }
    return delivered;
}

std::uint64_t LeaderOutbox::last_sequence() const {std::lock_guard lock(mutex_);return last_sequence_;}
std::uint64_t LeaderOutbox::acknowledged_sequence() const {std::lock_guard lock(mutex_);return acknowledged_sequence_;}
std::size_t LeaderOutbox::pending_count() const {std::lock_guard lock(mutex_);return static_cast<std::size_t>(last_sequence_-acknowledged_sequence_);}
std::vector<OutboxRecord> LeaderOutbox::records() const {std::lock_guard lock(mutex_);return records_;}
} // namespace shardkv::replication
