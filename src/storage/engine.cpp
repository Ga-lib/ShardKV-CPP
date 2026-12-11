#include "shardkv/storage/engine.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <fstream>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <sys/stat.h>
#include <cstdlib>
#include <vector>

namespace shardkv {
namespace {
constexpr std::uint32_t kMaxField = 16U * 1024U * 1024U;
constexpr std::uint64_t kMaxSnapshotBytes = 512ULL * 1024ULL * 1024ULL;
constexpr std::uint64_t kMaxWalBytes = 1024ULL * 1024ULL * 1024ULL;
constexpr std::array<char,4> kSnapshotMagic{'S','K','S','1'};
constexpr std::array<unsigned char,8> kEncryptedSnapshotMagicV2{'S','K','V','S','N','P','2',0};
constexpr std::array<std::uint8_t,8> kEncryptedSnapshotMagicV3{'S','K','V','S','N','P','3',0};
constexpr std::string_view kEngineSnapshotContextV3="ShardKV Engine snapshot v3";
constexpr std::size_t kSnapshotNonceSize=12;
constexpr std::size_t kSnapshotTagSize=16;

constexpr std::array<unsigned char,8> kWalMagic{'S','K','V','W','A','L','2',0};
constexpr std::size_t kWalNonceSize=16;
constexpr std::size_t kWalTagSize=16;
constexpr std::size_t kWalHeaderSize=8+16+16;
constexpr std::size_t kWalFrameHeaderSize=4+8+kWalNonceSize+16;
constexpr std::size_t kWalFrameOverhead=kWalFrameHeaderSize+kWalTagSize;
constexpr std::uint32_t kMaxWalRecord=2U*kMaxField+16U;
void append_u64(std::vector<std::uint8_t>& out,std::uint64_t value);
bool write_all(int fd,const std::uint8_t* data,std::size_t size);
void sync_directory(const std::filesystem::path& directory);

std::array<unsigned char,32> derive_wal_header_mac_key(
    const std::array<unsigned char,32>& key) {
    static constexpr char context[]="ShardKV WAL frame header authentication v1";
    std::array<unsigned char,32> derived{};
    unsigned int size=0;
    if(!HMAC(EVP_sha256(),key.data(),static_cast<int>(key.size()),
             reinterpret_cast<const unsigned char*>(context),sizeof(context)-1,
             derived.data(),&size)||size!=derived.size())
        throw std::runtime_error("WAL header MAC key derivation failed");
    return derived;
}
std::array<unsigned char,16> wal_frame_header_mac(
    const std::array<unsigned char,32>& key,const std::array<unsigned char,16>& generation,
    const std::uint8_t* frame) {
    std::array<unsigned char,52> material{};
    std::copy(kWalMagic.begin(),kWalMagic.end(),material.begin());
    std::copy(generation.begin(),generation.end(),material.begin()+8);
    std::copy(frame,frame+28,material.begin()+24);
    auto mac_key=derive_wal_header_mac_key(key);
    std::array<unsigned char,EVP_MAX_MD_SIZE> digest{};
    unsigned int size=0;
    const auto* result=HMAC(EVP_sha256(),mac_key.data(),static_cast<int>(mac_key.size()),
                            material.data(),material.size(),digest.data(),&size);
    OPENSSL_cleanse(mac_key.data(),mac_key.size());
    if(!result||size<16) throw std::runtime_error("WAL frame header MAC calculation failed");
    std::array<unsigned char,16> tag{};
    std::copy(digest.begin(),digest.begin()+16,tag.begin());
    OPENSSL_cleanse(digest.data(),digest.size());
    return tag;
}
void verify_wal_frame_header(const std::array<unsigned char,32>& key,
                             const std::array<unsigned char,16>& generation,
                             const std::uint8_t* frame) {
    const auto expected=wal_frame_header_mac(key,generation,frame);
    if(CRYPTO_memcmp(expected.data(),frame+28,expected.size())!=0)
        throw std::runtime_error("encrypted WAL frame header authentication failed");
}


std::array<unsigned char,kWalHeaderSize> make_encrypted_wal_header(
    const std::array<unsigned char,32>& key) {
    std::array<unsigned char,kWalHeaderSize> header{};
    std::copy(kWalMagic.begin(),kWalMagic.end(),header.begin());
    auto* nonce=header.data()+kWalMagic.size();
    if(RAND_bytes(nonce,static_cast<int>(kWalNonceSize))!=1) throw std::runtime_error("secure WAL header nonce generation failed");
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw) throw std::runtime_error("WAL header authentication context allocation failed");
    struct Guard { EVP_CIPHER_CTX* p; ~Guard(){EVP_CIPHER_CTX_free(p);} } guard{raw};
    int produced=0;unsigned char dummy{};
    if(EVP_EncryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kWalNonceSize),nullptr)!=1||
       EVP_EncryptInit_ex(raw,nullptr,nullptr,key.data(),nonce)!=1||
       EVP_EncryptUpdate(raw,nullptr,&produced,kWalMagic.data(),static_cast<int>(kWalMagic.size()))!=1||
       EVP_EncryptFinal_ex(raw,&dummy,&produced)!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_GET_TAG,16,header.data()+8+kWalNonceSize)!=1)
        throw std::runtime_error("WAL header authentication failed");
    return header;
}
std::array<unsigned char,16> verify_encrypted_wal_header(
    const std::array<unsigned char,32>& key,const std::uint8_t* header) {
    if(!std::equal(kWalMagic.begin(),kWalMagic.end(),header))
        throw std::runtime_error("invalid encrypted WAL magic");
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw) throw std::runtime_error("WAL header verification context allocation failed");
    struct Guard { EVP_CIPHER_CTX* p; ~Guard(){EVP_CIPHER_CTX_free(p);} } guard{raw};
    int produced=0;unsigned char dummy{};
    if(EVP_DecryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kWalNonceSize),nullptr)!=1||
       EVP_DecryptInit_ex(raw,nullptr,nullptr,key.data(),header+8)!=1||
       EVP_DecryptUpdate(raw,nullptr,&produced,kWalMagic.data(),static_cast<int>(kWalMagic.size()))!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_TAG,16,const_cast<unsigned char*>(header+8+kWalNonceSize))!=1||
       EVP_DecryptFinal_ex(raw,&dummy,&produced)!=1)
        throw std::runtime_error("encrypted WAL header authentication failed; key incorrect or header corrupted");
    std::array<unsigned char,16> generation{};
    std::copy(header+8,header+24,generation.begin());
    return generation;
}
std::array<unsigned char,16> initialize_encrypted_wal(
    const std::filesystem::path& path,const std::array<unsigned char,32>& key) {
    const auto header=make_encrypted_wal_header(key);
    const int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"create encrypted WAL");
    if(::fchmod(fd,S_IRUSR|S_IWUSR)<0) { const int saved=errno;::close(fd);throw std::system_error(saved,std::generic_category(),"restrict encrypted WAL permissions"); }
    const bool written=write_all(fd,header.data(),header.size());
    const int sync_result=written?::fsync(fd):-1;
    const int saved=errno;
    const int close_result=::close(fd);
    if(!written||sync_result<0||close_result<0) {
        const int error=saved?saved:EIO;
        throw std::system_error(error,std::generic_category(),"initialize encrypted WAL");
    }
    sync_directory(path.parent_path());
    std::array<unsigned char,16> generation{};
    std::copy(header.begin()+8,header.begin()+24,generation.begin());
    return generation;
}
std::vector<std::uint8_t> encrypt_wal_record(
    const std::array<unsigned char,32>& key,const std::array<unsigned char,16>& generation,
    std::uint64_t sequence,
    const std::vector<std::uint8_t>& plain) {
    if(plain.empty()||plain.size()>kMaxWalRecord)
        throw std::length_error("WAL record exceeds encrypted frame limit");
    const auto length=static_cast<std::uint32_t>(plain.size());
    std::array<unsigned char,4> length_bytes{
        static_cast<unsigned char>(length>>24U),static_cast<unsigned char>(length>>16U),
        static_cast<unsigned char>(length>>8U),static_cast<unsigned char>(length)};
    std::array<unsigned char,kWalNonceSize> nonce{};
    if(RAND_bytes(nonce.data(),static_cast<int>(nonce.size()))!=1)
        throw std::runtime_error("secure WAL nonce generation failed");
    std::vector<std::uint8_t> frame;
    frame.reserve(kWalFrameOverhead+plain.size());
    frame.insert(frame.end(),length_bytes.begin(),length_bytes.end());
    append_u64(frame,sequence);
    frame.insert(frame.end(),nonce.begin(),nonce.end());
    const auto header_mac=wal_frame_header_mac(key,generation,frame.data());
    frame.insert(frame.end(),header_mac.begin(),header_mac.end());
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw) throw std::runtime_error("WAL AES-GCM context allocation failed");
    struct Guard { EVP_CIPHER_CTX* p; ~Guard(){EVP_CIPHER_CTX_free(p);} } guard{raw};
    int produced=0;
    if(EVP_EncryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(nonce.size()),nullptr)!=1||
       EVP_EncryptInit_ex(raw,nullptr,nullptr,key.data(),nonce.data())!=1)
        throw std::runtime_error("WAL AES-GCM initialization failed");
    std::array<unsigned char,52> aad{};
    std::copy(kWalMagic.begin(),kWalMagic.end(),aad.begin());
    std::copy(generation.begin(),generation.end(),aad.begin()+8);
    std::copy(frame.begin(),frame.begin()+28,aad.begin()+24);
    if(EVP_EncryptUpdate(raw,nullptr,&produced,aad.data(),static_cast<int>(aad.size()))!=1)
        throw std::runtime_error("WAL AES-GCM AAD setup failed");
    const auto cipher_offset=frame.size();
    frame.resize(cipher_offset+plain.size()+kWalTagSize);
    int cipher_size=0;
    if(EVP_EncryptUpdate(raw,frame.data()+cipher_offset,&cipher_size,
                         plain.data(),static_cast<int>(plain.size()))!=1)
        throw std::runtime_error("WAL AES-GCM encryption failed");
    int final_size=0;
    if(EVP_EncryptFinal_ex(raw,frame.data()+cipher_offset+cipher_size,&final_size)!=1||
       cipher_size+final_size!=static_cast<int>(plain.size()))
        throw std::runtime_error("WAL AES-GCM finalization failed");
    if(EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_GET_TAG,static_cast<int>(kWalTagSize),
                           frame.data()+cipher_offset+plain.size())!=1)
        throw std::runtime_error("WAL AES-GCM tag extraction failed");
    return frame;
}
std::vector<std::uint8_t> decrypt_wal_record(
    const std::array<unsigned char,32>& key,const std::array<unsigned char,16>& generation,
    const std::uint8_t* frame,std::size_t frame_size,std::uint64_t sequence) {
    if(frame_size<kWalFrameOverhead) throw std::runtime_error("truncated encrypted WAL frame");
    const std::uint32_t length=(static_cast<std::uint32_t>(frame[0])<<24U)|
        (static_cast<std::uint32_t>(frame[1])<<16U)|
        (static_cast<std::uint32_t>(frame[2])<<8U)|frame[3];
    if(length==0||length>kMaxWalRecord||frame_size!=kWalFrameOverhead+length)
        throw std::runtime_error("invalid encrypted WAL frame length");
    std::uint64_t encoded_sequence=0;
    for(std::size_t i=0;i<8;++i) encoded_sequence=(encoded_sequence<<8U)|frame[4+i];
    if(encoded_sequence!=sequence)
        throw std::runtime_error("encrypted WAL frame sequence mismatch");
    verify_wal_frame_header(key,generation,frame);
    const auto* nonce=frame+12;
    const auto* cipher=frame+kWalFrameHeaderSize;
    const auto* tag=cipher+length;
    std::array<unsigned char,52> aad{};
    std::copy(kWalMagic.begin(),kWalMagic.end(),aad.begin());
    std::copy(generation.begin(),generation.end(),aad.begin()+8);
    std::copy(frame,frame+28,aad.begin()+24);
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw) throw std::runtime_error("WAL AES-GCM context allocation failed");
    struct Guard { EVP_CIPHER_CTX* p; ~Guard(){EVP_CIPHER_CTX_free(p);} } guard{raw};
    int produced=0;
    if(EVP_DecryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kWalNonceSize),nullptr)!=1||
       EVP_DecryptInit_ex(raw,nullptr,nullptr,key.data(),nonce)!=1||
       EVP_DecryptUpdate(raw,nullptr,&produced,aad.data(),static_cast<int>(aad.size()))!=1)
        throw std::runtime_error("WAL AES-GCM initialization failed");
    std::vector<std::uint8_t> plain(length);
    int plain_size=0;
    if(EVP_DecryptUpdate(raw,plain.data(),&plain_size,cipher,static_cast<int>(length))!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_TAG,static_cast<int>(kWalTagSize),
                           const_cast<unsigned char*>(tag))!=1)
        throw std::runtime_error("WAL AES-GCM decryption setup failed");
    int final_size=0;
    if(EVP_DecryptFinal_ex(raw,plain.data()+plain_size,&final_size)!=1||
       plain_size+final_size!=static_cast<int>(length))
        throw std::runtime_error("encrypted WAL authentication failed; refusing recovery");
    return plain;
}

std::vector<std::uint8_t> decrypt_snapshot(
    const std::array<unsigned char,32>& key,const std::vector<std::uint8_t>& envelope) {
    constexpr std::size_t overhead=kEncryptedSnapshotMagicV2.size()+kSnapshotNonceSize+kSnapshotTagSize;
    if(envelope.size()<overhead||
       !std::equal(kEncryptedSnapshotMagicV2.begin(),kEncryptedSnapshotMagicV2.end(),envelope.begin()))
        throw std::runtime_error("invalid encrypted snapshot envelope");
    const auto cipher_size=envelope.size()-overhead;
    if(cipher_size<16||cipher_size>static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::length_error("encrypted snapshot size is outside the AES-GCM envelope limits");
    const auto* nonce=envelope.data()+kEncryptedSnapshotMagicV2.size();
    const auto* cipher=nonce+kSnapshotNonceSize;
    const auto* tag=cipher+cipher_size;
    std::vector<std::uint8_t> plain(cipher_size);
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw) throw std::runtime_error("snapshot AES-GCM context allocation failed");
    struct Guard { EVP_CIPHER_CTX* p; ~Guard(){EVP_CIPHER_CTX_free(p);} } guard{raw};
    int produced=0,final_size=0;
    if(EVP_DecryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kSnapshotNonceSize),nullptr)!=1||
       EVP_DecryptInit_ex(raw,nullptr,nullptr,key.data(),nonce)!=1||
       EVP_DecryptUpdate(raw,nullptr,&produced,kEncryptedSnapshotMagicV2.data(),
                         static_cast<int>(kEncryptedSnapshotMagicV2.size()))!=1||
       EVP_DecryptUpdate(raw,plain.data(),&produced,cipher,static_cast<int>(cipher_size))!=1||
       EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_TAG,static_cast<int>(kSnapshotTagSize),
                           const_cast<unsigned char*>(tag))!=1||
       EVP_DecryptFinal_ex(raw,plain.data()+produced,&final_size)!=1||
       static_cast<std::size_t>(produced+final_size)!=cipher_size) {
        if(!plain.empty()) OPENSSL_cleanse(plain.data(),plain.size());
        throw std::runtime_error("encrypted snapshot authentication failed; key incorrect or snapshot corrupted");
    }
    return plain;
}

void truncate_wal_tail(const std::filesystem::path& path,std::uint64_t offset) {
    const int fd=::open(path.c_str(),O_WRONLY|O_CLOEXEC);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open encrypted WAL for tail repair");
    if(::ftruncate(fd,static_cast<off_t>(offset))<0) {
        const int saved=errno;::close(fd);
        throw std::system_error(saved,std::generic_category(),"truncate incomplete encrypted WAL tail");
    }
    const int sync_result=::fsync(fd);const int saved=errno;const int close_result=::close(fd);
    if(sync_result<0||close_result<0)
        throw std::system_error(saved?saved:EIO,std::generic_category(),"fsync repaired encrypted WAL");
}


void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift=24; shift>=0; shift-=8)
        out.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
}
void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift=56; shift>=0; shift-=8)
        out.push_back(static_cast<std::uint8_t>((value>>shift)&0xffU));
}
std::uint32_t crc32(const std::uint8_t* data,std::size_t size) {
    std::uint32_t crc=0xffffffffU;
    for(std::size_t i=0;i<size;++i) {
        crc^=data[i];
        for(int bit=0;bit<8;++bit)
            crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));
    }
    return ~crc;
}
void append_field(std::vector<std::uint8_t>& out,std::string_view value) {
    if(value.size()>kMaxField) throw std::length_error("field too large");
    append_u32(out,static_cast<std::uint32_t>(value.size()));
    out.insert(out.end(),value.begin(),value.end());
}
bool read_u32(const std::vector<std::uint8_t>& bytes,std::size_t& offset,std::uint32_t& value) {
    if(offset+4>bytes.size()) return false;
    value=0;
    for(int i=0;i<4;++i)value=(value<<8U)|bytes[offset++];
    return true;
}
bool read_field(const std::vector<std::uint8_t>& bytes,std::size_t& offset,std::size_t limit,std::string& value) {
    std::uint32_t size=0;
    if(!read_u32(bytes,offset,size)||size>kMaxField||offset+size>limit)return false;
    value.assign(reinterpret_cast<const char*>(bytes.data()+offset),size);
    offset+=size;
    return true;
}
bool read_legacy_field(std::istream& in,std::string& value) {
    std::uint32_t size=0;
    for(int i=0;i<4;++i) {
        const int ch=in.get();
        if(ch==EOF)return false;
        size=(size<<8U)|static_cast<unsigned char>(ch);
    }
    if(size>kMaxField)return false;
    value.resize(size);
    in.read(value.data(),static_cast<std::streamsize>(size));
    return static_cast<std::uint32_t>(in.gcount())==size;
}
bool write_all(int fd,const std::uint8_t* data,std::size_t size) {
    std::size_t done=0;
    while(done<size) {
        const auto n=::write(fd,data+done,size-done);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return false;
        done+=static_cast<std::size_t>(n);
    }
    return true;
}
void sync_directory(const std::filesystem::path& directory) {
    const int fd=::open(directory.c_str(),O_RDONLY|O_DIRECTORY);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open directory for fsync");
    const int result=::fsync(fd);
    const int saved=errno;
    ::close(fd);
    if(result<0) throw std::system_error(saved,std::generic_category(),"fsync directory");
}
void atomic_write(const std::filesystem::path& path,const std::vector<std::uint8_t>& bytes,mode_t mode=0644) {
    const auto temp=path.string()+".tmp";
    const int fd=::open(temp.c_str(),O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,mode);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open temporary file");
    if(::fchmod(fd,mode)<0) { const int saved=errno;::close(fd);throw std::system_error(saved,std::generic_category(),"restrict temporary file permissions"); }
    const bool written=write_all(fd,bytes.data(),bytes.size());
    const int write_error=errno;
    const int sync_result=written?::fsync(fd):-1;
    const int sync_error=errno;
    int close_result=::close(fd);
    int close_error=errno;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    if(const char* fail=std::getenv("SHARDKV_TEST_ENGINE_ATOMIC_WRITE_CLOSE");fail&&*fail=='1') {
        close_result=-1;
        close_error=EIO;
    }
#endif
    if(!written||sync_result<0||close_result<0) {
        std::filesystem::remove(temp);
        const int error=!written?write_error:(sync_result<0?sync_error:close_error);
        throw std::system_error(error?error:EIO,std::generic_category(),
                                "write/fsync/close temporary file");
    }
    if(::rename(temp.c_str(),path.c_str())<0) {
        const int rename_error=errno;
        std::filesystem::remove(temp);
        throw std::system_error(rename_error,std::generic_category(),"atomic rename");
    }
    sync_directory(path.parent_path());
}
std::string read_wal_key_id(const std::filesystem::path& path) {
    const int fd=::open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0) {
        if(errno==ENOENT) return {};
        throw std::system_error(errno,std::generic_category(),"open Engine WAL key-ID sidecar");
    }
    struct Guard { int fd; ~Guard(){if(fd>=0)::close(fd);} } guard{fd};
    struct stat st{};
    if(::fstat(fd,&st)<0) throw std::system_error(errno,std::generic_category(),"stat Engine WAL key-ID sidecar");
    if(!S_ISREG(st.st_mode)||st.st_size<=0||st.st_size>64)
        throw std::runtime_error("Engine WAL key-ID sidecar must be a regular file of 1 to 64 bytes");
    std::string id(static_cast<std::size_t>(st.st_size),'\0');
    std::size_t offset=0;
    while(offset<id.size()) {
        const auto n=::read(fd,id.data()+offset,id.size()-offset);
        if(n<0&&errno==EINTR) continue;
        if(n<=0) throw std::runtime_error("cannot read complete Engine WAL key-ID sidecar");
        offset+=static_cast<std::size_t>(n);
    }
    if(!replication::detail::valid_storage_key_id(id))
        throw std::runtime_error("Engine WAL key-ID sidecar contains an invalid key ID");
    return id;
}
void persist_wal_key_id(const std::filesystem::path& path,const std::string& key_id) {
    if(key_id.empty()||key_id.size()>64)
        throw std::invalid_argument("invalid Engine WAL key ID");
    std::vector<std::uint8_t> bytes(key_id.begin(),key_id.end());
    atomic_write(path,bytes,S_IRUSR|S_IWUSR);
}
void truncate_file(const std::filesystem::path& path) {
    const int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_TRUNC,0644);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open WAL for truncation");
    const int result=::fsync(fd);
    const int saved=errno;
    ::close(fd);
    if(result<0) throw std::system_error(saved,std::generic_category(),"fsync truncated WAL");
}
} // namespace

Engine::Engine(std::filesystem::path directory)
    : directory_(std::move(directory)),
      wal_path_(directory_/"wal.log"),
      snapshot_path_(directory_/"snapshot.sst"),
      wal_key_id_path_(wal_path_.string()+".keyid") {
    auto keyring=replication::detail::load_storage_keyring();
    wal_encryption_enabled_=keyring.enabled;
    if(wal_encryption_enabled_) {
        wal_keys_=keyring.keys;
        active_wal_key_id_=keyring.active_id;
        wal_key_=wal_keys_.at(active_wal_key_id_);
        for(auto& entry:keyring.keys) OPENSSL_cleanse(entry.second.data(),entry.second.size());
    }
    std::filesystem::create_directories(directory_);
    const auto lock_path = directory_ / ".shardkv.lock";
    directory_lock_fd_ = ::open(lock_path.c_str(), O_RDWR | O_CREAT, 0644);
    if (directory_lock_fd_ < 0)
        throw std::system_error(errno, std::generic_category(), "open storage directory lock");
    if (::flock(directory_lock_fd_, LOCK_EX | LOCK_NB) < 0) {
        const int saved = errno;
        ::close(directory_lock_fd_);
        directory_lock_fd_ = -1;
        if (saved == EWOULDBLOCK || saved == EAGAIN)
            throw std::runtime_error("storage directory is already open by another process");
        throw std::system_error(saved, std::generic_category(), "lock storage directory");
    }
    try {
        load_snapshot();
        recover();
        if(needs_key_rotation_) {
            wal_key_=wal_keys_.at(active_wal_key_id_);
            flush();
        }
    } catch (...) {
        ::flock(directory_lock_fd_, LOCK_UN);
        ::close(directory_lock_fd_);
        directory_lock_fd_ = -1;
        throw;
    }
}

Engine::~Engine() {
    OPENSSL_cleanse(wal_key_.data(),wal_key_.size());
    for(auto& entry:wal_keys_) OPENSSL_cleanse(entry.second.data(),entry.second.size());
    if (directory_lock_fd_ >= 0) {
        (void)::flock(directory_lock_fd_, LOCK_UN);
        (void)::close(directory_lock_fd_);
    }
}

void Engine::append_wal(Op op,std::string_view key,std::string_view value) {
    if(recovery_required_)
        throw std::runtime_error("engine requires restart to complete snapshot recovery");
    if(key.empty()||key.size()>kMaxField||(op==Op::Put&&value.size()>kMaxField))
        throw std::length_error("WAL key or value exceeds the configured field limit");
    std::vector<std::uint8_t> record;
    record.reserve(1+4+key.size()+(op==Op::Put?4+value.size():0));
    record.push_back(static_cast<std::uint8_t>(op));
    append_field(record,key);
    if(op==Op::Put) append_field(record,value);
    if(wal_encryption_enabled_) {
        if(wal_sequence_==std::numeric_limits<std::uint64_t>::max())
            throw std::overflow_error("encrypted WAL sequence exhausted; flush required");
        const auto next_sequence=wal_sequence_+1;
        const auto encrypted=encrypt_wal_record(wal_key_,wal_generation_,next_sequence,record);
        const int encrypted_fd=::open(wal_path_.c_str(),O_WRONLY|O_APPEND|O_CLOEXEC|O_NOFOLLOW);
        if(encrypted_fd<0) throw std::system_error(errno,std::generic_category(),"open encrypted WAL");
        const bool written=write_all(encrypted_fd,encrypted.data(),encrypted.size());
        const int sync_result=written?::fsync(encrypted_fd):-1;
        const int saved=errno;const int close_result=::close(encrypted_fd);
        if(!written||sync_result<0||close_result<0) {
            recovery_required_=true;
            throw std::system_error(saved?saved:EIO,std::generic_category(),"append/fsync encrypted WAL; restart required");
        }
        wal_sequence_=next_sequence;
        return;
    }
    int fd=::open(wal_path_.c_str(),O_WRONLY|O_APPEND|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,
                  S_IRUSR|S_IWUSR);
    bool created=fd>=0;
    if(fd<0&&errno==EEXIST)
        fd=::open(wal_path_.c_str(),O_WRONLY|O_APPEND|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0) throw std::system_error(errno,std::generic_category(),"open WAL");
    struct stat wal_stat{};
    if(::fstat(fd,&wal_stat)<0) {
        const int saved=errno;(void)::close(fd);
        throw std::system_error(saved,std::generic_category(),"stat WAL file");
    }
    if(!S_ISREG(wal_stat.st_mode)) {
        (void)::close(fd);
        throw std::system_error(EINVAL,std::generic_category(),"WAL path is not a regular file");
    }
    if(::fchmod(fd,S_IRUSR|S_IWUSR)<0) {
        const int saved=errno;(void)::close(fd);
        throw std::system_error(saved,std::generic_category(),"restrict WAL permissions");
    }
    const bool written=write_all(fd,record.data(),record.size());
    const int write_error=errno;
    const int sync_result=written?::fsync(fd):-1;
    const int sync_error=errno;
    const int close_result=::close(fd);
    int close_error=close_result<0?errno:0;
    bool close_failed=close_result<0;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    if(const char* fail=std::getenv("SHARDKV_TEST_ENGINE_WAL_CLOSE");fail&&*fail=='1') {
        close_failed=true;
        close_error=EIO;
    }
#endif
    if(created) {
        try { sync_directory(directory_); }
        catch(...) { recovery_required_=true; throw; }
    }
    if(!written||sync_result<0||close_failed) {
        recovery_required_=true;
        const int saved=!written?write_error:(sync_result<0?sync_error:close_error);
        throw std::system_error(saved?saved:EIO,std::generic_category(),"append/fsync/close WAL; restart required");
    }
}

void Engine::put(std::string key,std::string value) {
    std::lock_guard lock(mutex_);
    append_wal(Op::Put,key,value);
    values_[std::move(key)]=std::move(value);
}

std::optional<std::string> Engine::get(std::string_view key) const {
    std::lock_guard lock(mutex_);
    const auto it=values_.find(key);
    if(it==values_.end())return std::nullopt;
    return it->second;
}

bool Engine::erase(std::string key) {
    std::lock_guard lock(mutex_);
    const bool existed=values_.contains(key);
    append_wal(Op::Delete,key,{});
    values_.erase(key);
    return existed;
}

void Engine::load_snapshot() {
    const int fd=::open(snapshot_path_.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0) {
        if(errno==ENOENT) return;
        throw std::system_error(errno,std::generic_category(),"open snapshot for recovery");
    }
    struct stat st{};
    if(::fstat(fd,&st)<0) {
        const int saved=errno;::close(fd);
        throw std::system_error(saved,std::generic_category(),"stat snapshot for recovery");
    }
    if(!S_ISREG(st.st_mode)||st.st_size<0) {
        ::close(fd);
        throw std::runtime_error("snapshot is not a regular file");
    }
    if(static_cast<std::uint64_t>(st.st_size)>kMaxSnapshotBytes) {
        ::close(fd);
        throw std::length_error("snapshot exceeds configured recovery size limit");
    }
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(st.st_size));
    std::size_t loaded=0;
    while(loaded<bytes.size()) {
        const auto n=::read(fd,bytes.data()+loaded,bytes.size()-loaded);
        if(n<0&&errno==EINTR) continue;
        if(n<=0) {
            const int saved=n<0?errno:EIO;::close(fd);
            throw std::system_error(saved,std::generic_category(),"read snapshot for recovery");
        }
        loaded+=static_cast<std::size_t>(n);
    }
    if(::close(fd)<0)
        throw std::system_error(errno,std::generic_category(),"close snapshot after recovery read");

    const bool encrypted_snapshot_v2=bytes.size()>=kEncryptedSnapshotMagicV2.size()&&
        std::equal(kEncryptedSnapshotMagicV2.begin(),kEncryptedSnapshotMagicV2.end(),bytes.begin());
    const bool encrypted_snapshot_v3=bytes.size()>=kEncryptedSnapshotMagicV3.size()&&
        std::equal(kEncryptedSnapshotMagicV3.begin(),kEncryptedSnapshotMagicV3.end(),bytes.begin());
    if(wal_encryption_enabled_&&!encrypted_snapshot_v2&&!encrypted_snapshot_v3)
        throw std::runtime_error("plaintext snapshot refused while encryption is enabled; perform an explicit offline snapshot migration");
    if((encrypted_snapshot_v2||encrypted_snapshot_v3)&&!wal_encryption_enabled_)
        throw std::runtime_error("encrypted snapshot requires a configured storage keyring");
    if(encrypted_snapshot_v3) {
        replication::detail::StorageKeyring ring;
        ring.keys=wal_keys_;ring.active_id=active_wal_key_id_;ring.enabled=true;
        auto opened=replication::detail::decrypt_storage_file_keyring(
            ring,kEncryptedSnapshotMagicV3,kEngineSnapshotContextV3,bytes,kMaxSnapshotBytes);
        if(opened.key_id!=active_wal_key_id_) needs_key_rotation_=true;
        bytes=std::move(opened.plaintext);
    } else if(encrypted_snapshot_v2) {
        bool decrypted=false;
        std::string last_error="no configured keys";
        for(const auto& [id,key]:wal_keys_) {
            try {
                bytes=decrypt_snapshot(key,bytes);
                if(id!=active_wal_key_id_) needs_key_rotation_=true;
                decrypted=true;
                break;
            } catch(const std::exception& error) { last_error=error.what(); }
        }
        if(!decrypted)
            throw std::runtime_error("legacy encrypted snapshot could not be opened with configured keys: "+last_error);
        needs_key_rotation_=true;
    }

    if(bytes.size()>=4&&std::equal(kSnapshotMagic.begin(),kSnapshotMagic.end(),bytes.begin())) {
        if(bytes.size()<16) throw std::runtime_error("truncated snapshot header");
        const std::size_t payload_end=bytes.size()-4;
        std::size_t crc_offset=payload_end;
        std::uint32_t expected=0;
        if(!read_u32(bytes,crc_offset,expected)||crc32(bytes.data(),payload_end)!=expected)
            throw std::runtime_error("snapshot checksum mismatch");
        std::size_t offset=4;
        snapshot_wal_boundary_=0;
        for(int i=0;i<8;++i)snapshot_wal_boundary_=(snapshot_wal_boundary_<<8U)|bytes[offset++];
        while(offset<payload_end) {
            std::string key,value;
            if(!read_field(bytes,offset,payload_end,key)||!read_field(bytes,offset,payload_end,value))
                throw std::runtime_error("corrupt snapshot record");
            values_[std::move(key)]=std::move(value);
        }
        if(offset!=payload_end) throw std::runtime_error("snapshot has trailing bytes");
        return;
    }

    if(wal_encryption_enabled_)
        throw std::runtime_error("legacy plaintext snapshot refused while encryption is enabled");
    std::size_t offset=0;
    while(offset<bytes.size()) {
        std::string key,value;
        if(!read_field(bytes,offset,bytes.size(),key)||
           !read_field(bytes,offset,bytes.size(),value))
            throw std::runtime_error("corrupt legacy snapshot file");
        values_[std::move(key)]=std::move(value);
    }
    snapshot_wal_boundary_=0;
}

void Engine::write_snapshot(std::uint64_t wal_boundary) {
    std::vector<std::uint8_t> bytes(kSnapshotMagic.begin(),kSnapshotMagic.end());
    append_u64(bytes,wal_boundary);
    for(const auto& [key,value]:values_) {
        append_field(bytes,key);
        append_field(bytes,value);
    }
    append_u32(bytes,crc32(bytes.data(),bytes.size()));
    if(wal_encryption_enabled_) {
        const auto encrypted=replication::detail::encrypt_storage_file_keyed(
            wal_key_,active_wal_key_id_,0,kEncryptedSnapshotMagicV3,kEngineSnapshotContextV3,bytes);
        atomic_write(snapshot_path_,encrypted,S_IRUSR|S_IWUSR);
    } else {
        atomic_write(snapshot_path_,bytes);
    }
    snapshot_wal_boundary_=wal_boundary;
}

void Engine::recover() {
    if(!std::filesystem::exists(wal_path_)) {
        if(snapshot_wal_boundary_>0) write_snapshot(0);
        if(wal_encryption_enabled_) {
            wal_generation_=initialize_encrypted_wal(wal_path_,wal_key_);
            persist_wal_key_id(wal_key_id_path_,active_wal_key_id_);
        }
        return;
    }
    auto wal_size=std::filesystem::file_size(wal_path_);
    if(wal_size>kMaxWalBytes)
        throw std::length_error("WAL exceeds configured recovery size limit");
    if(snapshot_wal_boundary_>wal_size) {
        // A flush may have truncated the WAL before publishing its zero boundary.
        // No new writes are accepted until this repair is durable.
        write_snapshot(0);
    }
    wal_size=std::filesystem::file_size(wal_path_);
    if(wal_size>kMaxWalBytes)
        throw std::length_error("WAL exceeds configured recovery size limit");
    std::ifstream in(wal_path_,std::ios::binary);
    if(!in) throw std::runtime_error("cannot open WAL for recovery");
    std::array<unsigned char,kWalHeaderSize> header{};
    const auto header_bytes=static_cast<std::size_t>(std::min<std::uint64_t>(wal_size,kWalHeaderSize));
    if(header_bytes) in.read(reinterpret_cast<char*>(header.data()),static_cast<std::streamsize>(header_bytes));
    const bool has_magic=header_bytes>=kWalMagic.size()&&
        std::equal(kWalMagic.begin(),kWalMagic.end(),header.begin());
    const bool encrypted=has_magic&&header_bytes==kWalHeaderSize;
    if(has_magic&&!wal_encryption_enabled_)
        throw std::runtime_error("encrypted WAL requires SHARDKV_WAL_KEY_FILE");
    if(wal_encryption_enabled_&&!encrypted) {
        if(wal_size<kWalHeaderSize) {
            in.close();
            const auto prefix=std::min<std::size_t>(header_bytes,kWalMagic.size());
            if(!std::equal(header.begin(),header.begin()+static_cast<std::ptrdiff_t>(prefix),kWalMagic.begin()))
                throw std::runtime_error("unrecognized partial WAL header; refusing destructive repair");
            wal_generation_=initialize_encrypted_wal(wal_path_,wal_key_);
            persist_wal_key_id(wal_key_id_path_,active_wal_key_id_);
            return;
        }
        throw std::runtime_error("plaintext WAL detected while encryption is enabled; perform an explicit offline WAL migration");
    }
    if(encrypted) {
        if(wal_size<kWalHeaderSize) throw std::runtime_error("truncated encrypted WAL header");
        bool header_authenticated=false;
        std::string matched_key_id;
        std::string last_key_error="no configured storage keys";
        std::string preferred_key_id;
        try { preferred_key_id=read_wal_key_id(wal_key_id_path_); }
        catch(const std::exception&) { preferred_key_id.clear(); }
        const auto try_key=[&](const std::string& id,const std::array<unsigned char,32>& key) {
            try {
                wal_generation_=verify_encrypted_wal_header(key,header.data());
                wal_key_=key;
                matched_key_id=id;
                header_authenticated=true;
            } catch(const std::exception& error) { last_key_error=error.what(); }
        };
        if(!preferred_key_id.empty()) {
            const auto preferred=wal_keys_.find(preferred_key_id);
            if(preferred!=wal_keys_.end()) try_key(preferred->first,preferred->second);
        }
        if(!header_authenticated) {
            for(const auto& [id,key]:wal_keys_) {
                if(id==preferred_key_id) continue;
                try_key(id,key);
                if(header_authenticated) break;
            }
        }
        if(!header_authenticated)
            throw std::runtime_error("encrypted WAL could not be authenticated with configured keys: "+last_key_error);
        if(matched_key_id!=active_wal_key_id_) needs_key_rotation_=true;
        persist_wal_key_id(wal_key_id_path_,matched_key_id);
        if(snapshot_wal_boundary_!=0&&snapshot_wal_boundary_<kWalHeaderSize)
            throw std::runtime_error("snapshot WAL boundary points inside encrypted WAL header");
        std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)),{});
        std::uint64_t offset=kWalHeaderSize;
        bool boundary_seen=snapshot_wal_boundary_==0||snapshot_wal_boundary_==kWalHeaderSize;
        while(offset<wal_size) {
            const auto record_start=offset;
            const auto remaining=wal_size-offset;
            if(remaining<4) {
                truncate_wal_tail(wal_path_,record_start);
                break;
            }
            const auto pos=static_cast<std::size_t>(offset-kWalHeaderSize);
            const std::uint32_t length=(static_cast<std::uint32_t>(bytes[pos])<<24U)|
                (static_cast<std::uint32_t>(bytes[pos+1])<<16U)|
                (static_cast<std::uint32_t>(bytes[pos+2])<<8U)|bytes[pos+3];
            if(length==0||length>kMaxWalRecord)
                throw std::runtime_error("invalid encrypted WAL frame length");
            if(remaining<28) {
                truncate_wal_tail(wal_path_,record_start);
                break;
            }
            if(remaining<kWalFrameHeaderSize) {
                truncate_wal_tail(wal_path_,record_start);
                break;
            }
            verify_wal_frame_header(wal_key_,wal_generation_,bytes.data()+pos);
            std::uint64_t sequence=0;
            for(std::size_t i=0;i<8;++i) sequence=(sequence<<8U)|bytes[pos+4+i];
            if(sequence!=wal_sequence_+1)
                throw std::runtime_error("encrypted WAL frame sequence is repeated, missing, or reordered");
            const std::uint64_t frame_size=kWalFrameOverhead+length;
            if(remaining<frame_size) {
                // The authenticated header is complete, but the ciphertext/tag
                // tail is incomplete; this record was never acknowledged.
                truncate_wal_tail(wal_path_,record_start);
                break;
            }
            auto plain=decrypt_wal_record(wal_key_,wal_generation_,bytes.data()+pos,static_cast<std::size_t>(frame_size),sequence);
            wal_sequence_=sequence;
            offset+=frame_size;
            if(snapshot_wal_boundary_==offset) boundary_seen=true;
            if(record_start>=snapshot_wal_boundary_) {
                if(plain.empty()) throw std::runtime_error("empty encrypted WAL record");
                std::size_t p=1;
                std::string key,value;
                const auto op=static_cast<Op>(plain[0]);
                auto read_plain_field=[&](std::string& out) {
                    std::uint32_t n=0;
                    if(p+4>plain.size()) return false;
                    for(int i=0;i<4;++i)n=(n<<8U)|plain[p++];
                    if(n>kMaxField||p+n>plain.size()) return false;
                    out.assign(reinterpret_cast<const char*>(plain.data()+p),n);
                    p+=n;return true;
                };
                if(!read_plain_field(key)) throw std::runtime_error("corrupt authenticated WAL record");
                if(op==Op::Put) {
                    if(!read_plain_field(value)) throw std::runtime_error("corrupt authenticated WAL value");
                    values_[std::move(key)]=std::move(value);
                } else if(op==Op::Delete) values_.erase(key);
                else throw std::runtime_error("unknown authenticated WAL operation");
                if(p!=plain.size()) throw std::runtime_error("authenticated WAL record has trailing bytes");
            }
            if(offset>snapshot_wal_boundary_&&snapshot_wal_boundary_!=0&&!boundary_seen)
                throw std::runtime_error("snapshot WAL boundary is not an encrypted frame boundary");
        }
        if(snapshot_wal_boundary_>0&&snapshot_wal_boundary_>kWalHeaderSize&&!boundary_seen)
            throw std::runtime_error("snapshot WAL boundary does not match an encrypted frame boundary");
        return;
    }

    // Legacy plaintext WAL reader. It remains available only when encryption
    // is not configured; encrypted mode never silently falls back to plaintext.
    in.clear();
    in.seekg(static_cast<std::streamoff>(snapshot_wal_boundary_));
    if(!in) throw std::runtime_error("cannot seek to plaintext WAL recovery boundary");
    while(in.peek()!=EOF) {
        const auto record_start=in.tellg();
        const int raw_op=in.get();
        if(raw_op==EOF)break;
        if(raw_op!=static_cast<int>(Op::Put)&&raw_op!=static_cast<int>(Op::Delete))
            throw std::runtime_error("unknown WAL operation or encrypted WAL opened without its key");
        std::string key,value;
        if(!read_legacy_field(in,key)) {
            in.close();truncate_wal_tail(wal_path_,static_cast<std::uint64_t>(record_start));break;
        }
        const auto op=static_cast<Op>(static_cast<unsigned char>(raw_op));
        if(op==Op::Put) {
            if(!read_legacy_field(in,value)) {
                in.close();truncate_wal_tail(wal_path_,static_cast<std::uint64_t>(record_start));break;
            }
            values_[std::move(key)]=std::move(value);
        } else if(op==Op::Delete) values_.erase(key);
        else throw std::runtime_error("unknown WAL operation");
    }
}

std::vector<std::pair<std::string,std::string>> Engine::scan() const {
    std::lock_guard lock(mutex_);
    return {values_.begin(),values_.end()};
}

EngineStats Engine::stats() const {
    std::lock_guard lock(mutex_);
    std::error_code error;
    const auto bytes=std::filesystem::file_size(wal_path_,error);
    return EngineStats{
        static_cast<std::uint64_t>(values_.size()),
        error?0:static_cast<std::uint64_t>(bytes),
        snapshot_wal_boundary_,
        wal_encryption_enabled_
    };
}

void Engine::flush() {
    std::lock_guard lock(mutex_);
    flush_locked();
}

void Engine::flush_locked() {
    if(recovery_required_)
        throw std::runtime_error("engine requires restart to complete snapshot recovery");
    const auto boundary=std::filesystem::exists(wal_path_)?std::filesystem::file_size(wal_path_):0;
    write_snapshot(boundary);
    try {
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        if(const char* fail=std::getenv("SHARDKV_TEST_ENGINE_ROTATION_FAIL_AFTER_SNAPSHOT");fail&&*fail=='1')
            throw std::runtime_error("injected interruption after Engine snapshot publication");
#endif
        truncate_file(wal_path_);
        if(wal_encryption_enabled_) {
            wal_generation_=initialize_encrypted_wal(wal_path_,wal_key_);
            wal_sequence_=0;
            persist_wal_key_id(wal_key_id_path_,active_wal_key_id_);
        }
        sync_directory(directory_);
        write_snapshot(0);
        needs_key_rotation_=false;
        recovery_required_=false;
    } catch(...) {
        recovery_required_=true;
        throw;
    }
}

void Engine::rotate_encryption_key() {
    const char* ring_path=std::getenv("SHARDKV_WAL_KEYRING_FILE");
    if(!ring_path||!*ring_path)
        throw std::runtime_error("Engine key rotation requires SHARDKV_WAL_KEYRING_FILE");
    auto replacement=replication::detail::load_storage_keyring();
    if(!replacement.enabled||replacement.active_id.empty())
        throw std::runtime_error("Engine key rotation requires a valid active storage keyring");
    std::lock_guard lock(mutex_);
    for(const auto& [id,key]:wal_keys_) {
        (void)key;
        if(!replacement.keys.contains(id))
            throw std::runtime_error("retain historical Engine key ID "+id+" until rotation and restart verification complete");
    }
    for(auto& entry:wal_keys_) OPENSSL_cleanse(entry.second.data(),entry.second.size());
    wal_keys_=replacement.keys;
    active_wal_key_id_=replacement.active_id;
    wal_key_=wal_keys_.at(active_wal_key_id_);
    wal_encryption_enabled_=true;
    needs_key_rotation_=true;
    for(auto& entry:replacement.keys) OPENSSL_cleanse(entry.second.data(),entry.second.size());
    flush_locked();
}


void Engine::replace_all(std::vector<std::pair<std::string,std::string>> values) {
    std::lock_guard lock(mutex_);
    if (recovery_required_)
        throw std::runtime_error("engine requires restart before installing a snapshot");
    std::map<std::string,std::string,std::less<>> replacement;
    for (auto& [key,value] : values) {
        if (key.size() > kMaxField || value.size() > kMaxField)
            throw std::length_error("snapshot key or value exceeds the storage field limit");
        if (!replacement.emplace(std::move(key),std::move(value)).second)
            throw std::invalid_argument("snapshot contains a duplicate key");
    }
    const auto boundary = std::filesystem::exists(wal_path_)
        ? std::filesystem::file_size(wal_path_) : 0;
    values_ = std::move(replacement);
    try {
        write_snapshot(boundary);
        truncate_file(wal_path_);
        if(wal_encryption_enabled_) {
            wal_generation_=initialize_encrypted_wal(wal_path_,wal_key_);
            wal_sequence_=0;
            persist_wal_key_id(wal_key_id_path_,active_wal_key_id_);
        }
        sync_directory(directory_);
        write_snapshot(0);
        recovery_required_ = false;
    } catch (...) {
        recovery_required_ = true;
        throw;
    }
}

} // namespace shardkv
