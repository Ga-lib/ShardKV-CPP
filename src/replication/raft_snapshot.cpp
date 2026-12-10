#include "shardkv/replication/raft_snapshot.hpp"
#include "shardkv/replication/detail/unique_fd.hpp"
#ifdef SHARDKV_ENABLE_TEST_HOOKS
#include "shardkv/replication/raft_test_hooks.hpp"
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <fcntl.h>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <unistd.h>
#include <cstdlib>
#include <climits>
#include <sys/stat.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t, 4> kMagic{'S', 'K', 'S', '1'};
constexpr std::array<std::uint8_t,8> kEncryptedMagic{'S','K','V','R','S','N','P','1'};
constexpr std::size_t kSaltSize=16;
constexpr std::size_t kNonceSize=12;
constexpr std::size_t kTagSize=16;
constexpr std::size_t kEncryptedHeaderSize=8+kSaltSize+kNonceSize+8;
constexpr std::size_t kHeaderSize = 28;
constexpr std::size_t kChecksumSize = 4;
constexpr std::uint64_t kMaxSnapshotBytes = 256ULL * 1024ULL * 1024ULL;
std::atomic<std::uint64_t> temp_sequence{0};

void put_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
}
std::uint64_t get_u64(const std::uint8_t* in) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8U) | in[i];
    return value;
}
std::uint32_t crc32(const std::uint8_t* data, std::size_t size) {
    std::uint32_t crc = 0xffffffffU;
    for (std::size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1U) ^ (0xedb88320U & (0U - (crc & 1U)));
    }
    return ~crc;
}
void sync_path(const std::filesystem::path& path, bool directory = false) {
    detail::UniqueFd fd(::open(path.c_str(), directory ? (O_RDONLY | O_DIRECTORY) : O_RDONLY));
    if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "open Raft snapshot for fsync");
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(directory ? test_hooks::FailurePoint::DirectoryFsync : test_hooks::FailurePoint::Fsync,
                          "injected Raft snapshot fsync failure");
#endif
    const int result = ::fsync(fd.get());
    const int saved = errno;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(test_hooks::FailurePoint::SyncClose, "injected Raft snapshot fsync-descriptor close failure");
#endif
    const int close_result = fd.close();
    const int close_error = errno;
    if (result < 0) throw std::system_error(saved, std::generic_category(), "fsync Raft snapshot");
    if (close_result < 0) throw std::system_error(close_error, std::generic_category(), "close Raft snapshot fsync descriptor");
}
std::array<std::uint8_t, kHeaderSize> make_header(const RaftSnapshot& snapshot) {
    if ((snapshot.last_included_index == 0) != (snapshot.last_included_term == 0))
        throw std::invalid_argument("empty Raft snapshot must have both index and term zero");
    if (snapshot.state.size() > kMaxSnapshotBytes)
        throw std::length_error("Raft snapshot exceeds 256 MiB");
    std::array<std::uint8_t, kHeaderSize> header{};
    std::copy(kMagic.begin(), kMagic.end(), header.begin());
    for (int i=0;i<8;++i) {
        header[4+i]=static_cast<std::uint8_t>(snapshot.last_included_index >> (56-8*i));
        header[12+i]=static_cast<std::uint8_t>(snapshot.last_included_term >> (56-8*i));
        header[20+i]=static_cast<std::uint8_t>(static_cast<std::uint64_t>(snapshot.state.size()) >> (56-8*i));
    }
    return header;
}
std::uint32_t crc32_update(std::uint32_t crc, const std::uint8_t* data, std::size_t size) {
    for (std::size_t i=0;i<size;++i) {
        crc ^= data[i];
        for (int bit=0;bit<8;++bit) crc=(crc>>1U)^(0xedb88320U&(0U-(crc&1U)));
    }
    return crc;
}

bool load_raft_snapshot_key(std::array<unsigned char,32>& key) {
    const char* configured=std::getenv("SHARDKV_WAL_KEY_FILE");
    if(!configured||!*configured)return false;
    const int fd=::open(configured,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"open Raft snapshot encryption key");
    struct Guard{int fd;~Guard(){if(fd>=0)::close(fd);}}guard{fd};
    struct stat st{};
    if(::fstat(fd,&st)<0)throw std::system_error(errno,std::generic_category(),"stat Raft snapshot encryption key");
    if(!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&0077)!=0||st.st_nlink!=1||st.st_size!=32)
        throw std::runtime_error("Raft snapshot key must be a 32-byte regular file owned by this user with mode 0600 or stricter");
    std::size_t offset=0;
    while(offset<key.size()){
        const auto count=::read(fd,key.data()+offset,key.size()-offset);
        if(count<0&&errno==EINTR)continue;
        if(count<=0)throw std::runtime_error("cannot read complete Raft snapshot encryption key");
        offset+=static_cast<std::size_t>(count);
    }
    return true;
}
std::array<unsigned char,32> derive_raft_snapshot_key(
    const std::array<unsigned char,32>& master,const std::uint8_t* salt) {
    static constexpr char info[]="ShardKV Raft snapshot file encryption v1";
    std::array<unsigned char,32> derived{};
    EVP_PKEY_CTX* raw=EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF,nullptr);
    if(!raw)throw std::runtime_error("Raft snapshot HKDF context allocation failed");
    struct Guard{EVP_PKEY_CTX* p;~Guard(){EVP_PKEY_CTX_free(p);}}guard{raw};
    std::size_t length=derived.size();
    if(EVP_PKEY_derive_init(raw)<=0||EVP_PKEY_CTX_set_hkdf_md(raw,EVP_sha256())<=0||
       EVP_PKEY_CTX_set1_hkdf_salt(raw,salt,static_cast<int>(kSaltSize))<=0||
       EVP_PKEY_CTX_set1_hkdf_key(raw,master.data(),static_cast<int>(master.size()))<=0||
       EVP_PKEY_CTX_add1_hkdf_info(raw,reinterpret_cast<const unsigned char*>(info),sizeof(info)-1)<=0||
       EVP_PKEY_derive(raw,derived.data(),&length)<=0||length!=derived.size())
        throw std::runtime_error("Raft snapshot encryption key derivation failed");
    return derived;
}
std::vector<std::uint8_t> encrypt_raft_snapshot(
    const std::array<unsigned char,32>& master,const std::vector<std::uint8_t>& plain) {
    if(plain.size()>static_cast<std::size_t>(INT_MAX))
        throw std::length_error("Raft snapshot exceeds encryption limit");
    std::array<std::uint8_t,kEncryptedHeaderSize> header{};
    std::copy(kEncryptedMagic.begin(),kEncryptedMagic.end(),header.begin());
    if(RAND_bytes(header.data()+8,static_cast<int>(kSaltSize))!=1||
       RAND_bytes(header.data()+8+kSaltSize,static_cast<int>(kNonceSize))!=1)
        throw std::runtime_error("secure Raft snapshot salt/nonce generation failed");
    const auto length=static_cast<std::uint64_t>(plain.size());
    for(int i=0;i<8;++i)header[8+kSaltSize+kNonceSize+i]=static_cast<std::uint8_t>(length>>(56-8*i));
    auto derived=derive_raft_snapshot_key(master,header.data()+8);
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw){OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("Raft snapshot encryption context allocation failed");}
    struct Guard{EVP_CIPHER_CTX* p;~Guard(){EVP_CIPHER_CTX_free(p);}}guard{raw};
    std::vector<std::uint8_t> cipher(plain.size()+16);
    int produced=0,final_bytes=0;
    const bool ok=EVP_EncryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)==1&&
        EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kNonceSize),nullptr)==1&&
        EVP_EncryptInit_ex(raw,nullptr,nullptr,derived.data(),header.data()+8+kSaltSize)==1&&
        EVP_EncryptUpdate(raw,nullptr,&produced,header.data(),static_cast<int>(header.size()))==1&&
        EVP_EncryptUpdate(raw,cipher.data(),&produced,plain.data(),static_cast<int>(plain.size()))==1&&
        EVP_EncryptFinal_ex(raw,cipher.data()+produced,&final_bytes)==1;
    if(!ok){OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("Raft snapshot encryption failed");}
    cipher.resize(static_cast<std::size_t>(produced+final_bytes));
    std::array<std::uint8_t,kTagSize> tag{};
    if(EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_GET_TAG,static_cast<int>(tag.size()),tag.data())!=1){
        OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("Raft snapshot authentication tag generation failed");
    }
    OPENSSL_cleanse(derived.data(),derived.size());
    std::vector<std::uint8_t> output;
    output.reserve(header.size()+cipher.size()+tag.size());
    output.insert(output.end(),header.begin(),header.end());
    output.insert(output.end(),cipher.begin(),cipher.end());
    output.insert(output.end(),tag.begin(),tag.end());
    return output;
}
std::vector<std::uint8_t> decrypt_raft_snapshot(
    const std::array<unsigned char,32>& master,const std::vector<std::uint8_t>& encrypted) {
    if(encrypted.size()<kEncryptedHeaderSize+kTagSize||
       !std::equal(kEncryptedMagic.begin(),kEncryptedMagic.end(),encrypted.begin()))
        throw std::runtime_error("invalid encrypted Raft snapshot header");
    const auto length=get_u64(encrypted.data()+8+kSaltSize+kNonceSize);
    if(length>kMaxSnapshotBytes+kHeaderSize+kChecksumSize||
       length>static_cast<std::uint64_t>(INT_MAX)||
       encrypted.size()!=kEncryptedHeaderSize+static_cast<std::size_t>(length)+kTagSize)
        throw std::runtime_error("invalid encrypted Raft snapshot length");
    auto derived=derive_raft_snapshot_key(master,encrypted.data()+8);
    EVP_CIPHER_CTX* raw=EVP_CIPHER_CTX_new();
    if(!raw){OPENSSL_cleanse(derived.data(),derived.size());throw std::runtime_error("Raft snapshot decryption context allocation failed");}
    struct Guard{EVP_CIPHER_CTX* p;~Guard(){EVP_CIPHER_CTX_free(p);}}guard{raw};
    std::vector<std::uint8_t> plain(static_cast<std::size_t>(length));
    int produced=0,final_bytes=0;
    const auto* ciphertext=encrypted.data()+kEncryptedHeaderSize;
    auto* tag=const_cast<std::uint8_t*>(encrypted.data()+kEncryptedHeaderSize+static_cast<std::size_t>(length));
    const bool ok=EVP_DecryptInit_ex(raw,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)==1&&
        EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(kNonceSize),nullptr)==1&&
        EVP_DecryptInit_ex(raw,nullptr,nullptr,derived.data(),encrypted.data()+8+kSaltSize)==1&&
        EVP_DecryptUpdate(raw,nullptr,&produced,encrypted.data(),static_cast<int>(kEncryptedHeaderSize))==1&&
        EVP_DecryptUpdate(raw,plain.data(),&produced,ciphertext,static_cast<int>(length))==1&&
        EVP_CIPHER_CTX_ctrl(raw,EVP_CTRL_GCM_SET_TAG,static_cast<int>(kTagSize),tag)==1&&
        EVP_DecryptFinal_ex(raw,plain.data()+produced,&final_bytes)==1;
    OPENSSL_cleanse(derived.data(),derived.size());
    if(!ok)throw std::runtime_error("encrypted Raft snapshot authentication failed; key incorrect or file corrupted");
    plain.resize(static_cast<std::size_t>(produced+final_bytes));
    return plain;
}
void write_all(int fd, const std::uint8_t* data, std::size_t size) {
    std::size_t offset = 0;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    if (size > 1) {
        const auto prefix = std::max<std::size_t>(1, size / 2);
        const auto count = ::write(fd, data, prefix);
        if (count < 0) throw std::system_error(errno, std::generic_category(), "write temporary Raft snapshot");
        offset = static_cast<std::size_t>(count);
        test_hooks::maybe_fail(test_hooks::FailurePoint::ShortWrite, "injected short Raft snapshot write");
    }
#endif
    while (offset < size) {
        const auto count = ::write(fd, data + offset, size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) throw std::system_error(errno, std::generic_category(), "write Raft snapshot");
        offset += static_cast<std::size_t>(count);
    }
}
} // namespace

RaftSnapshotStore::RaftSnapshotStore(std::filesystem::path path) : path_(std::move(path)) {
    encryption_enabled_=load_raft_snapshot_key(encryption_key_);
    if (!path_.parent_path().empty()) std::filesystem::create_directories(path_.parent_path());
    recover();
}
RaftSnapshotStore::~RaftSnapshotStore() {
    OPENSSL_cleanse(encryption_key_.data(),encryption_key_.size());
}

std::optional<RaftSnapshot> RaftSnapshotStore::load() const {
    std::lock_guard lock(mutex_);
    return snapshot_;
}

void RaftSnapshotStore::persist(const RaftSnapshot& snapshot) {
    const auto header = make_header(snapshot);
    std::lock_guard lock(mutex_);
    if (snapshot_) {
        if (snapshot.last_included_index < snapshot_->last_included_index ||
            snapshot.last_included_term < snapshot_->last_included_term)
            throw std::invalid_argument("Raft snapshot metadata cannot move backwards");
        if (snapshot.last_included_index == snapshot_->last_included_index) {
            if (snapshot == *snapshot_) return;
            throw std::invalid_argument("different Raft snapshot already exists at this index");
        }
    }

    std::vector<std::uint8_t> plain;
    plain.reserve(kHeaderSize+snapshot.state.size()+kChecksumSize);
    plain.insert(plain.end(),header.begin(),header.end());
    plain.insert(plain.end(),snapshot.state.begin(),snapshot.state.end());
    const auto checksum=crc32(plain.data(),plain.size());
    plain.push_back(static_cast<std::uint8_t>(checksum>>24U));
    plain.push_back(static_cast<std::uint8_t>(checksum>>16U));
    plain.push_back(static_cast<std::uint8_t>(checksum>>8U));
    plain.push_back(static_cast<std::uint8_t>(checksum));
    const auto stored=encryption_enabled_?encrypt_raft_snapshot(encryption_key_,plain):plain;
    const auto temp = path_.string() + ".tmp." + std::to_string(::getpid()) + "." +
                      std::to_string(temp_sequence.fetch_add(1, std::memory_order_relaxed));
    detail::UniqueFd fd(::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600));
    if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "create temporary Raft snapshot");
    try {
        write_all(fd.get(),stored.data(),stored.size());
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        test_hooks::maybe_fail(test_hooks::FailurePoint::Fsync, "injected Raft snapshot fsync failure");
#endif
        if (::fsync(fd.get()) < 0)
            throw std::system_error(errno, std::generic_category(), "fsync temporary Raft snapshot");
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        test_hooks::maybe_fail(test_hooks::FailurePoint::Close, "injected Raft snapshot close failure");
#endif
        if (fd.close() < 0)
            throw std::system_error(errno, std::generic_category(), "close temporary Raft snapshot");
        std::error_code ec;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        test_hooks::maybe_fail(test_hooks::FailurePoint::Rename, "injected Raft snapshot rename failure");
#endif
        std::filesystem::rename(temp, path_, ec);
        if (ec) throw std::filesystem::filesystem_error("publish Raft snapshot failed", temp, path_, ec);
        snapshot_ = snapshot;
        const auto parent = path_.parent_path().empty() ? std::filesystem::path(".") : path_.parent_path();
        sync_path(parent, true);
    } catch (...) {
        (void)fd.close();
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        throw;
    }
}

void RaftSnapshotStore::recover() {
    if (!std::filesystem::exists(path_)) return;
    const auto size = std::filesystem::file_size(path_);
    if (size < kHeaderSize + kChecksumSize ||
        size > kHeaderSize + kMaxSnapshotBytes + kChecksumSize+kEncryptedHeaderSize+kTagSize)
        throw std::runtime_error("invalid or truncated Raft snapshot size");
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    detail::UniqueFd fd(::open(path_.c_str(), O_RDONLY));
    if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "open Raft snapshot");
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = ::read(fd.get(), bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            const int saved = errno;
            throw std::system_error(saved, std::generic_category(), "read Raft snapshot");
        }
        offset += static_cast<std::size_t>(count);
    }
    if (fd.close() < 0)
        throw std::system_error(errno, std::generic_category(), "close Raft snapshot after recovery read");

    const bool encrypted=bytes.size()>=kEncryptedMagic.size()&&
        std::equal(kEncryptedMagic.begin(),kEncryptedMagic.end(),bytes.begin());
    if(encrypted) {
        if(!encryption_enabled_)
            throw std::runtime_error("encrypted Raft snapshot requires SHARDKV_WAL_KEY_FILE");
        bytes=decrypt_raft_snapshot(encryption_key_,bytes);
    } else if(encryption_enabled_) {
        throw std::runtime_error("plaintext Raft snapshot detected while encryption is enabled; perform an explicit offline migration");
    }
    if(bytes.size()<kHeaderSize+kChecksumSize||
       bytes.size()>kHeaderSize+kMaxSnapshotBytes+kChecksumSize)
        throw std::runtime_error("invalid or truncated plaintext Raft snapshot size");
    if (!std::equal(kMagic.begin(), kMagic.end(), bytes.begin()))
        throw std::runtime_error("invalid Raft snapshot header");
    const auto index = get_u64(bytes.data() + 4);
    const auto term = get_u64(bytes.data() + 12);
    const auto payload_size = get_u64(bytes.data() + 20);
    if (payload_size > kMaxSnapshotBytes ||
        payload_size != bytes.size() - kHeaderSize - kChecksumSize ||
        ((index == 0) != (term == 0)))
        throw std::runtime_error("invalid Raft snapshot metadata or payload length");
    const auto checksum_offset = bytes.size() - kChecksumSize;
    const auto stored = (std::uint32_t(bytes[checksum_offset]) << 24U) |
                        (std::uint32_t(bytes[checksum_offset + 1]) << 16U) |
                        (std::uint32_t(bytes[checksum_offset + 2]) << 8U) |
                        bytes[checksum_offset + 3];
    if (crc32(bytes.data(), checksum_offset) != stored)
        throw std::runtime_error("Raft snapshot checksum mismatch");
    RaftSnapshot recovered;
    recovered.last_included_index = index;
    recovered.last_included_term = term;
    recovered.state.assign(bytes.begin() + static_cast<std::ptrdiff_t>(kHeaderSize),
                           bytes.begin() + static_cast<std::ptrdiff_t>(checksum_offset));
    snapshot_ = std::move(recovered);
}

} // namespace shardkv::replication
