#include "shardkv/replication/raft_snapshot.hpp"
#include "shardkv/replication/detail/unique_fd.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"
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
#include <openssl/crypto.h>

namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t, 4> kMagic{'S', 'K', 'S', '1'};
constexpr std::array<std::uint8_t,8> kEncryptedMagic{'S','K','V','R','S','N','P','1'};
constexpr std::array<std::uint8_t,8> kEncryptedMagicV2{'S','K','V','R','S','N','P','2'};
constexpr std::size_t kHeaderSize = 28;
constexpr std::size_t kChecksumSize = 4;
constexpr std::uint64_t kMaxSnapshotBytes = 256ULL * 1024ULL * 1024ULL;
std::atomic<std::uint64_t> temp_sequence{0};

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
    auto keyring=detail::load_storage_keyring();
    encryption_enabled_=keyring.enabled;
    active_key_id_=std::move(keyring.active_id);
    storage_keys_=std::move(keyring.keys);
    if (!path_.parent_path().empty()) std::filesystem::create_directories(path_.parent_path());
    recover();
}
RaftSnapshotStore::~RaftSnapshotStore() {
    for(auto& entry:storage_keys_) OPENSSL_cleanse(entry.second.data(),entry.second.size());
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
    const auto bytes = encryption_enabled_
        ? detail::encrypt_storage_file_keyed(storage_keys_.at(active_key_id_),active_key_id_,
            storage_generation_+1,kEncryptedMagicV2,"ShardKV Raft snapshot file encryption v1",plain)
        : plain;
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
        if(encryption_enabled_) ++storage_generation_;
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
        size > kHeaderSize + kMaxSnapshotBytes + kChecksumSize + detail::kEncryptedFileHeaderSize + detail::kEncryptedFileTagSize)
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

    const bool encrypted_v1=bytes.size()>=kEncryptedMagic.size()&&
        std::equal(kEncryptedMagic.begin(),kEncryptedMagic.end(),bytes.begin());
    const bool encrypted_v2=bytes.size()>=kEncryptedMagicV2.size()&&
        std::equal(kEncryptedMagicV2.begin(),kEncryptedMagicV2.end(),bytes.begin());
    if(encrypted_v1||encrypted_v2) {
        if(!encryption_enabled_)
            throw std::runtime_error("encrypted Raft storage requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE");
        auto opened=detail::decrypt_and_rotate_storage_file(path_,detail::StorageKeyring{storage_keys_,active_key_id_,encryption_enabled_},
            kEncryptedMagic,kEncryptedMagicV2,"ShardKV Raft snapshot file encryption v1",bytes,static_cast<std::size_t>(kMaxSnapshotBytes+kHeaderSize+kChecksumSize));
        bytes=std::move(opened.plaintext);
        storage_generation_=opened.generation;
    } else if(encryption_enabled_) {
        throw std::runtime_error("plaintext Raft storage detected while encryption is enabled; perform an explicit offline migration");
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
