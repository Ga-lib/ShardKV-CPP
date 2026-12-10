#include "shardkv/replication/raft_commit_index.hpp"
#include "shardkv/replication/detail/unique_fd.hpp"
#include "shardkv/replication/detail/encrypted_file.hpp"
#ifdef SHARDKV_ENABLE_TEST_HOOKS
#include "shardkv/replication/raft_test_hooks.hpp"
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include <utility>
#include <openssl/crypto.h>

namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t, 4> kMagic{'S', 'K', 'C', '1'};
constexpr std::array<std::uint8_t,8> kEncryptedMagic{'S','K','V','R','I','D','X','1'};
constexpr std::array<std::uint8_t,8> kEncryptedMagicV2{'S','K','V','R','I','D','X','2'};
constexpr std::size_t kSize = 16;

void put_u64(std::uint8_t* out, std::uint64_t value) {
    for (int i = 0; i < 8; ++i)
        out[i] = static_cast<std::uint8_t>((value >> (56 - 8 * i)) & 0xffU);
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
    if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "open Raft commit index for fsync");
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(directory ? test_hooks::FailurePoint::DirectoryFsync : test_hooks::FailurePoint::Fsync,
                          "injected Raft commit-index fsync failure");
#endif
    const int result = ::fsync(fd.get());
    const int saved = errno;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(test_hooks::FailurePoint::SyncClose, "injected Raft commit-index fsync-descriptor close failure");
#endif
    const int close_result = fd.close();
    const int close_error = errno;
    if (result < 0) throw std::system_error(saved, std::generic_category(), "fsync Raft commit index");
    if (close_result < 0) throw std::system_error(close_error, std::generic_category(), "close Raft commit-index fsync descriptor");
}
} // namespace

RaftCommitIndexStore::RaftCommitIndexStore(std::filesystem::path path) : path_(std::move(path)) {
    auto keyring=detail::load_storage_keyring();
    encryption_enabled_=keyring.enabled;
    active_key_id_=std::move(keyring.active_id);
    storage_keys_=std::move(keyring.keys);
    if (!path_.parent_path().empty()) std::filesystem::create_directories(path_.parent_path());
    recover();
}
RaftCommitIndexStore::~RaftCommitIndexStore() {
    for(auto& entry:storage_keys_) OPENSSL_cleanse(entry.second.data(),entry.second.size());
}

std::uint64_t RaftCommitIndexStore::value() const {
    std::lock_guard lock(mutex_);
    return value_;
}

void RaftCommitIndexStore::persist(std::uint64_t commit_index) {
    std::lock_guard lock(mutex_);
    if (commit_index < value_)
        throw std::invalid_argument("Raft commit index cannot move backwards");
    if (commit_index == value_) return;

    std::array<std::uint8_t, kSize> plain_bytes{};
    std::copy(kMagic.begin(), kMagic.end(), plain_bytes.begin());
    put_u64(plain_bytes.data() + 4, commit_index);
    const auto checksum = crc32(plain_bytes.data(), 12);
    plain_bytes[12] = static_cast<std::uint8_t>(checksum >> 24U);
    plain_bytes[13] = static_cast<std::uint8_t>(checksum >> 16U);
    plain_bytes[14] = static_cast<std::uint8_t>(checksum >> 8U);
    plain_bytes[15] = static_cast<std::uint8_t>(checksum);

    const std::vector<std::uint8_t> plain(plain_bytes.begin(), plain_bytes.end());
    const auto stored = encryption_enabled_
        ? detail::encrypt_storage_file_keyed(storage_keys_.at(active_key_id_), active_key_id_,
            storage_generation_ + 1, kEncryptedMagicV2,
            "ShardKV Raft commit index file encryption v1", plain)
        : plain;
    const auto temp = path_.string() + ".tmp." + std::to_string(::getpid());
    detail::UniqueFd fd(::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600));
    if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "create temporary Raft commit index");
    try {
        std::size_t offset = 0;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        if (stored.size() > 1) {
            const auto prefix = std::max<std::size_t>(1, stored.size() / 2);
            const auto count = ::write(fd.get(), stored.data(), prefix);
            if (count < 0) throw std::system_error(errno, std::generic_category(), "write temporary Raft commit index");
            offset = static_cast<std::size_t>(count);
            test_hooks::maybe_fail(test_hooks::FailurePoint::ShortWrite, "injected short Raft commit-index write");
        }
#endif
        while (offset < stored.size()) {
            const auto count = ::write(fd.get(), stored.data() + offset, stored.size() - offset);
            if (count < 0) { if (errno == EINTR) continue; throw std::system_error(errno, std::generic_category(), "write temporary Raft commit index"); }
            if (count == 0) throw std::runtime_error("short write while publishing Raft commit index");
            offset += static_cast<std::size_t>(count);
        }
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        test_hooks::maybe_fail(test_hooks::FailurePoint::Close, "injected Raft commit-index close failure");
#endif
        if (fd.close() < 0) throw std::system_error(errno, std::generic_category(), "close temporary Raft commit index");
    } catch (...) {
        (void)fd.close();
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        throw;
    }
    try {
        sync_path(temp);
        std::error_code ec;
        #ifdef SHARDKV_ENABLE_TEST_HOOKS
        test_hooks::maybe_fail(test_hooks::FailurePoint::Rename, "injected Raft commit-index rename failure");
    #endif
        std::filesystem::rename(temp, path_, ec);
        if (ec) throw std::filesystem::filesystem_error("publish Raft commit index failed", temp, path_, ec);
        if(encryption_enabled_) ++storage_generation_;
        // The rename is already visible. Publish the matching in-memory value before
        // directory fsync so a reported durability error cannot split memory from disk.
        value_ = commit_index;
        const auto parent = path_.parent_path().empty() ? std::filesystem::path(".") : path_.parent_path();
        sync_path(parent, true);
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        throw;
    }
}

void RaftCommitIndexStore::recover() {
    if (!std::filesystem::exists(path_)) return;
    std::ifstream in(path_, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read Raft commit index");
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)), {});
    const bool encrypted_v1=bytes.size()>=kEncryptedMagic.size()&&
        std::equal(kEncryptedMagic.begin(),kEncryptedMagic.end(),bytes.begin());
    const bool encrypted_v2=bytes.size()>=kEncryptedMagicV2.size()&&
        std::equal(kEncryptedMagicV2.begin(),kEncryptedMagicV2.end(),bytes.begin());
    if(encrypted_v1||encrypted_v2) {
        if(!encryption_enabled_)
            throw std::runtime_error("encrypted Raft storage requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE");
        auto opened=detail::decrypt_and_rotate_storage_file(path_,detail::StorageKeyring{storage_keys_,active_key_id_,encryption_enabled_},
            kEncryptedMagic,kEncryptedMagicV2,"ShardKV Raft commit index file encryption v1",bytes,kSize);
        bytes=std::move(opened.plaintext);
        storage_generation_=opened.generation;
    } else if(encryption_enabled_) {
        throw std::runtime_error("plaintext Raft storage detected while encryption is enabled; perform an explicit offline migration");
    }
    if (bytes.size() != kSize || !std::equal(kMagic.begin(), kMagic.end(), bytes.begin()))
        throw std::runtime_error("invalid or truncated Raft commit index");
    const auto stored = (std::uint32_t(bytes[12]) << 24U) |
                        (std::uint32_t(bytes[13]) << 16U) |
                        (std::uint32_t(bytes[14]) << 8U) | bytes[15];
    if (crc32(bytes.data(), 12) != stored)
        throw std::runtime_error("Raft commit index checksum mismatch");
    value_ = get_u64(bytes.data() + 4);
}

} // namespace shardkv::replication
