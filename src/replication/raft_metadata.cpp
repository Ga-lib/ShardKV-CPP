#include "shardkv/replication/raft_metadata.hpp"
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
#include <openssl/crypto.h>

namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t, 4> kMagic{'S', 'K', 'R', '1'};
constexpr std::array<std::uint8_t,8> kEncryptedMagic{'S','K','V','R','M','E','T','1'};
constexpr std::array<std::uint8_t,8> kEncryptedMagicV2{'S','K','V','R','M','E','T','2'};
constexpr std::size_t kFixedSize = 4 + 8 + 4 + 4;
constexpr std::uint32_t kMaxVoteLength = 1024;

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
}
void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
}
std::uint32_t read_u32(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) value = (value << 8U) | bytes[offset + i];
    return value;
}
std::uint64_t read_u64(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) value = (value << 8U) | bytes[offset + i];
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
    if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "open Raft metadata for fsync");
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(directory ? test_hooks::FailurePoint::DirectoryFsync : test_hooks::FailurePoint::Fsync,
                          "injected Raft metadata fsync failure");
#endif
    const int result = ::fsync(fd.get());
    const int saved = errno;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(test_hooks::FailurePoint::SyncClose, "injected Raft metadata fsync-descriptor close failure");
#endif
    const int close_result = fd.close();
    const int close_error = errno;
    if (result < 0) throw std::system_error(saved, std::generic_category(), "fsync Raft metadata");
    if (close_result < 0) throw std::system_error(close_error, std::generic_category(), "close Raft metadata fsync descriptor");
}
std::vector<std::uint8_t> encode(std::uint64_t term, const std::optional<std::string>& vote) {
    std::vector<std::uint8_t> bytes;
    bytes.reserve(kFixedSize + (vote ? vote->size() : 0));
    bytes.insert(bytes.end(), kMagic.begin(), kMagic.end());
    append_u64(bytes, term);
    append_u32(bytes, vote ? static_cast<std::uint32_t>(vote->size()) : 0U);
    if (vote) bytes.insert(bytes.end(), vote->begin(), vote->end());
    append_u32(bytes, crc32(bytes.data(), bytes.size()));
    return bytes;
}
} // namespace

RaftMetadataStore::RaftMetadataStore(std::filesystem::path path) : path_(std::move(path)) {
    auto keyring=detail::load_storage_keyring();
    encryption_enabled_=keyring.enabled;
    active_key_id_=std::move(keyring.active_id);
    storage_keys_=std::move(keyring.keys);
    if (!path_.parent_path().empty()) std::filesystem::create_directories(path_.parent_path());
    recover();
}
RaftMetadataStore::~RaftMetadataStore() {
    for(auto& entry:storage_keys_) OPENSSL_cleanse(entry.second.data(),entry.second.size());
}

RaftMetadataStore::State RaftMetadataStore::state() const {
    std::lock_guard lock(mutex_);
    return state_;
}

void RaftMetadataStore::persist(std::uint64_t term, std::optional<std::string> voted_for) {
    std::lock_guard lock(mutex_);
    if (voted_for && (voted_for->empty() || voted_for->size() > kMaxVoteLength))
        throw std::invalid_argument("Raft candidate ID must contain 1 to 1024 bytes");
    if (term < state_.current_term)
        throw std::invalid_argument("Raft current term cannot move backwards");
    if (term == state_.current_term && state_.voted_for &&
        voted_for != state_.voted_for)
        throw std::invalid_argument("a node cannot change or clear its vote within one term");
    if (term == state_.current_term && voted_for == state_.voted_for) return;

    const auto plain = encode(term, voted_for);
    const auto bytes = encryption_enabled_
        ? detail::encrypt_storage_file_keyed(storage_keys_.at(active_key_id_),active_key_id_,
            storage_generation_+1,kEncryptedMagicV2,"ShardKV Raft metadata file encryption v1",plain)
        : plain;
    const auto temp = path_.string() + ".tmp." + std::to_string(::getpid());
    detail::UniqueFd fd(::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600));
    if (fd.get() < 0) throw std::system_error(errno, std::generic_category(), "create temporary Raft metadata");
    try {
        std::size_t offset = 0;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        if (bytes.size() > 1) {
            const auto prefix = std::max<std::size_t>(1, bytes.size() / 2);
            const auto count = ::write(fd.get(), bytes.data(), prefix);
            if (count < 0) throw std::system_error(errno, std::generic_category(), "write temporary Raft metadata");
            offset = static_cast<std::size_t>(count);
            test_hooks::maybe_fail(test_hooks::FailurePoint::ShortWrite, "injected short Raft metadata write");
        }
#endif
        while (offset < bytes.size()) {
            const auto count = ::write(fd.get(), bytes.data() + offset, bytes.size() - offset);
            if (count < 0) { if (errno == EINTR) continue; throw std::system_error(errno, std::generic_category(), "write temporary Raft metadata"); }
            if (count == 0) throw std::runtime_error("short write while publishing Raft metadata");
            offset += static_cast<std::size_t>(count);
        }
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        test_hooks::maybe_fail(test_hooks::FailurePoint::Close, "injected Raft metadata close failure");
#endif
        if (fd.close() < 0) throw std::system_error(errno, std::generic_category(), "close temporary Raft metadata");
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
        test_hooks::maybe_fail(test_hooks::FailurePoint::Rename, "injected Raft metadata rename failure");
    #endif
        std::filesystem::rename(temp, path_, ec);
        if(encryption_enabled_) ++storage_generation_;
        if (ec) throw std::filesystem::filesystem_error("publish Raft metadata failed", temp, path_, ec);
        // rename() has published the new file. Keep memory aligned with that visible
        // state even if the following directory fsync reports uncertain durability.
        state_ = State{term, std::move(voted_for)};
        const auto parent = path_.parent_path().empty() ? std::filesystem::path(".") : path_.parent_path();
        sync_path(parent, true);
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        throw;
    }
}

void RaftMetadataStore::recover() {
    if (!std::filesystem::exists(path_)) return;
    std::ifstream in(path_, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read Raft metadata file");
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)), {});
    const bool encrypted_v1=bytes.size()>=kEncryptedMagic.size()&&
        std::equal(kEncryptedMagic.begin(),kEncryptedMagic.end(),bytes.begin());
    const bool encrypted_v2=bytes.size()>=kEncryptedMagicV2.size()&&
        std::equal(kEncryptedMagicV2.begin(),kEncryptedMagicV2.end(),bytes.begin());
    if(encrypted_v1||encrypted_v2) {
        if(!encryption_enabled_)
            throw std::runtime_error("encrypted Raft storage requires SHARDKV_WAL_KEY_FILE or SHARDKV_WAL_KEYRING_FILE");
        auto opened=detail::decrypt_and_rotate_storage_file(path_,detail::StorageKeyring{storage_keys_,active_key_id_,encryption_enabled_},
            kEncryptedMagic,kEncryptedMagicV2,"ShardKV Raft metadata file encryption v1",bytes,kFixedSize+kMaxVoteLength);
        bytes=std::move(opened.plaintext);
        storage_generation_=opened.generation;
    } else if(encryption_enabled_) {
        throw std::runtime_error("plaintext Raft storage detected while encryption is enabled; perform an explicit offline migration");
    }
    if (bytes.size() < kFixedSize ||
        !std::equal(kMagic.begin(), kMagic.end(), bytes.begin()))
        throw std::runtime_error("invalid or truncated Raft metadata header");
    const auto vote_length = read_u32(bytes, 12);
    if (vote_length > kMaxVoteLength || bytes.size() != kFixedSize + vote_length)
        throw std::runtime_error("invalid Raft metadata length");
    const auto stored_crc = read_u32(bytes, bytes.size() - 4);
    if (crc32(bytes.data(), bytes.size() - 4) != stored_crc)
        throw std::runtime_error("Raft metadata checksum mismatch");
    state_.current_term = read_u64(bytes, 4);
    if (vote_length != 0) {
        const auto* vote = reinterpret_cast<const char*>(bytes.data() + 16);
        state_.voted_for = std::string(vote, vote_length);
    }
}
} // namespace shardkv::replication
