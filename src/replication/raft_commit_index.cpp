#include "shardkv/replication/raft_commit_index.hpp"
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

namespace shardkv::replication {
namespace {
constexpr std::array<std::uint8_t, 4> kMagic{'S', 'K', 'C', '1'};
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
    const int fd = ::open(path.c_str(), directory ? (O_RDONLY | O_DIRECTORY) : O_RDONLY);
    if (fd < 0) throw std::system_error(errno, std::generic_category(), "open Raft commit index");
    try {
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        test_hooks::maybe_fail(directory ? test_hooks::FailurePoint::DirectoryFsync
                                         : test_hooks::FailurePoint::Fsync,
                              "injected Raft commit-index fsync failure");
#endif
        const int result = ::fsync(fd);
        const int saved = errno;
        if (::close(fd) < 0 && result == 0)
            throw std::system_error(errno, std::generic_category(), "close Raft commit-index fsync descriptor");
        if (result < 0) throw std::system_error(saved, std::generic_category(), "fsync Raft commit index");
    } catch (...) {
        ::close(fd);
        throw;
    }
}
} // namespace

RaftCommitIndexStore::RaftCommitIndexStore(std::filesystem::path path) : path_(std::move(path)) {
    if (!path_.parent_path().empty()) std::filesystem::create_directories(path_.parent_path());
    recover();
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

    std::array<std::uint8_t, kSize> bytes{};
    std::copy(kMagic.begin(), kMagic.end(), bytes.begin());
    put_u64(bytes.data() + 4, commit_index);
    const auto checksum = crc32(bytes.data(), 12);
    bytes[12] = static_cast<std::uint8_t>(checksum >> 24U);
    bytes[13] = static_cast<std::uint8_t>(checksum >> 16U);
    bytes[14] = static_cast<std::uint8_t>(checksum >> 8U);
    bytes[15] = static_cast<std::uint8_t>(checksum);

    const auto temp = path_.string() + ".tmp." + std::to_string(::getpid());
    int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) throw std::system_error(errno, std::generic_category(), "create temporary Raft commit index");
    try {
        std::size_t offset = 0;
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        if (bytes.size() > 1) {
            const auto prefix = std::max<std::size_t>(1, bytes.size() / 2);
            const auto count = ::write(fd, bytes.data(), prefix);
            if (count < 0) throw std::system_error(errno, std::generic_category(), "write temporary Raft commit index");
            offset = static_cast<std::size_t>(count);
            test_hooks::maybe_fail(test_hooks::FailurePoint::ShortWrite, "injected short Raft commit-index write");
        }
#endif
        while (offset < bytes.size()) {
            const auto count = ::write(fd, bytes.data() + offset, bytes.size() - offset);
            if (count < 0) { if (errno == EINTR) continue; throw std::system_error(errno, std::generic_category(), "write temporary Raft commit index"); }
            if (count == 0) throw std::runtime_error("short write while publishing Raft commit index");
            offset += static_cast<std::size_t>(count);
        }
#ifdef SHARDKV_ENABLE_TEST_HOOKS
        try { test_hooks::maybe_fail(test_hooks::FailurePoint::Close, "injected Raft commit-index close failure"); }
        catch (...) { (void)::close(fd); fd = -1; throw; }
#endif
        if (::close(fd) < 0) { fd = -1; throw std::system_error(errno, std::generic_category(), "close temporary Raft commit index"); }
        fd = -1;
    } catch (...) {
        if (fd >= 0) (void)::close(fd);
        std::error_code ignored;
        std::filesystem::remove(temp, ignored);
        throw;
    }
    sync_path(temp);
    std::error_code ec;
    #ifdef SHARDKV_ENABLE_TEST_HOOKS
    test_hooks::maybe_fail(test_hooks::FailurePoint::Rename, "injected Raft commit-index rename failure");
#endif
    std::filesystem::rename(temp, path_, ec);
    if (ec) throw std::filesystem::filesystem_error("publish Raft commit index failed", temp, path_, ec);
    // The rename is already visible. Publish the matching in-memory value before
    // directory fsync so a reported durability error cannot split memory from disk.
    value_ = commit_index;
    const auto parent = path_.parent_path().empty() ? std::filesystem::path(".") : path_.parent_path();
    sync_path(parent, true);
}

void RaftCommitIndexStore::recover() {
    if (!std::filesystem::exists(path_)) return;
    std::ifstream in(path_, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read Raft commit index");
    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)), {});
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
