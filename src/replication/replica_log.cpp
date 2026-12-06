#include "shardkv/replication/replica_log.hpp"

#include <array>
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <vector>
#include <system_error>
#include <unistd.h>

namespace shardkv::replication {
namespace {
constexpr std::array<char, 4> kMagic{'S', 'K', 'R', '1'};
constexpr std::uint32_t kMaxRecord = 2U * ReplicaLog::max_field_size + 32U;

void append_u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
}
void append_u64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8)
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
}
std::uint32_t read_u32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24U) |
           (static_cast<std::uint32_t>(p[1]) << 16U) |
           (static_cast<std::uint32_t>(p[2]) << 8U) | p[3];
}
std::uint64_t read_u64(const std::uint8_t* p) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8U) | p[i];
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
void sync_file(const std::filesystem::path& path) {
    const int fd=::open(path.c_str(),O_WRONLY);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"open replica log for fsync");
    const int result=::fsync(fd);const int saved=errno;::close(fd);
    if(result<0)throw std::system_error(saved,std::generic_category(),"fsync replica log");
}
void sync_directory(const std::filesystem::path& path) {
    const auto directory=path.parent_path().empty()?std::filesystem::path("."):path.parent_path();
    const int fd=::open(directory.c_str(),O_RDONLY|O_DIRECTORY);
    if(fd<0)throw std::system_error(errno,std::generic_category(),"open replica directory for fsync");
    const int result=::fsync(fd);const int saved=errno;::close(fd);
    if(result<0)throw std::system_error(saved,std::generic_category(),"fsync replica directory");
}
bool read_exact(std::istream& in, char* data, std::size_t size) {
    in.read(data, static_cast<std::streamsize>(size));
    return static_cast<std::size_t>(in.gcount()) == size;
}
}

ReplicaLog::ReplicaLog(std::filesystem::path log_path, Engine& engine)
    : path_(std::move(log_path)), engine_(engine) {
    if (!path_.parent_path().empty())
        std::filesystem::create_directories(path_.parent_path());
    recover();
}

ApplyResult ReplicaLog::apply(std::uint64_t sequence, Operation operation,
                              std::string_view key, std::string_view value) {
    std::lock_guard lock(mutex_);
    if (append_failed_) throw std::runtime_error("replica log requires restart after an append failure");
    if (key.empty() || key.size() > max_field_size || value.size() > max_field_size)
        throw std::length_error("replication field is empty or exceeds 1 MiB");
    if (operation != Operation::Put && operation != Operation::Delete)
        throw std::invalid_argument("unknown replication operation");
    if (operation == Operation::Delete && !value.empty())
        throw std::invalid_argument("DELETE replication record cannot contain a value");

    std::vector<std::uint8_t> body;
    body.reserve(17 + key.size() + value.size());
    append_u64(body, sequence);
    body.push_back(static_cast<std::uint8_t>(operation));
    append_u32(body, static_cast<std::uint32_t>(key.size()));
    append_u32(body, static_cast<std::uint32_t>(value.size()));
    body.insert(body.end(), key.begin(), key.end());
    body.insert(body.end(), value.begin(), value.end());
    const auto checksum = crc32(body.data(), body.size());
    if (sequence == 0) return ApplyResult::Gap;
    if (sequence <= last_sequence_) {
        if (sequence <= record_checksums_.size() &&
            record_checksums_[static_cast<std::size_t>(sequence - 1)] == checksum)
            return ApplyResult::Duplicate;
        return ApplyResult::Conflict;
    }
    if (last_sequence_ == std::numeric_limits<std::uint64_t>::max() ||
        sequence != last_sequence_ + 1) return ApplyResult::Gap;

    // Apply to the engine first. If the log append then fails, the leader can
    // retry the same sequence; PUT/DELETE are idempotent and the sequence remains
    // uncommitted. Logging first could leave a committed sequence whose engine
    // mutation failed, making later retries look like duplicates.
    if (operation == Operation::Put) engine_.put(std::string(key), std::string(value));
    else engine_.erase(std::string(key));

    std::ofstream out(path_, std::ios::binary | std::ios::app);
    if (!out) throw std::runtime_error("cannot open replica log");
    try {
        out.write(kMagic.data(), static_cast<std::streamsize>(kMagic.size()));
        std::vector<std::uint8_t> length;
        append_u32(length, static_cast<std::uint32_t>(body.size()));
        out.write(reinterpret_cast<const char*>(length.data()), 4);
        out.write(reinterpret_cast<const char*>(body.data()), static_cast<std::streamsize>(body.size()));
        std::vector<std::uint8_t> crc;
        append_u32(crc, checksum);
        out.write(reinterpret_cast<const char*>(crc.data()), 4);
        out.flush();
        if (!out) throw std::runtime_error("replica log append failed");
        out.close();
        if (!out) throw std::runtime_error("replica log close failed");
        sync_file(path_);
        sync_directory(path_);
    } catch(...) {
        append_failed_=true;
        throw;
    }
    last_sequence_ = sequence;
    record_checksums_.push_back(checksum);
    return ApplyResult::Applied;
}

std::uint64_t ReplicaLog::last_sequence() const {
    std::lock_guard lock(mutex_);
    return last_sequence_;
}

void ReplicaLog::recover() {
    if (!std::filesystem::exists(path_)) return;
    std::ifstream in(path_, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read replica log");

    while (true) {
        const auto record_start = in.tellg();
        if (in.peek() == EOF) break;

        std::array<char, 4> magic{};
        if (!read_exact(in, magic.data(), magic.size())) {
            in.close();
            const int fd=::open(path_.c_str(),O_WRONLY);
            if(fd<0) throw std::system_error(errno,std::generic_category(),"open replica log for torn-tail repair");
            if(::ftruncate(fd,static_cast<off_t>(record_start))<0) {
                const int saved=errno;::close(fd);
                throw std::system_error(saved,std::generic_category(),"truncate torn replica log tail");
            }
            const int sync_result=::fsync(fd);const int saved=errno;::close(fd);
            if(sync_result<0) throw std::system_error(saved,std::generic_category(),"fsync repaired replica log");
            break;
        }
        if (magic != kMagic) throw std::runtime_error("invalid replica log magic");

        std::array<std::uint8_t, 4> length_bytes{};
        if (!read_exact(in, reinterpret_cast<char*>(length_bytes.data()), 4)) {
            in.close();
            const int fd=::open(path_.c_str(),O_WRONLY);
            if(fd<0) throw std::system_error(errno,std::generic_category(),"open replica log for torn-tail repair");
            if(::ftruncate(fd,static_cast<off_t>(record_start))<0) {
                const int saved=errno;::close(fd);
                throw std::system_error(saved,std::generic_category(),"truncate torn replica log tail");
            }
            const int sync_result=::fsync(fd);const int saved=errno;::close(fd);
            if(sync_result<0) throw std::system_error(saved,std::generic_category(),"fsync repaired replica log");
            break;
        }
        const auto length = read_u32(length_bytes.data());
        if (length < 17 || length > kMaxRecord)
            throw std::runtime_error("invalid replica record length");

        std::vector<std::uint8_t> body(length);
        if (!read_exact(in, reinterpret_cast<char*>(body.data()), body.size())) {
            in.close();
            const int fd=::open(path_.c_str(),O_WRONLY);
            if(fd<0) throw std::system_error(errno,std::generic_category(),"open replica log for torn-tail repair");
            if(::ftruncate(fd,static_cast<off_t>(record_start))<0) {
                const int saved=errno;::close(fd);
                throw std::system_error(saved,std::generic_category(),"truncate torn replica log tail");
            }
            const int sync_result=::fsync(fd);const int saved=errno;::close(fd);
            if(sync_result<0) throw std::system_error(saved,std::generic_category(),"fsync repaired replica log");
            break;
        }
        std::array<std::uint8_t, 4> crc_bytes{};
        if (!read_exact(in, reinterpret_cast<char*>(crc_bytes.data()), 4)) {
            in.close();
            const int fd=::open(path_.c_str(),O_WRONLY);
            if(fd<0) throw std::system_error(errno,std::generic_category(),"open replica log for torn-tail repair");
            if(::ftruncate(fd,static_cast<off_t>(record_start))<0) {
                const int saved=errno;::close(fd);
                throw std::system_error(saved,std::generic_category(),"truncate torn replica log tail");
            }
            const int sync_result=::fsync(fd);const int saved=errno;::close(fd);
            if(sync_result<0) throw std::system_error(saved,std::generic_category(),"fsync repaired replica log");
            break;
        }
        const auto record_checksum = crc32(body.data(), body.size());
        if (record_checksum != read_u32(crc_bytes.data()))
            throw std::runtime_error("replica record checksum mismatch");

        const auto sequence = read_u64(body.data());
        const auto operation = static_cast<Operation>(body[8]);
        const auto key_size = read_u32(body.data() + 9);
        const auto value_size = read_u32(body.data() + 13);
        if (key_size == 0 || key_size > max_field_size || value_size > max_field_size ||
            static_cast<std::uint64_t>(17) + key_size + value_size != body.size())
            throw std::runtime_error("invalid replica record fields");
        if (sequence != last_sequence_ + 1)
            throw std::runtime_error("replica log sequence is not contiguous");

        const auto* payload = reinterpret_cast<const char*>(body.data() + 17);
        const std::string key(payload, key_size);
        const std::string value(payload + key_size, value_size);
        if (operation == Operation::Put) engine_.put(key, value);
        else if (operation == Operation::Delete && value.empty()) engine_.erase(key);
        else throw std::runtime_error("invalid replica operation");

        last_sequence_ = sequence;
        record_checksums_.push_back(record_checksum);
    }
}

} // namespace shardkv::replication
