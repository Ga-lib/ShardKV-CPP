#include "shardkv/storage/engine.hpp"

#include <array>
#include <cstdint>
#include <fstream>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace shardkv {
namespace {
constexpr std::uint32_t kMaxField = 16U * 1024U * 1024U;

void write_u32(std::ostream& out, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8)
        out.put(static_cast<char>((value >> shift) & 0xffU));
}

bool read_u32(std::istream& in, std::uint32_t& value) {
    value = 0;
    for (int i = 0; i < 4; ++i) {
        const int ch = in.get();
        if (ch == EOF) return false;
        value = (value << 8U) | static_cast<unsigned char>(ch);
    }
    return true;
}

void write_field(std::ostream& out, std::string_view value) {
    if (value.size() > kMaxField) throw std::length_error("field too large");
    write_u32(out, static_cast<std::uint32_t>(value.size()));
    out.write(value.data(), static_cast<std::streamsize>(value.size()));
}

bool read_field(std::istream& in, std::string& value) {
    std::uint32_t size = 0;
    if (!read_u32(in, size) || size > kMaxField) return false;
    value.resize(size);
    in.read(value.data(), static_cast<std::streamsize>(size));
    return static_cast<std::uint32_t>(in.gcount()) == size;
}
} // namespace

Engine::Engine(std::filesystem::path directory)
    : directory_(std::move(directory)),
      wal_path_(directory_ / "wal.log"),
      snapshot_path_(directory_ / "snapshot.sst") {
    std::filesystem::create_directories(directory_);
    load_snapshot();
    recover();
}

void Engine::append_wal(Op op, std::string_view key, std::string_view value) {
    std::ofstream out(wal_path_, std::ios::binary | std::ios::app);
    if (!out) throw std::runtime_error("cannot open WAL");
    out.put(static_cast<char>(op));
    write_field(out, key);
    if (op == Op::Put) write_field(out, value);
    out.flush();
    if (!out) throw std::runtime_error("WAL write failed");
}

void Engine::put(std::string key, std::string value) {
    std::lock_guard lock(mutex_);
    append_wal(Op::Put, key, value);
    values_[std::move(key)] = std::move(value);
}

std::optional<std::string> Engine::get(std::string_view key) const {
    std::lock_guard lock(mutex_);
    const auto it = values_.find(key);
    if (it == values_.end()) return std::nullopt;
    return it->second;
}

bool Engine::erase(std::string key) {
    std::lock_guard lock(mutex_);
    const bool existed = values_.contains(key);
    append_wal(Op::Delete, key, {});
    values_.erase(key);
    return existed;
}

void Engine::load_snapshot() {
    std::ifstream in(snapshot_path_, std::ios::binary);
    if (!in) return;
    while (in.peek() != EOF) {
        std::string key, value;
        if (!read_field(in, key) || !read_field(in, value)) {
            values_.clear();
            throw std::runtime_error("corrupt snapshot file");
        }
        values_[std::move(key)] = std::move(value);
    }
}

void Engine::recover() {
    std::ifstream in(wal_path_, std::ios::binary);
    if (!in) return;
    while (in.peek() != EOF) {
        const auto record_start = in.tellg();
        const int raw_op = in.get();
        if (raw_op == EOF) break;
        std::string key, value;
        if (!read_field(in, key)) {
            in.close();
            std::filesystem::resize_file(wal_path_, static_cast<std::uintmax_t>(record_start));
            break;
        }
        const auto op = static_cast<Op>(static_cast<unsigned char>(raw_op));
        if (op == Op::Put) {
            if (!read_field(in, value)) {
                in.close();
                std::filesystem::resize_file(wal_path_, static_cast<std::uintmax_t>(record_start));
                break;
            }
            values_[std::move(key)] = std::move(value);
        } else if (op == Op::Delete) {
            values_.erase(key);
        } else {
            throw std::runtime_error("unknown WAL operation");
        }
    }
}

void Engine::flush() {
    std::lock_guard lock(mutex_);
    const auto temp_path = snapshot_path_.string() + ".tmp";
    {
        std::ofstream out(temp_path, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("cannot create snapshot");
        for (const auto& [key, value] : values_) {
            write_field(out, key);
            write_field(out, value);
        }
        out.flush();
        if (!out) throw std::runtime_error("snapshot write failed");
    }
    std::error_code ec;
    std::filesystem::rename(temp_path, snapshot_path_, ec);
    if (ec) {
        std::filesystem::remove(snapshot_path_, ec);
        ec.clear();
        std::filesystem::rename(temp_path, snapshot_path_, ec);
        if (ec) throw std::filesystem::filesystem_error("snapshot rename failed", temp_path, snapshot_path_, ec);
    }
    // WAL is retained so recovery can replay updates newer than a snapshot only
    // when snapshots are extended with sequence numbers. This baseline replays
    // all WAL records; operations are idempotent, preserving the latest values.
}

} // namespace shardkv
