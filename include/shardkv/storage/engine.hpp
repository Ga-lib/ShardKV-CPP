#pragma once

#include <filesystem>
#include <array>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <cstdint>

namespace shardkv {

struct EngineStats {
    std::uint64_t key_count{0};
    std::uint64_t wal_bytes{0};
    std::uint64_t snapshot_wal_boundary{0};
    bool encryption_enabled{false};
};

class Engine {
public:
    explicit Engine(std::filesystem::path directory);
    ~Engine();
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    void put(std::string key, std::string value);
    [[nodiscard]] std::optional<std::string> get(std::string_view key) const;
    bool erase(std::string key);
    void flush();
    // Re-encrypts the complete snapshot and resets the WAL under the active keyring key.
    // Configure old and new keys together; retire the old key only after restart verification.
    void rotate_encryption_key();
    // Atomically replace the complete keyspace and durably reset the WAL.
    void replace_all(std::vector<std::pair<std::string, std::string>> values);
    [[nodiscard]] std::vector<std::pair<std::string, std::string>> scan() const;
    [[nodiscard]] EngineStats stats() const;

private:
    enum class Op : unsigned char { Put = 1, Delete = 2 };

    void recover();
    void flush_locked();
    void append_wal(Op op, std::string_view key, std::string_view value);
    void load_snapshot();
    void write_snapshot(std::uint64_t wal_boundary);

    std::filesystem::path directory_;
    std::filesystem::path wal_path_;
    std::filesystem::path snapshot_path_;
    std::filesystem::path wal_key_id_path_;
    int directory_lock_fd_{-1};
    mutable std::mutex mutex_;
    std::map<std::string, std::string, std::less<>> values_;
    std::uint64_t snapshot_wal_boundary_{0};
    bool recovery_required_{false};
    bool wal_encryption_enabled_{false};
    std::array<unsigned char,32> wal_key_{};
    std::map<std::string,std::array<unsigned char,32>> wal_keys_;
    std::string active_wal_key_id_;
    bool needs_key_rotation_{false};
    std::array<unsigned char,16> wal_generation_{};
    std::uint64_t wal_sequence_{0};
};

} // namespace shardkv
