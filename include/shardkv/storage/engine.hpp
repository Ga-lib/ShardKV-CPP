#pragma once

#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace shardkv {

class Engine {
public:
    explicit Engine(std::filesystem::path directory);
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    void put(std::string key, std::string value);
    [[nodiscard]] std::optional<std::string> get(std::string_view key) const;
    bool erase(std::string key);
    void flush();

private:
    enum class Op : unsigned char { Put = 1, Delete = 2 };

    void recover();
    void append_wal(Op op, std::string_view key, std::string_view value);
    void load_snapshot();

    std::filesystem::path directory_;
    std::filesystem::path wal_path_;
    std::filesystem::path snapshot_path_;
    mutable std::mutex mutex_;
    std::map<std::string, std::string, std::less<>> values_;
};

} // namespace shardkv
