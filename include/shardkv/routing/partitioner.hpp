#pragma once
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace shardkv::routing {
struct Node { std::string id; std::string host; std::uint16_t port{}; };

class Partitioner {
public:
    explicit Partitioner(std::vector<Node> nodes, std::size_t virtual_nodes = 128);
    [[nodiscard]] const Node& owner(std::string_view key) const;
    // Returns the original index in the configured node vector.
    [[nodiscard]] std::size_t partition(std::string_view key) const;
    [[nodiscard]] std::size_t size() const noexcept { return nodes_.size(); }
private:
    [[nodiscard]] static std::uint64_t hash(std::string_view value) noexcept;
    std::vector<Node> nodes_;
    std::map<std::uint64_t, std::size_t> ring_;
};
} // namespace shardkv::routing
