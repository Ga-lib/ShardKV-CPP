#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
namespace shardkv::routing {
struct Node { std::string id; std::string host; std::uint16_t port{}; };
class Partitioner {
public:
    explicit Partitioner(std::vector<Node> nodes);
    [[nodiscard]] const Node& owner(std::string_view key) const;
    [[nodiscard]] std::size_t partition(std::string_view key) const;
    [[nodiscard]] std::size_t size() const noexcept { return nodes_.size(); }
private:
    std::vector<Node> nodes_;
};
} // namespace shardkv::routing
