#include "shardkv/routing/partitioner.hpp"
#include <stdexcept>
#include <utility>
#include <unordered_set>

namespace shardkv::routing {
std::uint64_t Partitioner::hash(std::string_view value) noexcept {
    std::uint64_t result = 14695981039346656037ULL;
    for (const unsigned char byte : value) {
        result ^= byte;
        result *= 1099511628211ULL;
    }
    // Avalanche the FNV output so patterned keys and vnode labels distribute
    // evenly across the 64-bit ring.
    result ^= result >> 30U;
    result *= 0xbf58476d1ce4e5b9ULL;
    result ^= result >> 27U;
    result *= 0x94d049bb133111ebULL;
    result ^= result >> 31U;
    return result;
}

Partitioner::Partitioner(std::vector<Node> nodes, std::size_t virtual_nodes)
    : nodes_(std::move(nodes)) {
    if (nodes_.empty()) throw std::invalid_argument("partitioner requires at least one node");
    if (virtual_nodes == 0 || virtual_nodes > 100000)
        throw std::invalid_argument("virtual node count must be between 1 and 100000");
    std::unordered_set<std::string> ids;
    for (std::size_t i = 0; i < nodes_.size(); ++i) {
        const auto& node = nodes_[i];
        if (node.id.empty() || node.host.empty() || node.port == 0)
            throw std::invalid_argument("node id, host, and port are required");
        if (!ids.insert(node.id).second)
            throw std::invalid_argument("node ids must be unique");
        for (std::size_t vnode = 0; vnode < virtual_nodes; ++vnode) {
            const auto token = node.id + "#" + std::to_string(vnode);
            auto position = hash(token);
            while (ring_.contains(position)) ++position;
            ring_.emplace(position, i);
        }
    }
}

std::size_t Partitioner::partition(std::string_view key) const {
    const auto point = hash(key);
    auto it = ring_.lower_bound(point);
    if (it == ring_.end()) it = ring_.begin();
    return it->second;
}

const Node& Partitioner::owner(std::string_view key) const {
    return nodes_[partition(key)];
}
} // namespace shardkv::routing
