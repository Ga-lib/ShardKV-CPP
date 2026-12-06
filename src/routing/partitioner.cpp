#include "shardkv/routing/partitioner.hpp"
#include <stdexcept>
namespace shardkv::routing {
Partitioner::Partitioner(std::vector<Node> nodes):nodes_(std::move(nodes)){
    if(nodes_.empty()) throw std::invalid_argument("partitioner requires at least one node");
    for(const auto& n:nodes_) if(n.id.empty()||n.host.empty()||n.port==0)
        throw std::invalid_argument("node id, host, and port are required");
}
std::size_t Partitioner::partition(std::string_view key) const {
    // FNV-1a 64-bit: stable across processes and standard-library implementations.
    std::uint64_t hash=14695981039346656037ULL;
    for(const unsigned char byte:key){hash^=byte;hash*=1099511628211ULL;}
    return static_cast<std::size_t>(hash%nodes_.size());
}
const Node& Partitioner::owner(std::string_view key) const{return nodes_[partition(key)];}
} // namespace shardkv::routing
