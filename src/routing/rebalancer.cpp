#include "shardkv/routing/rebalancer.hpp"
#include "shardkv/storage/engine.hpp"

#include <map>
#include <memory>
#include <stdexcept>
#include <string>

namespace shardkv::routing {

std::size_t rebalance_offline(const std::vector<StorageNode>& old_nodes,
                              const std::vector<StorageNode>& new_nodes,
                              std::size_t virtual_nodes) {
    if(old_nodes.empty()||new_nodes.empty())
        throw std::invalid_argument("old and new node configurations must be non-empty");
    std::vector<Node> old_routes,new_routes;
    std::map<std::string,std::filesystem::path,std::less<>> directories;
    for(const auto& item:old_nodes) {
        old_routes.push_back(item.node);
        if(item.data_directory.empty())throw std::invalid_argument("old node data directory is required");
        const auto [it,inserted]=directories.emplace(item.node.id,item.data_directory);
        if(!inserted&&it->second!=item.data_directory)
            throw std::invalid_argument("a node ID maps to multiple data directories");
    }
    for(const auto& item:new_nodes) {
        new_routes.push_back(item.node);
        if(item.data_directory.empty())throw std::invalid_argument("new node data directory is required");
        const auto [it,inserted]=directories.emplace(item.node.id,item.data_directory);
        if(!inserted&&it->second!=item.data_directory)
            throw std::invalid_argument("a node ID maps to multiple data directories");
    }
    std::map<std::filesystem::path,std::string> owners_by_path;
    for(const auto& [id,path]:directories) {
        const auto normalized=std::filesystem::absolute(path).lexically_normal();
        const auto [it,inserted]=owners_by_path.emplace(normalized,id);
        if(!inserted&&it->second!=id)
            throw std::invalid_argument("different node IDs cannot share a data directory");
    }
    Partitioner old_ring(std::move(old_routes),virtual_nodes);
    Partitioner new_ring(std::move(new_routes),virtual_nodes);

    std::map<std::string,std::unique_ptr<Engine>,std::less<>> engines;
    for(const auto& [id,path]:directories)
        engines.emplace(id,std::make_unique<Engine>(path));

    std::size_t moved=0;
    for(const auto& source_node:old_nodes) {
        auto& source=*engines.at(source_node.node.id);
        const auto entries=source.scan();
        for(const auto& [key,value]:entries) {
            if(old_ring.owner(key).id!=source_node.node.id)continue;
            const auto& destination_id=new_ring.owner(key).id;
            if(destination_id==source_node.node.id)continue;
            auto& destination=*engines.at(destination_id);
            destination.put(key,value);
            source.erase(key);
            ++moved;
        }
    }
    for(auto& [id,engine]:engines) {
        (void)id;
        engine->flush();
    }
    return moved;
}

} // namespace shardkv::routing
