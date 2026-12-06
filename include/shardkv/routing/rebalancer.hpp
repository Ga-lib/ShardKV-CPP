#pragma once

#include "shardkv/routing/partitioner.hpp"

#include <cstddef>
#include <filesystem>
#include <vector>

namespace shardkv::routing {

struct StorageNode {
    Node node;
    std::filesystem::path data_directory;
};

// Offline, restartable copy-before-delete migration. All storage servers must
// be stopped before running this operation.
std::size_t rebalance_offline(const std::vector<StorageNode>& old_nodes,
                              const std::vector<StorageNode>& new_nodes,
                              std::size_t virtual_nodes = 128);

} // namespace shardkv::routing
