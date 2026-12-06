#include "shardkv/routing/rebalancer.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
std::vector<shardkv::routing::StorageNode> read_nodes(const std::string& path) {
    std::ifstream input(path);
    if(!input)throw std::runtime_error("cannot open node configuration: "+path);
    std::vector<shardkv::routing::StorageNode> nodes;
    std::string line;
    while(std::getline(input,line)) {
        if(line.empty()||line[0]=='#')continue;
        std::istringstream row(line);
        std::string id,directory,host,port,extra;
        if(!std::getline(row,id,',')||!std::getline(row,directory,',')||
           !std::getline(row,host,',')||!std::getline(row,port)||row>>extra)
            throw std::runtime_error("expected id,data-dir,host,port");
        const int parsed=std::stoi(port);
        if(id.empty()||directory.empty()||host.empty()||parsed<1||parsed>65535)
            throw std::runtime_error("invalid node configuration row");
        nodes.push_back({{id,host,static_cast<std::uint16_t>(parsed)},directory});
    }
    return nodes;
}
}

int main(int argc,char** argv) {
    if(argc!=3) {
        std::cerr<<"usage: shardkv-rebalance <old-nodes.csv> <new-nodes.csv>\n";
        return 2;
    }
    try {
        const auto old_nodes=read_nodes(argv[1]);
        const auto new_nodes=read_nodes(argv[2]);
        const auto moved=shardkv::routing::rebalance_offline(old_nodes,new_nodes);
        std::cout<<"moved_keys="<<moved<<" mode=offline_copy_before_delete\n";
        return 0;
    } catch(const std::exception& error) {
        std::cerr<<"rebalance failed: "<<error.what()<<'\n';
        return 1;
    }
}
