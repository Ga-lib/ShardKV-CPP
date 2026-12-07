#include "shardkv/replication/transport.hpp"
#include <cstdlib>
#include <iostream>
int main(int argc,char** argv){
    if(argc!=3){std::cerr<<"usage: shardkv-replica-node <data-dir> <port>\n";return 2;}
    const int port=std::atoi(argv[2]); if(port<1||port>65535){std::cerr<<"invalid port\n";return 2;}
    try{shardkv::replication::run_replica_server(static_cast<std::uint16_t>(port),argv[1]);}
    catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
