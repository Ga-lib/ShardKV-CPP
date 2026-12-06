#include "shardkv/replication/transport.hpp"
#include <cstdlib>
#include <iostream>
int main(int argc,char** argv){
    if(argc<7){std::cerr<<"usage: shardkv-replicate <host> <port> <sequence> <PUT|DELETE> <key> <value-or-dash>\n";return 2;}
    const int port=std::atoi(argv[2]); const auto seq=std::strtoull(argv[3],nullptr,10);
    if(port<1||port>65535||seq==0){std::cerr<<"invalid port or sequence\n";return 2;}
    const std::string op=argv[4];
    if(op!="PUT"&&op!="DELETE"){std::cerr<<"operation must be PUT or DELETE\n";return 2;}
    const std::string value=argc>6?argv[6]:"";
    if(op=="DELETE"&&value!="-"){std::cerr<<"DELETE value must be -\n";return 2;}
    try{
        const auto result=shardkv::replication::send_record(
            {argv[1],static_cast<std::uint16_t>(port)},seq,
            op=="PUT"?shardkv::replication::Operation::Put:shardkv::replication::Operation::Delete,
            argv[5],op=="PUT"?value:"");
        const char* label=result.result==shardkv::replication::ApplyResult::Applied?"APPLIED":
                          result.result==shardkv::replication::ApplyResult::Duplicate?"DUPLICATE":"GAP";
        std::cout<<label<<" last_sequence="<<result.last_sequence<<'\n';
        return result.result==shardkv::replication::ApplyResult::Gap?1:0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
